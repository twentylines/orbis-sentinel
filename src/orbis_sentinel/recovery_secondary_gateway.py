"""Emergency-key browser API for an independently admitted secondary connection."""

import secrets
import threading
from urllib.parse import urlsplit

from .recovery_gateway import (
    API, ASSETS, BASE, CSRF_HEADER, LOCAL_EDGE_PUBLICATION, Reply, _BrowserCookies, _asset, _decode, _json,
    _logout_csrf, _post_rejection, _request_rejection, observed_progress, observed_status,
)
from .recovery_https_edge import SECONDARY_COOKIE_PREFIX, SECONDARY_ROUTES, TAILSCALE_INGRESS, loopback_ingress
from .recovery_sessions import RecoverySessionError, RecoverySessions, SecondaryRecoveryAdmission, _origin


class SecondaryRecoveryGateway(_BrowserCookies):
    """Use the primary Sessions owner through an independently verified source.

    The private backend supplies an opaque per-request transport to handle().
    Its enrolled authenticate_transport context manager must verify the peer
    and admitted route and pin that evidence until exit, yielding the
    SecondaryRecoveryAdmission for this connection. No browser field selects
    that context. The Sessions owner separately checks its protected active lease.
    """

    secure = True
    prefix = SECONDARY_COOKIE_PREFIX

    def __init__(self, *, origin, sessions, authenticate_transport, status, progress=None, key_verification=None):
        if (loopback_ingress(_origin(origin)) != TAILSCALE_INGRESS or type(sessions) is not RecoverySessions
                or not callable(authenticate_transport) or not callable(status)
                or (progress is not None and not callable(progress))
                or (key_verification is not None and type(key_verification) is not threading.BoundedSemaphore)):
            raise ValueError('Secondary recovery origin and providers must be enrolled.')
        self.origin, self.host = origin, urlsplit(origin).netloc
        self.sessions = sessions
        self.authenticate_transport = authenticate_transport
        self.status = status
        self.progress = progress
        self._key_verification = key_verification if key_verification is not None else threading.BoundedSemaphore(1)
        self._routes = {
            ('POST', API + '/challenge'): self._challenge,
            ('POST', API + '/login'): self._login,
            ('GET', API + '/session'): self._session,
            ('GET', API + '/options'): self._options,
            ('GET', API + '/status'): self._status,
            ('GET', API + '/progress'): self._progress,
            ('POST', API + '/logout'): self._logout,
            ('POST', API + '/active'): self._active,
        }

    def handle(self, method, path, headers, body=b'', *, transport=None):
        """Dispatch one normalized request from the private backend."""
        try:
            rejected = _request_rejection(method, path, headers, body, origin=self.origin, host=self.host)
            if rejected is not None:
                return rejected
            endpoint = method, path
            if endpoint not in SECONDARY_ROUTES or 'x-orbis-sentinel-return-probe' in headers:
                return _json(404, {'error': 'Recovery route was not found.'})
            rejected = _post_rejection(method, headers, self.origin)
            if rejected is not None:
                return rejected
            if (LOCAL_EDGE_PUBLICATION.lower() in headers
                    or any(name in headers for name in ('forwarded', 'x-real-ip', 'authorization'))
                    or any(name.startswith(('x-forwarded-', 'proxy-')) for name in headers)):
                return _json(400, {'error': 'Invalid recovery request.'})
            if transport is None:
                raise RuntimeError('Secondary recovery transport is unavailable.')
            with self.authenticate_transport(transport) as admission:
                if type(admission) is not SecondaryRecoveryAdmission or admission.origin != self.origin:
                    raise RuntimeError('Secondary recovery transport is unavailable.')
                if endpoint in self._routes:
                    cookies = self._cookies(headers.get('cookie', ''))
                    reply = self._routes[endpoint](cookies, headers, body, admission)
                else:
                    reply = self._static_page(path, SECONDARY_ROUTES[endpoint])
            return reply
        except RecoverySessionError:
            return _json(401, {'error': 'Sign-in could not be completed. Try again.'})
        except (ValueError, KeyError, TypeError, UnicodeError):
            return _json(400, {'error': 'Invalid recovery request.'})
        except Exception:
            return _json(503, {'error': 'Recovery is temporarily unavailable. Try again shortly.'})

    def _binding(self):
        return self._cookie('binding', secrets.token_urlsafe(32))

    def _clear_session(self):
        return tuple(self._cookie(name, clear=True, readable=name == 'csrf') for name in ('session', 'csrf'))

    def _static_page(self, path, content_type):
        if path in (BASE, BASE + '/'):
            page = _asset('recovery.html')
            marker = b'<html lang="en">'
            if page.count(marker) != 1:
                raise RuntimeError('Secondary recovery page is unavailable.')
            body = page.replace(marker, b'<html lang="en" data-recovery-access="tailscale">', 1)
        else:
            body = _asset(path[len(ASSETS):])
        return Reply(200, body, content_type)

    def _options(self, cookies, headers, body, admission):
        options = self.sessions.authentication_options(secondary=admission)
        return _json(200, {'password': False, 'passkey': False, 'recoveryKey': options['recoveryKey'],
                           'totp': {'password': False, 'passkey': False}})

    def _challenge(self, cookies, headers, body, admission):
        if _decode(body) != {'method': 'recovery-key'}:
            raise ValueError('Invalid challenge request')
        issued = self.sessions.challenge(method='recovery-key', origin=self.origin,
            browser_binding=cookies[self.prefix + 'binding'], secondary=admission)
        return _json(200, issued)

    def _login(self, cookies, headers, body, admission):
        request = _decode(body)
        if set(request) != {'challenge', 'credentials'} or type(request['credentials']) is not dict:
            raise ValueError('Invalid sign-in request')
        credentials = request['credentials']
        if set(credentials) != {'method', 'recoveryKey'} or credentials['method'] != 'recovery-key':
            raise ValueError('Invalid recovery key request')
        if not self._key_verification.acquire(blocking=False):
            return _json(429, {'error': 'Another sign-in is being checked. Try again shortly.'})
        try:
            result = self.sessions.complete_recovery_key(challenge=request['challenge'],
                browser_binding=cookies[self.prefix + 'binding'], origin=self.origin,
                recovery_key=credentials['recoveryKey'], secondary=admission)
        finally:
            self._key_verification.release()
        return _json(200, {'authenticated': True}, (self._cookie('session', result['token']),
                                                     self._cookie('csrf', result['csrfToken'], readable=True)))

    def _session(self, cookies, headers, body, admission):
        token = cookies.get(self.prefix + 'session')
        if token is not None:
            try:
                session = self.sessions.session(token=token, origin=self.origin, touch=False, secondary=admission)
            except RecoverySessionError:
                session = None
            if session is not None:
                return _json(200, {'authenticated': True, 'method': session['method'], 'expiresAtMs': session['expiresAtMs']})
        # Even a request without a session needs an active lease before a
        # browser binding or cookie reset can be returned.
        self.sessions.authentication_options(secondary=admission)
        reset = self._clear_session() if token is not None else ()
        if self.prefix + 'binding' not in cookies:
            reset += (self._binding(),)
        return _json(200, {'authenticated': False}, reset)

    def _logout(self, cookies, headers, body, admission):
        csrf = _logout_csrf(headers, body)
        token = cookies.get(self.prefix + 'session')
        if token is None:
            self.sessions.authentication_options(secondary=admission)
        else:
            self.sessions.logout(token=token, origin=self.origin, csrf=csrf, secondary=admission)
        return _json(200, {'authenticated': False}, self._clear_session() + (self._binding(),))

    def _active(self, cookies, headers, body, admission):
        if _decode(body) != {}:
            raise ValueError('Invalid session request')
        self.sessions.session(token=cookies.get(self.prefix + 'session'), origin=self.origin,
                              csrf=headers.get(CSRF_HEADER, ''), secondary=admission)
        return _json(200, {'authenticated': True})

    def _observation(self, cookies, admission, read):
        token = cookies.get(self.prefix + 'session')
        self.sessions.session(token=token, origin=self.origin, touch=False, secondary=admission)
        try:
            value = read()
        except Exception:
            raise RuntimeError('Observed recovery status is unavailable.') from None
        self.sessions.session(token=token, origin=self.origin, touch=False, secondary=admission)
        return _json(200, value)

    def _status(self, cookies, headers, body, admission):
        return self._observation(cookies, admission, lambda: observed_status(self.status))

    def _progress(self, cookies, headers, body, admission):
        return self._observation(cookies, admission, lambda: observed_progress(self.progress))
