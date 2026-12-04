"""Exercise browser dispatch with real scoped sessions and a fixture transport."""

from contextlib import contextmanager
from dataclasses import replace
from http.cookies import SimpleCookie
import json
import secrets
import threading
import unittest
from unittest import mock
from urllib.parse import urlsplit

from orbis_sentinel import recovery_gateway as local
from orbis_sentinel.controller_return_readiness import APPROVAL, READINESS, RETURN
from orbis_sentinel.recovery_https_edge import LOCAL_ORIGIN
from orbis_sentinel.recovery_secondary_gateway import SecondaryRecoveryGateway

import test_recovery_secondary_sessions


class SecondaryRecoveryGatewayTests(unittest.TestCase):
    def setUp(self):
        self.paired = test_recovery_secondary_sessions.SecondaryRecoverySessionsTests(
            'test_default_off_keeps_primary_passkey_password_and_existing_publication')
        self.addCleanup(self.paired.doCleanups)
        self.paired.setUp()
        self.store = self.paired.store
        self.admission = self.paired.admission
        self.transport = object()
        self.transport_admission = self.admission
        self.transport_calls = []
        self.transport_lock = threading.Lock()
        self.observed = {'schema': 'orbis-sentinel.status.v1', 'protocolVersion': 1, 'components': {
            'orbis': {'installedVersion': None, 'availableVersion': None, 'state': 'unavailable'},
            'sentinel': {'installedVersion': '0.1.0-dev.33', 'availableVersion': None, 'state': 'healthy'},
        }}
        self.status_provider = mock.Mock(return_value=self.observed)
        self.app = SecondaryRecoveryGateway(origin=self.admission.origin, sessions=self.store,
                                            authenticate_transport=self.verified_transport, status=self.status_provider)
        self.local = local.RecoveryApplication(origin=LOCAL_ORIGIN, sessions=self.store,
            verify=mock.Mock(side_effect=AssertionError('Password/passkey verifier ran')),
            status=mock.Mock(side_effect=AssertionError('Status provider ran')))
        self.cookies = {}
        self.local_cookies = {}

    @contextmanager
    def verified_transport(self, request):
        self.transport_calls.append(request)
        if request is not self.transport:
            raise OSError('Synthetic unauthorized private TLS peer')
        with self.transport_lock:
            yield self.transport_admission

    def call(self, route, body=None, *, app=None, cookies=None, headers=None, method=None, raw=b'', trusted=True):
        app = self.app if app is None else app
        cookies = self.cookies if cookies is None else cookies
        request = {'host': urlsplit(app.origin).netloc,
                   'cookie': '; '.join(name + '=' + value for name, value in cookies.items())}
        if body is not None:
            request.update(origin=app.origin, **{'content-type': 'application/json'})
        request.update(headers or {})
        method = method or ('POST' if body is not None else 'GET')
        wire = json.dumps(body).encode() if body is not None else raw
        if app is self.app:
            reply = app.handle(method, route, request, wire, transport=self.transport if trusted else None)
        else:
            reply = app.handle(method, route, request, wire)
        for value in reply.cookies:
            for name, morsel in SimpleCookie(value).items():
                if morsel['max-age'] == '0':
                    cookies.pop(name, None)
                else:
                    cookies[name] = morsel.value
        return reply

    def challenge(self, **options):
        reply = self.call(local.API + '/challenge', {'method': 'recovery-key'}, **options)
        self.assertEqual(reply.status, 200)
        return json.loads(reply.body)['challenge']

    def login(self, *, app=None, cookies=None):
        start = local.API + '/session' if app is None else local.BASE + '/'
        self.assertEqual(self.call(start, app=app, cookies=cookies).status, 200)
        challenge = self.challenge(app=app, cookies=cookies)
        return self.call(local.API + '/login',
            {'challenge': challenge, 'credentials': {'method': 'recovery-key', 'recoveryKey': self.paired.key}},
            app=app, cookies=cookies)

    def assert_auth(self, reply, authenticated):
        self.assertEqual(reply.status, 200)
        self.assertIs(json.loads(reply.body)['authenticated'], authenticated)

    def test_browser_flow_reuses_secure_host_only_cookies_and_csrf(self):
        first = self.call(local.API + '/session')
        self.assert_auth(first, False)
        self.assertEqual(len(first.cookies), 1)
        binding = self.cookies[self.app.prefix + 'binding']
        signed_in = self.login()
        self.assert_auth(signed_in, True)
        self.assertEqual(len(signed_in.cookies), 2)
        for value in (*first.cookies, *signed_in.cookies):
            name, cookie = next(iter(SimpleCookie(value).items()))
            self.assertTrue(name.startswith(self.app.prefix))
            self.assertEqual(cookie['path'], '/')
            self.assertEqual(cookie['domain'], '')
            self.assertEqual(cookie['samesite'], 'Strict')
            self.assertTrue(cookie['secure'])
            self.assertEqual(bool(cookie['httponly']), name != self.app.prefix + 'csrf')
            self.assertEqual(cookie['max-age'], '3600')
        self.assertEqual(set(json.loads(signed_in.body)), {'authenticated'})
        self.assert_auth(self.call(local.API + '/session'), True)
        wrong = self.call(local.API + '/logout', {}, headers={local.CSRF_HEADER: secrets.token_urlsafe(32)})
        self.assertEqual((wrong.status, wrong.cookies), (401, ()))
        self.assert_auth(self.call(local.API + '/session'), True)
        signed_out = self.call(local.API + '/logout', {},
            headers={local.CSRF_HEADER: self.cookies[self.app.prefix + 'csrf']})
        self.assert_auth(signed_out, False)
        self.assertEqual(len(signed_out.cookies), 3)
        self.assertEqual(set(self.cookies), {self.app.prefix + 'binding'})
        self.assertNotEqual(self.cookies[self.app.prefix + 'binding'], binding)
        self.assert_auth(self.call(local.API + '/session'), False)

    def test_http_headers_and_a_direct_admission_value_never_authenticate_the_source(self):
        forged = {'host': self.app.host, 'origin': self.app.origin,
                  'x-orbis-sentinel-secondary-admission': self.admission.receipt_sha256}
        with mock.patch.object(self.store, 'authentication_options') as options:
            for transport in (None, object(), self.admission):
                with self.subTest(source=type(transport)):
                    reply = self.app.handle('GET', local.API + '/session', forged, transport=transport)
                    self.assertEqual((reply.status, reply.cookies), (503, ()))
                    self.assertNotIn(b'Synthetic', reply.body)
            options.assert_not_called()
        self.assertEqual(self.paired.lease_calls, 0)
        self.transport_admission = None
        self.assertEqual(self.call(local.API + '/session').status, 503)
        self.transport_admission = replace(self.admission, origin='https://other.unit.ts.net:9443')
        self.assertEqual(self.call(local.API + '/session').status, 503)
        self.assertEqual(self.paired.lease_calls, 0)

    def test_host_origin_post_rules_and_bounded_body_are_checked_before_the_transport(self):
        route = local.API + '/challenge'
        data = {'method': 'recovery-key'}
        for headers, body, method, raw, expected in (
                ({'host': 'recovery.unit.ts.net'}, data, None, b'', 400),
                ({'host': urlsplit(LOCAL_ORIGIN).netloc}, data, None, b'', 400),
                ({'origin': LOCAL_ORIGIN}, data, None, b'', 400),
                ({'origin': 'https://recovery.unit.ts.net:10443'}, data, None, b'', 400),
                ({'origin': None}, data, None, b'', 400),
                ({}, None, 'POST', b'{}', 403),
                ({'content-type': 'text/plain'}, data, None, b'', 403),
                ({local.LOCAL_EDGE_PUBLICATION.lower(): self.admission.receipt_sha256}, data, None, b'', 400),
                ({'x-forwarded-host': self.app.host}, data, None, b'', 400),
                ({}, {'method': 'a' * 32768}, None, b'', 400),
                ({}, None, 'GET', b'{}', 400),
                ({}, None, 'PUT', b'', 405)):
            with self.subTest(headers=headers, method=method, expected=expected):
                self.assertEqual(self.call(route, body, headers=headers, method=method, raw=raw).status, expected)
        self.assertEqual(self.transport_calls, [])
        self.assertEqual(self.paired.lease_calls, 0)

    def test_secondary_and_local_cookie_names_and_values_cannot_cross(self):
        self.assert_auth(self.login(app=self.local, cookies=self.local_cookies), True)
        self.assert_auth(self.login(), True)
        self.assertFalse(self.app.prefix.startswith(self.local.prefix))
        self.assertFalse(self.local.prefix.startswith(self.app.prefix))
        self.assert_auth(self.call(local.API + '/session', cookies=dict(self.local_cookies)), False)
        self.assert_auth(self.call(local.API + '/session', app=self.local, cookies=dict(self.cookies)), False)
        copied = {self.app.prefix + name: self.local_cookies[self.local.prefix + name]
                  for name in ('binding', 'session', 'csrf')}
        self.assert_auth(self.call(local.API + '/session', cookies=dict(copied)), False)
        forbidden_logout = self.call(local.API + '/logout', {}, cookies=copied,
            headers={local.CSRF_HEADER: copied[self.app.prefix + 'csrf']})
        self.assertEqual((forbidden_logout.status, forbidden_logout.cookies), (401, ()))
        renamed = {self.local.prefix + name: self.cookies[self.app.prefix + name]
                   for name in ('binding', 'session', 'csrf')}
        self.assert_auth(self.call(local.API + '/session', app=self.local, cookies=renamed), False)
        self.assert_auth(self.call(local.API + '/session', app=self.local, cookies=self.local_cookies), True)
        self.assert_auth(self.call(local.API + '/session'), True)

    def test_lease_is_required_even_before_session_issue_and_after_retirement(self):
        self.assert_auth(self.login(app=self.local, cookies=self.local_cookies), True)
        self.assert_auth(self.login(), True)
        challenge = self.challenge()
        key_attempts = self.paired.attempts()
        for active, error in ((None, None), (self.admission, OSError('Synthetic missing protected lease'))):
            self.paired.active, self.paired.lease_error = active, error
            for route, body, cookies in (
                    ('session', None, {}),
                    ('session', None, self.cookies),
                    ('challenge', {'method': 'recovery-key'}, self.cookies),
                    ('login', {'challenge': challenge, 'credentials': {
                        'method': 'recovery-key', 'recoveryKey': self.paired.key}}, self.cookies),
                    ('logout', {}, {}),
                    ('logout', {}, self.cookies)):
                with self.subTest(route=route, active=active is not None):
                    reply = self.call(local.API + '/' + route, body, cookies=cookies,
                                      headers={local.CSRF_HEADER: self.cookies[self.app.prefix + 'csrf']})
                    self.assertEqual((reply.status, reply.cookies), (401, ()))
                    self.assertNotIn(b'Synthetic', reply.body)
        self.assertEqual(self.paired.attempts(), key_attempts)
        self.assert_auth(self.call(local.API + '/session', app=self.local, cookies=self.local_cookies), True)
        successor = replace(self.admission, receipt_sha256='8' * 64)
        self.paired.active, self.paired.lease_error = successor, None
        self.assertEqual(self.call(local.API + '/session').status, 401)
        self.transport_admission = successor
        self.assert_auth(self.call(local.API + '/session'), False)
        self.assert_auth(self.login(), True)

    def test_primary_controller_and_identity_routes_are_refused_after_secondary_login(self):
        self.assert_auth(self.login(), True)
        cases = [('GET', local.ASSETS + 'unexpected.js'), ('GET', local.API + '/session?other=1'),
                 ('GET', local.API + '/handoff-status'),
                 ('POST', local.API + '/restore'), ('POST', local.API + '/passkeys'),
                 ('POST', local.API + '/' + READINESS), ('POST', local.API + '/' + APPROVAL),
                 ('POST', local.API + '/' + RETURN)]
        total = len(self.transport_calls)
        for method, route in cases:
            with self.subTest(route=route):
                reply = self.call(route, {} if method == 'POST' else None, method=method)
                self.assertEqual((reply.status, reply.cookies), (404, ()))
        probe = self.call(local.API + '/session', headers={'x-orbis-sentinel-return-probe': '7b7d'})
        self.assertEqual((probe.status, probe.cookies), (404, ()))
        self.assertEqual(len(self.transport_calls), total)
        attempts = self.paired.attempts()
        for method in ('password', 'passkey'):
            self.assertEqual(self.call(local.API + '/challenge', {'method': method}).status, 400)
            request = {'challenge': secrets.token_urlsafe(32), 'credentials': {'method': method}}
            self.assertEqual(self.call(local.API + '/login', request).status, 400)
        self.assertEqual(self.paired.attempts(), attempts)
        self.local.verify.assert_not_called()
        self.local.status.assert_not_called()

    def test_remote_browser_sees_verified_status_only_after_credential_sign_in(self):
        page = self.call(local.BASE + '/')
        self.assertEqual(page.status, 200)
        self.assertIn(b'data-recovery-access="tailscale"', page.body)
        self.assertEqual(self.call(local.ASSETS + 'recovery.js').status, 200)
        self.assertEqual(self.call(local.BASE + '/', trusted=False).status, 503)
        options = json.loads(self.call(local.API + '/options').body)
        self.assertEqual(options, {'password': False, 'passkey': False, 'recoveryKey': True,
                                   'totp': {'password': False, 'passkey': False}})
        self.assertEqual(self.call(local.API + '/status').status, 401)
        self.assertEqual(self.call(local.API + '/progress').status, 401)
        self.status_provider.assert_not_called()
        self.assert_auth(self.login(), True)
        status = self.call(local.API + '/status')
        self.assertEqual(status.status, 200)
        self.assertEqual(json.loads(status.body), self.observed)
        self.assertEqual(json.loads(self.call(local.API + '/progress').body)['sourceState'], 'unavailable')
        self.assertEqual(self.call(local.API + '/active', {}).status, 401)
        csrf = {local.CSRF_HEADER: self.cookies[self.app.prefix + 'csrf']}
        self.assertEqual(self.call(local.API + '/active', {}, headers=csrf).status, 200)

    def test_request_errors_do_not_consume_a_valid_challenge_and_transport_pin_spans_scoped_use(self):
        self.assert_auth(self.call(local.API + '/session'), False)
        challenge = self.challenge()
        headers = {'origin': self.app.origin, 'content-type': 'application/json'}
        invalid = self.call(local.API + '/login', headers=headers, method='POST',
                            raw=b'{"challenge":1,"challenge":2,"credentials":{}}')
        self.assertEqual((invalid.status, invalid.cookies), (400, ()))
        origin = self.app.origin
        sign_in = {'challenge': challenge, 'credentials': {'method': 'recovery-key', 'recoveryKey': self.paired.key}}
        duplicate = self.app.prefix + 'binding=' + self.cookies[self.app.prefix + 'binding']
        reply = self.call(local.API + '/login', sign_in, headers={'cookie': duplicate + '; ' + duplicate})
        self.assertEqual((reply.status, reply.cookies), (400, ()))
        current = self.store.complete_recovery_key

        def checked(**options):
            self.assertTrue(self.transport_lock.locked())
            self.assertIs(options['secondary'], self.admission)
            self.assertEqual(options['origin'], origin)
            return current(**options)

        with mock.patch.object(self.store, 'complete_recovery_key', side_effect=checked) as used:
            self.assert_auth(self.call(local.API + '/login', sign_in), True)
            used.assert_called_once()


if __name__ == '__main__':
    unittest.main()
