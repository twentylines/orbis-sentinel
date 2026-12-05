from contextlib import nullcontext, redirect_stderr
from io import BytesIO, StringIO
import socket
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, mock_open, patch

from orbis_sentinel import recovery_https_edge as primary
from orbis_sentinel import recovery_secondary_credentials as credentials
from orbis_sentinel import recovery_secondary_edge as secondary
from orbis_sentinel import recovery_secondary_install as installer, recovery_secondary_provision as provision
from orbis_sentinel import recovery_secondary_relay as relay
from orbis_sentinel import recovery_secondary_startup as startup, runtime
from orbis_sentinel.recovery_secondary_https_namespace import NAME, namespace
from orbis_sentinel.recovery_secondary_proof import hold_broker_activation
from orbis_sentinel.recovery_secondary_tls_health import HEALTH_SERVICE


class SecondaryEdgeHttpTests(unittest.TestCase):
    origin = 'https://recovery.example.ts.net:9443'
    config = {'origin': origin, 'bind': primary.TAILSCALE_BIND, 'upstreamPort': 19444}
    token = 'a' * 43

    def test_native_secondary_relay_selects_the_per_connection_adapter(self):
        connection, local, package, verify = Mock(), Mock(), Mock(), Mock()
        with (patch.object(relay.tailscale, 'inherited_connection', return_value=nullcontext(connection)) as inherited,
              patch.object(relay, 'hold_configured_secondary_package', return_value=nullcontext((local,package,verify))),
              patch.object(relay, 'admit_secondary', return_value=9443) as admission,
              patch.object(relay.tailscale, 'relay') as forward):
            self.assertEqual(relay.run_secondary_relay(), 0)
            inherited.assert_called_once_with(native_accept=True)
            admission.assert_called_once_with(connection,package=package,verify_package=verify,
                                              inspect_primary=local.inspect_local_startup_owner)
            forward.assert_called_once_with(connection,9443)

    def test_unavailable_current_native_peer_status_is_redacted_and_never_relays(self):
        output = StringIO()
        with (patch.object(relay.tailscale, 'inherited_connection', return_value=nullcontext(Mock())),
              patch.object(relay, 'hold_configured_secondary_package', return_value=nullcontext((Mock(), Mock(), Mock()))),
              patch.object(relay, 'admit_secondary', side_effect=relay.tailscale.CurrentPeerStatusUnavailable('private')),
              patch.object(relay.tailscale, 'relay') as forward, redirect_stderr(output)):
            self.assertEqual(relay.run_secondary_relay(), 1)
            forward.assert_not_called()
        self.assertEqual(output.getvalue(), 'Tailscale recovery could not read the bounded current peer status.\n')

    def test_native_commands_dispatch_only_their_fixed_socket_modes(self):
        with (patch.object(secondary, 'run_secondary_edge', return_value=0) as edge,
              patch.object(startup, 'run_startup_proof_broker', return_value=0) as broker,
              patch.object(relay, 'run_secondary_relay', return_value=0) as relay_mode,
              patch.object(installer, 'run_secondary_install', return_value=0) as install,
              patch.object(startup, 'run_secondary_public_renewal', return_value=0) as renew,
              patch.object(provision, 'run_secondary_setup', return_value=0) as setup):
            self.assertEqual(runtime.main(['--recovery-secondary-https-edge']), 0)
            edge.assert_called_once_with()
            broker.assert_not_called()
            self.assertEqual(runtime.main(['--recovery-secondary-proof-broker']), 0)
            broker.assert_called_once_with()
            self.assertEqual(runtime.main(['--relay-recovery-secondary-tailscale']), 0)
            relay_mode.assert_called_once_with()
            self.assertEqual(runtime.main(['--activate-secondary-tailscale-recovery']), 0)
            install.assert_called_once_with()
            install.reset_mock()
            self.assertEqual(runtime.main(['--resume-secondary-tailscale-recovery']), 0)
            install.assert_called_once_with(resume=True)
            self.assertEqual(runtime.main(['--request-secondary-recovery-certificate']), 0)
            renew.assert_called_once_with()
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                runtime.main(['--request-secondary-recovery-certificate', '--disk-path', '/'])
            renew.assert_called_once_with()
            renew.reset_mock()
            self.assertEqual(runtime.main(['--stage-secondary-recovery-certificate']), 0)
            renew.assert_called_once_with(stage=True)
            self.assertEqual(runtime.main(['--prepare-secondary-tailscale-recovery']), 0)
            setup.assert_called_once_with('prepare', None, None, None)
            setup.reset_mock()
            self.assertEqual(runtime.main(['--review-secondary-tailscale-recovery',
                                           '--secondary-provision-sha256', '1' * 64]), 0)
            setup.assert_called_once_with('review', '1' * 64, None, None)
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                runtime.main(['--approve-secondary-tailscale-recovery', '--secondary-provision-sha256', '1' * 64])
            self.assertEqual(setup.call_count, 1)
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                runtime.main(['--recovery-secondary-proof-broker', '--disk-path', '/'])
            broker.assert_called_once_with()

    def parse(self, path, *, method='GET', options=(), active=secondary.read_request):
        client, server = socket.socketpair()
        with client, server:
            lines = [f'{method} {path} HTTP/1.1', f'Host: {self.origin.removeprefix("https://")}', *options]
            if method == 'POST':
                lines += [f'Origin: {self.origin}', 'Content-Type: application/json', 'Content-Length: 2']
            body = '{}' if method == 'POST' else ''
            client.sendall(('\r\n'.join(lines) + '\r\n\r\n' + body).encode())
            return active(server, self.config, time.monotonic() + 2)

    def test_remote_route_passes_its_own_cookie_and_never_forwards_primary_cookie(self):
        scoped = primary.SECONDARY_COOKIE_NAMES[0] + '=' + self.token
        local = primary.COOKIE_NAMES[0] + '=' + self.token
        method, route, headers, body = self.parse(primary.API + '/session',
                                                   options=(f'Cookie: {local}; {scoped}',))
        self.assertEqual((method, route, body), ('GET', primary.API + '/session', b''))
        self.assertEqual(headers['Cookie'], scoped)
        self.assertNotIn('Cookie', self.parse(primary.API + '/session', options=(f'Cookie: {local}',))[2])

    def test_secondary_rejects_primary_routes_and_return_probe(self):
        for path in ('/handoff-status', '/unrecognized'):
            with self.subTest(path=path), self.assertRaises(LookupError):
                self.parse(primary.API + path)
        with self.assertRaises(ValueError):
            self.parse(primary.API + '/challenge', method='POST',
                       options=('X-Orbis-Sentinel-Return-Probe: abcd',))
        any_primary_status = self.parse(primary.API + '/status', active=primary._request)
        self.assertEqual(any_primary_status[1], primary.API + '/status')
        for path in (primary.BASE + '/', primary.ASSETS + 'recovery.js', primary.API + '/options',
                     primary.API + '/status', primary.API + '/progress'):
            with self.subTest(path=path):
                self.assertEqual(self.parse(path)[1], path)

    def test_cookie_response_scope_and_browser_protections_are_exact(self):
        value = f'{primary.SECONDARY_COOKIE_NAMES[0]}={self.token}; Path=/; SameSite=Strict; Secure; HttpOnly; Max-Age=3600'
        self.assertEqual(primary._response_cookies([value], primary.SECONDARY_COOKIE_NAMES), [value])
        with self.assertRaises(ValueError):
            primary._response_cookies([value])
        with self.assertRaises(ValueError):
            primary._response_cookies([value + '; Domain=example.ts.net'], primary.SECONDARY_COOKIE_NAMES)
        with self.assertRaises(ValueError):
            primary._response_cookies([value, value], primary.SECONDARY_COOKIE_NAMES)

    def test_secondary_dynamic_identity_rejects_a_static_account_with_its_name(self):
        database = b'orbis-sentinel-secondary-https:x:1001:1001::/nonexistent:/usr/sbin/nologin\n'
        with patch.object(primary, 'open', mock_open(read_data=database), create=True):
            primary.dynamic_identity(61184, 61185)
            with self.assertRaises(ValueError):
                primary.dynamic_identity(61184, 61185, principal=primary.SECONDARY_PRINCIPAL)

    def test_signed_health_worker_passes_only_the_exact_dynamic_identity(self):
        principal = HEALTH_SERVICE.removesuffix('.service')
        with patch.object(primary, 'open', mock_open(read_data=b''), create=True):
            primary.dynamic_identity(61184, 61184, principal=principal)
            with self.assertRaises(ValueError):
                primary.dynamic_identity(61183, 61184, principal=principal)
            with self.assertRaises(ValueError):
                primary.dynamic_identity(61184, 61184, principal=principal + '-other')

        for path, row in (('/etc/passwd', f'{principal}:x:1001:1001::/nonexistent:/usr/sbin/nologin\n'),
                          ('/etc/passwd', 'other-user:x:61184:1001::/nonexistent:/usr/sbin/nologin\n'),
                          ('/etc/group', 'other-group:x:61184:\n')):
            with (self.subTest(path=path, row=row),
                  patch.object(primary, 'open', side_effect=lambda name, mode:
                               BytesIO(row.encode() if name == path else b''), create=True),
                  self.assertRaises(ValueError)):
                primary.dynamic_identity(61184, 61184, principal=principal)

    def test_forwarding_refuses_pending_backend_primary_endpoint_and_unreviewed_route(self):
        route = primary.API + '/session'
        with patch.object(secondary, '_upstream') as forward:
            with self.assertRaises(ValueError):
                secondary.forward(self.config, None, 'GET', route, {}, b'')
            backend = primary.BackendTLS.__new__(primary.BackendTLS)
            with self.assertRaises(ValueError):
                secondary.forward({**self.config, 'upstreamPort': 9444}, backend, 'GET', route, {}, b'')
            with self.assertRaises(ValueError):
                secondary.forward(self.config, backend, 'GET', primary.API + '/handoff-status', {}, b'')
            forward.assert_not_called()
            secondary.forward(self.config, backend, 'GET', route, {}, b'')
        self.assertEqual(forward.call_args.kwargs,
                         {'routes': primary.SECONDARY_ROUTES, 'cookie_names': primary.SECONDARY_COOKIE_NAMES})

    def test_entry_requires_fixed_descriptor_and_live_credentials_before_wrapping_the_socket(self):
        environment = {'LISTEN_PID': str(secondary.os.getpid()), 'LISTEN_FDS': '1',
                       'LISTEN_FDNAMES': primary.FD_NAME}
        with (patch.dict(secondary.os.environ, environment),
              patch.object(credentials, 'hold_secondary_credentials', side_effect=ValueError) as acquire,
              patch.object(secondary.socket, 'socket') as inherited):
            self.assertEqual(secondary.run_secondary_edge(), 1)
            acquire.assert_not_called()
            secondary.os.environ['LISTEN_FDNAMES'] = namespace(NAME).descriptor
            self.assertEqual(secondary.run_secondary_edge(), 1)
            acquire.assert_called_once_with(hold_broker_activation)
            inherited.assert_not_called()

    def test_authorized_edge_uses_only_its_inherited_descriptor_and_scoped_backend(self):
        environment = {'LISTEN_PID': str(secondary.os.getpid()), 'LISTEN_FDS': '1',
                       'LISTEN_FDNAMES': namespace(NAME).descriptor}
        stop = Mock()
        stop.is_set.side_effect = (False, True)
        inherited, server = Mock(), Mock()
        received = SimpleNamespace(config=self.config, context=object(), backend=object())
        with (patch.dict(secondary.os.environ, environment), patch.object(secondary.threading, 'Event', return_value=stop),
              patch.object(credentials, 'hold_secondary_credentials', return_value=nullcontext(received)),
              patch.object(secondary.socket, 'socket', return_value=nullcontext(inherited)) as wrap,
              patch.object(secondary, 'SecondaryEdgeServer', return_value=nullcontext(server)) as listen,
              patch.object(secondary.os, 'set_inheritable') as cloexec,
              patch.object(secondary.signal, 'signal')):
            self.assertEqual(secondary.run_secondary_edge(), 0)
            self.assertTrue(all(name not in secondary.os.environ for name in environment))
        wrap.assert_called_once_with(fileno=3)
        cloexec.assert_called_once_with(3, False)
        listen.assert_called_once_with(inherited, config=received.config, context=received.context, backend=received.backend)
        server.handle_request.assert_called_once_with()
