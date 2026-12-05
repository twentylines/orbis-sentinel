"""Tailscale recovery verification keeps policy and transport decisions independent."""

from contextlib import nullcontext, redirect_stderr, redirect_stdout
from ipaddress import ip_address
import io
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from unittest import TestCase, mock, skipUnless
from urllib.parse import parse_qs, urlsplit

from orbis_sentinel import recovery_https_edge as edge, recovery_tailscale as tailscale, runtime
from orbis_sentinel.bootstrap_source import decode, digest, encoded
from test_recovery_https_edge import FixtureListener


TAG = 'tag:recovery'
ADMIN = 'first@example.test'
SECOND_ADMIN = 'second@example.test'
DENIED = 'control@example.test'
HOST = 'recovery.example.ts.net'
IPV4 = '100.64.1.2'
IPV6 = 'fd7a:115c:a1e0::1'
PORT = 9443
CONFIG = {'tailnet': 'example.test', 'nodeId': 'nTest', 'tag': TAG}
NODE_KEY = 'nodekey:' + 'a' * 64
ADDRESSES = frozenset(map(ip_address, (IPV4, IPV6)))
ADMINS = frozenset({ADMIN, SECOND_ADMIN})
ADMIN_IDS = {ADMIN: 501, SECOND_ADMIN: 502}


def policy():
    grant = {'src': ['group:recovery'], 'dst': [TAG], 'ip': [f'tcp:{PORT}']}
    return {'groups': {'group:recovery': sorted(ADMINS)}, 'grants': [grant]}


def policy_devices():
    return [
        {'user': login, 'nodeId': f'nPolicyTest{index}', 'nodeKey': 'nodekey:' + str(index) * 64,
         'authorized': True, 'isExternal': False,
         'addresses': [f'100.64.2.{index}', f'fd7a:115c:a1e0::a{index}']}
        for index, login in enumerate((ADMIN, SECOND_ADMIN, DENIED, ADMIN), start=1)
    ]


def status():
    addresses = [IPV4, IPV6]
    return {
        'BackendState': 'Running', 'TUN': False, 'AuthURL': '', 'CertDomains': [HOST], 'TailscaleIPs': addresses,
        'HaveNodeKey': True,
        'CurrentTailnet': {'Name': CONFIG['tailnet'], 'MagicDNSSuffix': 'example.ts.net', 'MagicDNSEnabled': True},
        'Self': {'ID': CONFIG['nodeId'], 'Tags': [TAG], 'DNSName': HOST + '.', 'TailscaleIPs': addresses,
                 'PublicKey': NODE_KEY, 'Online': True},
    }


def serve():
    return {'TCP': {str(PORT): {'TCPForward': f'127.0.0.1:{PORT}'}}}


def gated_configuration(port):
    hashes = dict.fromkeys(('generation', 'receiptSha256', 'certificateSha256', 'profileSha256'), 'a' * 64)
    return {
        **CONFIG, 'schema': tailscale.GATED_SCHEMA, 'installationId': 'b' * 64, 'edge': hashes,
        'administrators': sorted(ADMINS), 'administratorIds': ADMIN_IDS, 'denied': [DENIED], 'relayPort': port,
    }


def approved_peer():
    return {
        'Node': {'User': 501, 'Name': 'administrator.example.ts.net.', 'Key': 'nodekey:' + 'd' * 64,
                 'Addresses': ['100.64.1.23/32'], 'StableID': 'nAdminFixture', 'MachineAuthorized': True},
        'UserProfile': {'LoginName': ADMIN, 'ID': 501},
    }


def listener(address='127.0.0.1'):
    result = FixtureListener(socket.AF_INET, socket.SOCK_STREAM)
    result.settimeout(3)
    result.bind((address, 0))
    result.listen(16)
    return result


class TailnetPolicyTests(TestCase):
    def verify(self, value):
        return tailscale.verify_policy(value, addresses=ADDRESSES, tag=TAG, port=PORT, administrators=ADMINS)

    def test_joint_grants_and_acl_parse_other_ports_protocols_and_destinations(self):
        value = policy()
        value['acls'] = [
            {'action': 'accept', 'src': ['*'], 'dst': ['*:22,9900-9999']},
            {'action': 'accept', 'src': ['*'], 'dst': [f'tag:unrelated:{PORT}']},
            {'action': 'accept', 'src': ['*'], 'dst': [f'autogroup:internet:{PORT}']},
            {'action': 'accept', 'src': ['*'], 'proto': 'udp', 'dst': ['*:*']},
            {'action': 'accept', 'src': [ADMIN], 'dst': [f'[{IPV6}]:{PORT}']},
        ]
        value['grants'].append({'src': ['*'], 'dst': ['*'], 'app': {'example.test/cap/application': []}})
        self.verify(value)
        value['grants'].clear()
        with self.assertRaises(ValueError):
            self.verify(value)

    def test_joint_grants_and_acl_reject_wildcard_alternative_overlaps(self):
        cases = (
            ('*', f'tcp:{PORT}'),
            ('autogroup:tagged', f'6:{PORT}'),
            ('100.64.0.0/10', '*'),
            ('fd7a:115c:a1e0::/48', 'tcp:9000-9999'),
            ('::ffff:100.64.0.0/106', 'tcp:*'),
            ('recovery-alias', 'tcp:*'),
            ('ipset:unresolved', 'tcp:*'),
        )
        for target, capability in cases:
            with self.subTest(target=target):
                value = policy()
                value['hosts'] = {'recovery-alias': IPV4}
                value['grants'].append({'src': [DENIED], 'dst': [target], 'ip': [capability]})
                with self.assertRaises(ValueError):
                    self.verify(value)
        value = policy()
        value['acls'] = [{'action': 'accept', 'src': ['*'], 'dst': ['*:*']}]
        with self.assertRaises(ValueError):
            self.verify(value)

    def test_named_app_service_on_the_recovery_port_stays_separate(self):
        value = policy()
        app = {'src': ['autogroup:member'], 'dst': ['svc:orbis-test-app'], 'ip': [f'tcp:{PORT}']}
        value['grants'].append(app)
        self.verify(value)

        # An administrator grant to only the Service cannot qualify the node.
        without_recovery_grant = {**value, 'grants': [{**app, 'src': sorted(ADMINS)}]}
        with self.assertRaises(ValueError):
            self.verify(without_recovery_grant)

        for target in (TAG, IPV4, 'svc:*', 'svc:orbis-test-app.', 'unresolved'):
            with self.subTest(target=target):
                mixed = {**value, 'grants': [value['grants'][0], {**app, 'dst': [*app['dst'], target]}]}
                with self.assertRaises(ValueError):
                    self.verify(mixed)

    def test_takes_literal_shortlist_and_rejects_dynamic_broad_sources(self):
        for source in ('autogroup:admin', '*', 'tag:another', 'group:unresolved', 'user:*@example.test'):
            with self.subTest(source=source):
                value = policy()
                value['grants'][0]['src'].append(source)
                with self.assertRaises(ValueError):
                    self.verify(value)
        value = policy()
        value['groups']['group:recovery'].append(DENIED)
        with self.assertRaises(ValueError):
            self.verify(value)

    def test_refuses_defaults_unsupported_rules_and_funnel_policy(self):
        for value in (
                {},
                {**policy(), 'externalTailnets': {}},
                {**policy(), 'acls': [{'action': 'accept', 'users': ['*'], 'ports': ['*:*']}]},
                {**policy(), 'nodeAttrs': [{'target': ['*'], 'attr': ['funnel']}]},
                {**policy(), 'nodeAttrs': [{'target': [IPV6], 'attr': ['https://tailscale.com/cap/ingress']}]},
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.verify(value)
        value = policy()
        value['nodeAttrs'] = [{'target': ['tag:unrelated'], 'attr': ['funnel']}]
        self.verify(value)

    def test_live_policy_uses_each_owned_source_with_only_same_family_destinations(self):
        body = encoded(policy())
        devices = policy_devices()
        owner_by_address = {item: device['user'] for device in devices for item in device['addresses']}
        tested = []

        def validator(tailnet, token, method, tests=None):
            if method == 'GET':
                return body, 'revision-one'
            self.assertEqual((tailnet, token, method), (CONFIG['tailnet'], 'fixture', 'POST'))
            requests = json.loads(tests)
            for request in requests:
                source = request['src']
                # The live provider can represent a login with IPv4, causing a
                # login-based IPv6 positive to fail even with a valid policy.
                if source not in owner_by_address:
                    return b'{"message":"test(s) failed"}', None
                action = 'accept' if owner_by_address[source] in ADMINS else 'deny'
                family = ip_address(source).version
                self.assertEqual(request, {'src': source, 'proto': 'tcp', action: [
                    f'{IPV4}:{PORT}' if family == 4 else f'[{IPV6}]:{PORT}',
                ]})
                tested.append(source)
            return b'', None

        refreshed = [{**value, 'lastSeen': 'later'} for value in reversed(devices)]
        responses = [(encoded({'devices': snapshot}), None) for snapshot in (devices, refreshed)]
        with (mock.patch.object(tailscale, '_control_request', side_effect=responses) as inventory,
              mock.patch.object(tailscale, '_policy_api', side_effect=validator) as api):
            result = tailscale._verify_active_policy(CONFIG, 'fixture', ADDRESSES, PORT, ADMINS, {DENIED})
        self.assertEqual(result, digest(body))
        self.assertCountEqual(tested, owner_by_address.keys())
        self.assertEqual([call.args[2] for call in api.call_args_list], ['GET', 'POST', 'GET'])
        expected = mock.call('fixture', 'GET', 'tailnet/example.test/devices?fields=all', limit=tailscale.MAX_POLICY)
        self.assertEqual(inventory.call_args_list, [expected, expected])

    def test_live_policy_refuses_provider_errors_and_changed_policy_or_device_ownership(self):
        body = encoded(policy())
        devices = policy_devices()
        changed = policy_devices()
        changed[0]['nodeKey'] = 'nodekey:' + 'b' * 64
        inventory = (encoded({'devices': devices}), None)
        for failed in ([(body, 'a'), (b'{"message":"test(s) failed"}', None)],
                       [(body, 'a'), (b'', None), (body, 'b')],
                       [(body, None)]):
            with (mock.patch.object(tailscale, '_control_request', return_value=inventory),
                  mock.patch.object(tailscale, '_policy_api', side_effect=failed), self.assertRaises(ValueError)):
                tailscale._verify_active_policy(CONFIG, 'fixture', ADDRESSES, PORT, ADMINS, {DENIED})
        with (mock.patch.object(tailscale, '_control_request', side_effect=[inventory, (encoded({'devices': changed}), None)]),
              mock.patch.object(tailscale, '_policy_api', side_effect=[(body, 'a'), (b'', None)]),
              self.assertRaisesRegex(ValueError, 'ownership changed')):
            tailscale._verify_active_policy(CONFIG, 'fixture', ADDRESSES, PORT, ADMINS, {DENIED})

    def test_live_policy_requires_eligible_sources_and_unique_addresses_for_every_role_and_family(self):
        body = encoded(policy())
        devices = policy_devices()
        for device_change in (
                {'addresses': [devices[2]['addresses'][0]]},
                {'addresses': [devices[0]['addresses'][0], devices[2]['addresses'][1]]},
                {'authorized': False}, {'isExternal': True}, {'tags': ['tag:client']}, {'nodeKey': None}):
            changed = [*devices[:2], {**devices[2], **device_change}, devices[3]]
            inventory = (encoded({'devices': changed}), None)
            with (self.subTest(device_change=device_change),
                  mock.patch.object(tailscale, '_control_request', return_value=inventory),
                  mock.patch.object(tailscale, '_policy_api', return_value=(body, 'a')) as api, self.assertRaises(ValueError)):
                tailscale._verify_active_policy(CONFIG, 'fixture', ADDRESSES, PORT, ADMINS, {DENIED})
            self.assertEqual(api.call_args_list, [mock.call(CONFIG['tailnet'], 'fixture', 'GET')])


class TailnetPolicyCredentialTests(TestCase):
    secret = 'synthetic-client-secret'
    config = {'clientId': 'fictitiousClient', 'clientSecret': secret}
    first_token = 'synthetic-access-token-one'
    response = {'access_token': first_token, 'token_type': 'Bearer', 'expires_in': 3600}

    def test_existing_bearer_works_without_contacting_oauth_endpoint(self):
        with mock.patch.object(tailscale, '_request') as request:
            token = tailscale._policy_credential(b'synthetic-fixed-bearer\n')
            self.assertEqual(token(), 'synthetic-fixed-bearer')
            request.assert_not_called()

    def test_issues_and_refreshes_minimum_scope_tokens(self):
        second_token = 'synthetic-access-token-two'
        scope = ' '.join(reversed(tailscale.POLICY_SCOPES))
        replies = [(encoded(self.response), None),
                   (encoded({**self.response, 'access_token': second_token, 'scope': scope}), None)]
        with (mock.patch.object(tailscale, '_request', side_effect=replies) as request,
              mock.patch.object(tailscale, 'HTTPSConnection') as https,
              mock.patch.object(tailscale.time, 'monotonic', side_effect=[100, 150, 3670])):
            token = tailscale._policy_credential(encoded(self.config))
            request.assert_not_called()
            self.assertEqual(token(), self.first_token)
            self.assertEqual(token(), self.first_token)
            self.assertEqual(token(), second_token)
        self.assertEqual(request.call_count, 2)
        for call in request.call_args_list:
            self.assertEqual(call.args, (https.return_value, 'POST', '/api/v2/oauth/token'))
            self.assertEqual(call.kwargs['headers'], {
                'Accept': 'application/json', 'Content-Type': 'application/x-www-form-urlencoded',
            })
            self.assertEqual(parse_qs(call.kwargs['body'].decode('ascii')), {
                'grant_type': ['client_credentials'], 'client_id': [self.config['clientId']],
                'client_secret': [self.secret], 'scope': ['policy_file:read devices:core:read devices:posture_attributes:read'],
            })
        self.assertEqual(https.call_count, 2)
        for call in https.call_args_list:
            self.assertEqual(call.args, ('api.tailscale.com',))
            self.assertTrue(call.kwargs['context'].check_hostname)
            self.assertEqual(call.kwargs['context'].verify_mode, ssl.CERT_REQUIRED)

    def test_refuses_broader_tokens_and_invalid_credentials_without_fallback(self):
        for change in ({'scope': 'all'}, {'scope': 'policy_file:read'}, {'expires_in': 0},
                       {'expires_in': True}, {'token_type': 'Basic'}, {'access_token': 'malformed\ntoken'}):
            with (self.subTest(change=change),
                  mock.patch.object(tailscale, '_request', return_value=(encoded({**self.response, **change}), None)),
                  self.assertRaisesRegex(ValueError, 'scoped recovery-policy credential')):
                tailscale._policy_credential(encoded(self.config))()
        for credentials in ({**self.config, 'tokenUrl': 'https://unrelated.example.test'}, {'clientId': 'only'},
                            {**self.config, 'clientSecret': 'with\nnewline'}, {**self.config, 'clientId': '../other'}):
            with (self.subTest(credentials=credentials), mock.patch.object(tailscale, '_request') as request,
                  self.assertRaisesRegex(ValueError, 'invalid shape')):
                tailscale._policy_credential(encoded(credentials))
                request.assert_not_called()

    def test_refresh_refusal_cannot_send_old_token(self):
        replies = [(encoded(self.response), None), OSError('provider unavailable')]
        with (mock.patch.object(tailscale, '_request', side_effect=replies) as request,
              mock.patch.object(tailscale.time, 'monotonic', side_effect=[0, 3600])):
            token = tailscale._policy_credential(encoded(self.config))
            self.assertEqual(token(), self.first_token)
            with self.assertRaisesRegex(OSError, 'provider unavailable'):
                token()
        self.assertEqual(request.call_count, 2)


class TailnetTransportTests(TestCase):
    def test_local_api_accepts_unconfigured_serve_null_only_for_serve_configuration(self):
        directory = mock.sentinel.directory
        peer = (11, 12, 13)
        connection = mock.Mock(identity=peer)
        with (mock.patch.object(tailscale, '_LocalConnection', return_value=connection),
              mock.patch.object(tailscale, '_request', return_value=(b'null\n', None)) as request):
            self.assertEqual(tailscale._local(directory, 'serve-config'), (None, peer))
            request.assert_called_once_with(connection, 'GET', '/localapi/v0/serve-config',
                headers={'Sec-Tailscale': 'localapi', 'Accept': 'application/json'}, limit=tailscale.MAX_LOCAL)
            for endpoint in ('status?peers=false', 'prefs'):
                with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                    tailscale._local(directory, endpoint)
            for body in (b'', b'[]', b'"null"', b'null{}', b'null\v'):
                request.return_value = body, None
                with self.subTest(body=body), self.assertRaises(ValueError):
                    tailscale._local(directory, 'serve-config')

    def test_active_observer_still_refuses_unconfigured_serve(self):
        connection = mock.Mock(identity=(11, 12, 13))
        responses = [(encoded(status()), None), (b'null\n', None)]
        with (mock.patch.object(tailscale, '_LocalConnection', return_value=connection),
              mock.patch.object(tailscale, '_request', side_effect=responses), self.assertRaises(ValueError)):
            tailscale._observe_node(mock.sentinel.directory, CONFIG, HOST, PORT)

    def test_dedicated_node_has_pinned_identity_and_private_addresses(self):
        self.assertEqual(tailscale._node_details(status(), CONFIG, HOST), (ADDRESSES, NODE_KEY))
        for replacement in (
                {'TUN': True},
                {'BackendState': 'Stopped'},
                {'CertDomains': ['dashboard.example.ts.net']},
                {'TailscaleIPs': ['203.0.113.5']},
                {'CurrentTailnet': {**status()['CurrentTailnet'], 'Name': 'other.test'}},
                {'Self': {**status()['Self'], 'Tags': [TAG, 'tag:unrelated']}},
                {'Self': {**status()['Self'], 'CapMap': {'funnel': None}}},
        ):
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                tailscale._node_details({**status(), **replacement}, CONFIG, HOST)

    def test_control_plane_binds_online_local_peer_to_approved_persistent_device(self):
        device = {'nodeId': CONFIG['nodeId'], 'nodeKey': NODE_KEY, 'name': HOST, 'tags': [TAG],
                  'authorized': True, 'isExternal': False, 'isEphemeral': False, 'addresses': [IPV6, IPV4]}
        with mock.patch.object(tailscale, '_control_request', return_value=(encoded(device), None)) as request:
            tailscale._verify_control_node(CONFIG, 'fixture', HOST, ADDRESSES, NODE_KEY)
        request.assert_called_once_with('fixture', 'GET', 'device/nTest', limit=tailscale.MAX_LOCAL)
        for change in ({'authorized': False}, {'isExternal': True}, {'isEphemeral': True},
                       {'nodeKey': 'nodekey:' + 'b' * 64}, {'addresses': [IPV6]}):
            with mock.patch.object(tailscale, '_control_request', return_value=(encoded({**device, **change}), None)):
                with self.assertRaises(ValueError):
                    tailscale._verify_control_node(CONFIG, 'fixture', HOST, ADDRESSES, NODE_KEY)

    def test_serve_accepts_exact_raw_local_tls_and_refuses_other_endpoints(self):
        tailscale._check_serve(serve(), PORT)
        for change in (
                {'AllowFunnel': {f'{HOST}:{PORT}': True}},
                {'Web': {HOST: {'Proxy': 'http://localhost/'}}},
                {'Foreground': {'candidate': serve()}},
                {'Services': {'svc:foreign': serve()}},
                {'TCP': {str(PORT): {'TCPForward': f'127.0.0.1:{PORT}', 'TerminateTLS': HOST}}},
                {'TCP': {str(PORT): {'TCPForward': f'127.0.0.1:{PORT}', 'ProxyProtocol': 2}}},
                {'TCP': {str(PORT): {'TCPForward': f'0.0.0.0:{PORT}'}}},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                tailscale._check_serve({**serve(), **change}, PORT)

    def test_observer_rejects_daemon_swap(self):
        with mock.patch.object(tailscale, '_local', side_effect=[(status(), (1, 12, 100)), (serve(), (1, 12, 101))]):
            with self.assertRaises(ValueError):
                tailscale._observe_node(object(), CONFIG, HOST, PORT)

    def test_native_certificate_reader_requests_only_the_held_recovery_certificate(self):
        binding = {**CONFIG, 'relayPort': PORT + 2}
        profile = {'origin': f'https://{HOST}:{PORT}', 'bind': '127.0.0.2', 'upstreamPort': PORT + 1}
        key = b'-----BEGIN EC PRIVATE KEY-----\nYWJj\n-----END EC PRIVATE KEY-----\n'
        cert = b'-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n'
        identity = (1, 3, 25)
        route = identity, ADDRESSES, NODE_KEY
        daemon = mock.Mock()
        connection = mock.Mock(identity=identity)
        with (mock.patch.object(tailscale, 'PrivateDirectory', return_value=nullcontext(daemon)),
              mock.patch.object(tailscale, '_observe_node', return_value=route) as observe,
              mock.patch.object(tailscale, '_LocalConnection', return_value=connection) as opened,
              mock.patch.object(tailscale, '_request', return_value=(key + cert, None)) as request):
            self.assertEqual(tailscale.request_recovery_certificate(binding, profile), key + cert)
            opened.assert_called_once_with(daemon, timeout=tailscale.CERTIFICATE_TIMEOUT)
            request.assert_called_once_with(
                connection, 'GET', f'/localapi/v0/cert/{HOST}?type=pair&min_validity=168h',
                headers={'Sec-Tailscale': 'localapi', 'Accept': 'application/x-pem-file'},
                limit=tailscale.MAX_CERTIFICATE_PAIR)
            self.assertEqual(observe.call_count, 2)
            expected_node = tailscale._node_observation_sha256(binding['nodeId'], ADDRESSES, NODE_KEY)
            request.reset_mock()
            with self.assertRaisesRegex(ValueError, 'identity changed before requesting'):
                tailscale.request_recovery_certificate(binding, profile, expected_node_sha256='f' * 64)
            with self.assertRaisesRegex(ValueError, 'approved Tailscale recovery daemon'):
                tailscale.request_recovery_certificate(binding, profile, expected_node_sha256=expected_node,
                                                       expected_peer_pid=identity[2] + 1)
            request.assert_not_called()
            self.assertEqual(tailscale.request_recovery_certificate(binding, profile,
                                                                    expected_node_sha256=expected_node,
                                                                    expected_peer_pid=identity[2]), key + cert)
            request.assert_called_once()
            self.assertEqual(tailscale.split_certificate_pair(key + cert), (cert, key))
            for replacement in (cert, cert + key, key + cert + key, key * 8192):
                with self.subTest(length=len(replacement)), self.assertRaises(ValueError):
                    tailscale.split_certificate_pair(replacement)
            connection.identity = (1, 3, 26)
            with self.assertRaisesRegex(ValueError, 'daemon changed'):
                tailscale.request_recovery_certificate(binding, profile)
            connection.identity = identity
            observe.side_effect = [route, (identity, ADDRESSES, 'nodekey:' + 'b' * 64)]
            with self.assertRaisesRegex(ValueError, 'daemon changed'):
                tailscale.request_recovery_certificate(binding, profile)

    def test_installed_verifier_rechecks_the_protected_loopback_transport_and_route(self):
        reference = dict.fromkeys(('generation', 'receiptSha256', 'certificateSha256', 'profileSha256'), 'a' * 64)
        installation = 'b' * 64
        target = {
            **CONFIG, 'schema': tailscale.SCHEMA, 'edge': reference, 'installationId': installation,
            'administrators': sorted(ADMINS), 'denied': [DENIED],
        }
        private, daemon, package_check = mock.Mock(), mock.Mock(), mock.Mock()
        document = mock.Mock(body=encoded(target))
        token = mock.Mock(body=b'synthetic-fixture-value\n')
        profile = {'origin': f'https://{HOST}:{PORT}', 'bind': '127.0.0.1'}
        edge = SimpleNamespace(package=object(), request={'mode': 'import', 'profile': profile}, probe=mock.Mock())
        route = ((1, 12, 100), ADDRESSES, NODE_KEY)
        private_path = '/private/synthetic-recovery-spec'
        for readings, succeeds in (([route, route], True), ([route, ((1, 12, 101), ADDRESSES, NODE_KEY)], False)):
            with (mock.patch.object(tailscale, 'PrivateDirectory', side_effect=[nullcontext(private), nullcontext(daemon)]),
                  mock.patch.object(tailscale, 'PrivateFile', side_effect=[nullcontext(document), nullcontext(token)]),
                  mock.patch.object(tailscale, 'held_public_edge', return_value=nullcontext(edge)) as retained,
                  mock.patch.object(tailscale, 'EdgeSystem') as system,
                  mock.patch.object(tailscale, '_observe_node', side_effect=readings) as observe,
                  mock.patch.object(tailscale, '_verify_control_node') as control,
                  mock.patch.object(tailscale, '_verify_active_policy', return_value='c' * 64) as active):
                if succeeds:
                    self.assertEqual(tailscale.run(private_path, verify_package=package_check), {
                        'schema': tailscale.RESULT, 'observed': True, 'policySha256': 'c' * 64,
                        'edgeReceiptSha256': reference['receiptSha256'],
                    })
                else:
                    with self.assertRaisesRegex(ValueError, 'route changed'):
                        tailscale.run(private_path, verify_package=package_check)
                retained.assert_called_once_with(reference, installation, package_check)
                self.assertEqual(system.return_value.observe_socket.call_count, 2 if succeeds else 1)
                self.assertEqual(observe.call_count, 2)
                control.assert_called_once_with(target, 'synthetic-fixture-value', HOST, ADDRESSES, NODE_KEY)
                active.assert_called_once_with(target, 'synthetic-fixture-value', ADDRESSES, PORT, ADMINS, {DENIED})

    def test_parser_dispatches_only_its_own_private_input(self):
        private_path = '/private/synthetic-recovery-spec'
        with mock.patch.object(runtime, '_verify_recovery_tailscale', return_value=0) as verify:
            self.assertEqual(runtime.main(['--verify-recovery-tailscale', private_path]), 0)
            verify.assert_called_once_with(private_path)
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                runtime.main(['--verify-recovery-tailscale', private_path, '--host-copy-sha256', 'a' * 64])
            verify.assert_called_once()

    def test_cli_emits_only_observation_and_uses_attested_read_owner(self):
        private_path = '/private/synthetic-recovery-spec'
        result = {'schema': tailscale.RESULT, 'observed': True}
        runner = mock.Mock()
        runner.run.return_value = result
        verify = mock.Mock()
        with mock.patch.object(runtime, '_held_recovery_writer') as owner, redirect_stdout(io.StringIO()) as output:
            owner.return_value.__enter__.return_value = (runner, verify)
            self.assertEqual(runtime._verify_recovery_tailscale(private_path), 0)
            owner.assert_called_once_with('recovery_tailscale')
            runner.run.assert_called_once_with(private_path, verify_package=verify)
            self.assertEqual(decode(output.getvalue()), result)


class TailnetAdmissionTests(TestCase):
    def test_native_per_connection_adapter_requires_the_exact_systemd_descriptor_name(self):
        inherited = {'LISTEN_PID': str(os.getpid()), 'LISTEN_FDS': '1', 'LISTEN_FDNAMES': 'connection'}
        with (mock.patch.dict(os.environ, inherited, clear=True),
              mock.patch.object(tailscale.os, 'set_inheritable') as inheritable,
              mock.patch.object(tailscale.socket, 'socket') as socket_factory):
            with self.assertRaises(ValueError):
                with tailscale.inherited_connection():
                    self.fail('generic adapter accepted the native descriptor')
            with tailscale.inherited_connection(native_accept=True) as connection:
                self.assertIs(connection, socket_factory.return_value.__enter__.return_value)
                self.assertTrue(set(inherited).isdisjoint(os.environ))
            inheritable.assert_called_once_with(3, False)
            socket_factory.assert_called_once_with(fileno=3)

        for change in ({'LISTEN_PID':'0'}, {'LISTEN_FDS':'2'}, {'LISTEN_FDNAMES':tailscale.RELAY_FD_NAME},
                       {'LISTEN_FDNAMES':'connection:unknown'}):
            with (self.subTest(change=change), mock.patch.dict(os.environ, inherited | change, clear=True),
                  mock.patch.object(tailscale.socket, 'socket') as opened):
                with self.assertRaises(ValueError), tailscale.inherited_connection(native_accept=True):
                    self.fail('invalid accepted descriptor reached the relay')
                opened.assert_not_called()

    def test_renewed_transport_still_requires_the_current_relay_and_peer_admission(self):
        config = gated_configuration(9445)
        profile = {'bind': tailscale.FALLBACK_LOOPBACK, 'origin': f'https://{HOST}:{PORT}', 'upstreamPort': 9444}
        node = {key: config[key] for key in ('tailnet', 'nodeId', 'tag', 'relayPort')}
        successor = SimpleNamespace(package=object(), request={'profile': profile, 'mode': 'import', 'tailscale': node},
                                    reference={**config['edge'], 'generation': 'd' * 64})
        document, daemon, connection = mock.Mock(body=encoded(config)), mock.Mock(), mock.Mock()
        verify = mock.Mock()
        with (mock.patch.object(tailscale, 'PrivateDirectory', side_effect=lambda _: nullcontext(daemon)),
              mock.patch.object(tailscale, 'PrivateFile', return_value=nullcontext(document)),
              mock.patch.object(tailscale, 'held_tailscale_public_edge', side_effect=lambda *_: nullcontext(successor)) as retain,
              mock.patch.object(tailscale, 'EdgeSystem') as system,
              mock.patch.object(tailscale, '_authorize_connection') as authorize):
            self.assertEqual(tailscale.admit('/protected/fixture', connection, verify_package=verify), PORT)
            retain.assert_called_once_with(config['edge'], config['installationId'], verify)
            authorize.assert_called_once_with(connection, daemon, config, urlsplit(profile['origin']))
            self.assertEqual(system.return_value.observe_socket.call_count, 2)
            authorize.side_effect = ValueError('Denied peer')
            with self.assertRaisesRegex(ValueError, 'Denied peer'):
                tailscale.admit('/protected/fixture', connection, verify_package=verify)
            authorize.reset_mock()
            successor.request['tailscale'] = {**node, 'relayPort': 9446}
            with self.assertRaises(ValueError):
                tailscale.admit('/protected/fixture', connection, verify_package=verify)
            authorize.assert_not_called()

    def test_gated_selection_requires_stable_users_and_an_isolated_fallback(self):
        value = gated_configuration(9444)
        self.assertEqual(tailscale._check_configuration(encoded(value))[0], value)
        for changes in ({'administratorIds': {ADMIN: 501, SECOND_ADMIN: 501}},
                        {'administratorIds': {ADMIN: 501, SECOND_ADMIN: True}},
                        {'relayPort': 443}, {'schema': tailscale.SCHEMA}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                tailscale._check_configuration(encoded({**value, **changes}))
        profile = {'bind': '127.0.0.1', 'origin': f'https://{HOST}:{PORT}', 'upstreamPort': 9445}
        binding = {key: value[key] for key in ('tailnet', 'nodeId', 'tag', 'relayPort')}
        retained = SimpleNamespace(request={'profile': profile, 'mode': 'import', 'tailscale': binding})
        with self.assertRaises(ValueError):
            tailscale._selected_origin(retained, value)
        profile['bind'] = '127.0.0.2'
        self.assertEqual(tailscale._selected_origin(retained, value).port, PORT)
        for port in (PORT, profile['upstreamPort']):
            with self.assertRaises(ValueError):
                tailscale._selected_origin(retained, {**value, 'relayPort': port})
        with self.assertRaises(ValueError):
            tailscale._check_serve(serve(), PORT, relay_port=9444)
        tailscale._check_serve({'TCP': {str(PORT): {'TCPForward': '127.0.0.1:9444'}}}, PORT, relay_port=9444)

    def test_only_enrolled_user_id_of_current_owned_peer_can_enter(self):
        tailscale._approved_peer(approved_peer(), ADMIN_IDS, NODE_KEY, HOST)
        for key, change in (
                ('UserProfile', {'LoginName': DENIED}), ('UserProfile', {'ID': 999}),
                ('Node', {'User': 502}), ('Node', {'MachineAuthorized': False}),
                ('Node', {'Tags': ['tag:shared']}), ('Node', {'Sharer': 900}),
                ('Node', {'Name': 'other.foreign.ts.net.'}), ('Node', {'Expired': True}),
                ('Node', {'UnsignedPeerAPIOnly': True}), ('Node', {'Addresses': ['203.0.113.4/32']}),
                ('Node', {'Key': NODE_KEY})):
            with self.subTest(change=change), self.assertRaises(ValueError):
                reply = approved_peer()
                reply[key].update(change)
                tailscale._approved_peer(reply, ADMIN_IDS, NODE_KEY, HOST)

    def test_gated_daemon_has_no_subnets_or_alternate_administration(self):
        prefs = {'ControlURL': 'https://controlplane.tailscale.com', 'WantRunning': True, 'LoggedOut': False,
                 'RouteAll': False, 'CorpDNS': False, 'RunSSH': False, 'RunWebClient': False}
        tailscale._check_dedicated_preferences(prefs)
        for change in ({'AdvertiseRoutes': ['127.0.0.0/8']}, {'RunSSH': True}, {'OperatorUser': 'fixture'},
                       {'AdvertiseServices': ['svc:unexpected']}, {'CorpDNS': True},
                       {'AppConnector': {'Advertise': True}}, {'ControlURL': 'https://other.example.test'}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                tailscale._check_dedicated_preferences({**prefs, **change})

    def test_kernel_proxy_tuple_is_checked_before_whois_and_before_any_bytes_are_consumed(self):
        daemon = object()
        identity = (1, 12, 100)
        observation = identity, ADDRESSES, NODE_KEY
        origin = urlsplit(f'https://{HOST}:{PORT}')
        with listener() as relay:
            cfg = gated_configuration(relay.getsockname()[1])
            with socket.create_connection(relay.getsockname(), timeout=2) as sender:
                connection, peer = relay.accept()
                with FixtureListener(fileno=connection.detach()) as connection:
                    message = b'opaque first TLS octets'
                    sender.sendall(message)
                    with (mock.patch.object(tailscale, '_observe_node', return_value=observation),
                          mock.patch.object(tailscale, '_require_daemon_socket', side_effect=ValueError) as kernel,
                          mock.patch.object(tailscale, '_local') as whois):
                        with self.assertRaises(ValueError):
                            tailscale._authorize_connection(connection, daemon, cfg, origin)
                        kernel.assert_called_once_with(identity[2], peer, relay.getsockname())
                        whois.assert_not_called()
                    for local_identity, permitted in ((identity, True), ((1, 12, 101), False)):
                        with (mock.patch.object(tailscale, '_observe_node', return_value=observation),
                              mock.patch.object(tailscale, '_require_daemon_socket'),
                              mock.patch.object(tailscale, '_local', return_value=(approved_peer(), local_identity)) as api):
                            if permitted:
                                tailscale._authorize_connection(connection, daemon, cfg, origin)
                            else:
                                with self.assertRaises(ValueError):
                                    tailscale._authorize_connection(connection, daemon, cfg, origin)
                            api.assert_called_once_with(daemon, f'whois?proto=tcp&addr=127.0.0.1%3A{peer[1]}')
                    with (mock.patch.object(tailscale, '_observe_node', return_value=observation),
                          mock.patch.object(tailscale, '_require_daemon_socket'),
                          mock.patch.object(tailscale, '_local', side_effect=OSError)):
                        with self.assertRaises(OSError):
                            tailscale._authorize_connection(connection, daemon, cfg, origin)
                    self.assertEqual(connection.recv(len(message)), message)

    def test_native_omitted_authorization_needs_the_exact_live_administrator_and_same_daemon(self):
        approved = approved_peer()
        node, user = approved['Node'], approved['UserProfile']
        node.pop('MachineAuthorized')
        node['Addresses'].append('fd7a:115c:a1e0::23/128')
        key = node['Key']
        matching_peer = {'PublicKey': key, 'ID': node['StableID'], 'UserID': user['ID'], 'DNSName': node['Name'],
                         'TailscaleIPs': ['100.64.1.23', 'fd7a:115c:a1e0::23'],
                         'InNetworkMap': True, 'Online': True, 'InMagicSock': True, 'InEngine': False}
        current = {**status(), 'Peer': {key: matching_peer}, 'User': {str(user['ID']): user}}
        identity = (1, 12, 100)
        another_daemon = (1, 12, 101)
        observation = identity, ADDRESSES, NODE_KEY
        daemon = object()
        origin = urlsplit(f'https://{HOST}:{PORT}')
        with listener() as relay, socket.create_connection(relay.getsockname(), timeout=2) as sender:
            cfg = gated_configuration(relay.getsockname()[1])
            connection, peer = relay.accept()
            with FixtureListener(fileno=connection.detach()) as connection:
                message = b'first TLS bytes remain unread'
                sender.sendall(message)

                def authorize(whois, snapshot, *, owner=identity, responder=identity, native=True,
                              permitted=False, read_snapshot=True, kernel_check=None):
                    with (mock.patch.object(tailscale, '_observe_node', return_value=observation),
                          mock.patch.object(tailscale, '_require_daemon_socket', side_effect=kernel_check) as kernel,
                          mock.patch.object(tailscale, '_local', side_effect=[(whois, owner), (snapshot, responder)]) as api):
                        if permitted:
                            tailscale._authorize_connection(connection, daemon, cfg, origin, native_secondary=native)
                            expected_checks = 2 if read_snapshot else 1
                            self.assertEqual(kernel.call_args_list, [mock.call(identity[2], peer, relay.getsockname())]
                                             * expected_checks)
                        else:
                            with self.assertRaises(ValueError):
                                tailscale._authorize_connection(connection, daemon, cfg, origin, native_secondary=native)
                        calls = [mock.call(daemon, f'whois?proto=tcp&addr=127.0.0.1%3A{peer[1]}')]
                        if read_snapshot:
                            calls.append(mock.call(daemon, 'status?peers=true'))
                        self.assertEqual(api.call_args_list, calls)

                authorize(approved, current, permitted=True)
                authorize(approved_peer(), current, native=False, permitted=True, read_snapshot=False)
                authorize(approved, current, native=False, read_snapshot=False)
                authorize(approved, current, owner=another_daemon, read_snapshot=False)
                authorize(approved, current, responder=another_daemon)
                authorize(approved, current, kernel_check=[None, ValueError('Native socket ownership ended')])
                with (mock.patch.object(tailscale, '_observe_node', return_value=observation),
                      mock.patch.object(tailscale, '_require_daemon_socket'),
                      mock.patch.object(tailscale, '_local', side_effect=[(approved, identity),
                          ValueError('A bounded LocalAPI read was refused')])):
                    with self.assertRaises(tailscale.CurrentPeerStatusUnavailable):
                        tailscale._authorize_connection(connection, daemon, cfg, origin, native_secondary=True)
                for value in (False, None, 1):
                    authorize({**approved, 'Node': {**node, 'MachineAuthorized': value}}, current, read_snapshot=False)
                for change in ({'Peer': None}, {'Peer': {}}, {'User': {}},
                               {'CurrentTailnet': {**current['CurrentTailnet'], 'Name': 'foreign.example'}},
                               {'Self': {**current['Self'], 'Online': False}}):
                    with self.subTest(snapshot=change):
                        authorize(approved, {**current, **change})
                for change in ({'Online': False}, {'InNetworkMap': False}, {'InMagicSock': False}, {'Expired': True},
                               {'ID': 'nWrong'}, {'PublicKey': NODE_KEY}, {'TailscaleIPs': ['100.64.1.23']},
                               {'UserID': 502}, {'DNSName': HOST + '.'}, {'Tags': ['tag:denied']},
                               {'ShareeNode': True}, {'UnsignedPeerAPIOnly': True}, {'AltSharerUserID': 900}):
                    with self.subTest(peer=change):
                        authorize(approved, {**current, 'Peer': {key: {**matching_peer, **change}}})
                authorize(approved, {**current, 'User': {str(user['ID']): {**user, 'LoginName': DENIED}}})
                for change in ({'Expired': True}, {'Tags': ['tag:denied']}, {'UnsignedPeerAPIOnly': True},
                               {'Sharer': 900}, {'Name': 'peer.foreign.example.'}):
                    with self.subTest(whois=change):
                        authorize({**approved, 'Node': {**node, **change}}, current, read_snapshot=False)
                self.assertEqual(connection.recv(len(message)), message)

    def test_kernel_table_needs_one_established_root_outbound_tuple(self):
        source = '127.0.0.1', 40000
        target = '127.0.0.1', 9444
        row = b'0: 0100007F:9C40 0100007F:24E4 01 0:0 00:0 00000000 0 0 481\n'
        self.assertEqual(tailscale._daemon_tcp_inode(b'header\n' + row, source, target), '481')
        for altered in (row + row, row.replace(b' 01 ', b' 0A '), row.replace(b' 0 0 481', b' 1000 0 481'),
                        row.replace(b'9C40', b'9C41'), row.replace(b'24E4', b'24E3')):
            with self.subTest(altered=altered), self.assertRaises(ValueError):
                tailscale._daemon_tcp_inode(b'header\n' + altered, source, target)
        with self.assertRaises(ValueError):
            tailscale._daemon_tcp_inode(b'header\n' + row, target, source)

    @skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Native Linux Root procfs custody')
    def test_native_linux_real_socket_is_bound_to_owning_process(self):
        with listener() as server, socket.create_connection(server.getsockname(), timeout=2):
            connection, peer = server.accept()
            with connection:
                tailscale._require_daemon_socket(os.getpid(), peer, server.getsockname())
                with self.assertRaises((OSError, ValueError)):
                    tailscale._require_daemon_socket(1, peer, server.getsockname())

    def test_source_cli_releases_activation_lease_before_relay_and_never_dials_on_refusal(self):
        private = '/private/tailscale-fixture'
        for deny in (False, True):
            with self.subTest(deny=deny), mock.patch.object(runtime, '_held_recovery_writer') as owner:
                module, verify, peer = mock.Mock(), mock.Mock(), mock.Mock()
                held = owner.return_value
                held.__enter__.return_value = (module, verify)
                module.inherited_connection.return_value = nullcontext(peer)
                module.admit.return_value = PORT
                if deny:
                    module.admit.side_effect = ValueError
                module.relay.side_effect = lambda *_: held.__exit__.assert_called_once()
                self.assertEqual(runtime.main(['--relay-recovery-tailscale', private]), int(deny))
                owner.assert_called_once_with('recovery_tailscale', retained_transport=True)
                module.admit.assert_called_once_with(private, peer, verify_package=verify)
                if deny:
                    module.relay.assert_not_called()
                else:
                    module.relay.assert_called_once_with(peer, PORT)

    def test_bounded_relay_preserves_direct_edge_tls_and_signed_out_response(self):
        openssl = shutil.which('openssl')
        if openssl is None:
            self.skipTest('OpenSSL is required for the disposable TLS edge fixture')
        fallback = '127.0.0.2' if sys.platform == 'linux' else '127.0.0.1'
        with (tempfile.TemporaryDirectory(prefix='ts-edge-') as temporary,
              listener(fallback) as local, listener() as ingress):
            chain, key = (Path(temporary) / name for name in ('chain.pem', 'key.pem'))
            subprocess.run([openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2',
                            '-subj', '/CN=' + HOST, '-addext', 'subjectAltName=DNS:' + HOST,
                            '-keyout', str(key), '-out', str(chain)], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            port = local.getsockname()[1]
            config = {'origin': f'https://{HOST}:{port}', 'bind': fallback, 'allow': '127.0.0.0/8',
                      'upstreamPort': ingress.getsockname()[1]}
            context = edge.server_context(str(chain), str(key), HOST)
            authority = ssl.create_default_context(cafile=str(chain))
            errors = []
            with edge.EdgeServer(local, config=config, context=context) as backend:
                serving = threading.Thread(target=backend.serve_forever)
                serving.start()

                def relay_one():
                    try:
                        connection, _ = ingress.accept()
                        with connection:
                            tailscale.relay(connection, port)
                    except Exception as error:
                        errors.append(error)

                def request(address):
                    with socket.create_connection(address, timeout=3) as raw:
                        with authority.wrap_socket(raw, server_hostname=HOST) as client:
                            client.sendall(f'GET {edge.API}/status HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n'.encode())
                            with client.makefile('rb') as stream:
                                return client.getpeercert(binary_form=True), stream.read()

                try:
                    relaying = threading.Thread(target=relay_one)
                    binding = (nullcontext() if sys.platform == 'linux'
                               else mock.patch.object(tailscale, 'FALLBACK_LOOPBACK', fallback))
                    with binding:
                        relaying.start()
                        remote = request(ingress.getsockname())
                        relaying.join(4)
                    self.assertFalse(relaying.is_alive())
                    self.assertEqual(errors, [])
                    direct = request(local.getsockname())
                    self.assertEqual(remote, direct)
                    self.assertIn(b'503 Service Unavailable', remote[1])
                finally:
                    backend.shutdown()
                    serving.join()

    def test_relay_refuses_more_than_the_byte_budget(self):
        sender, relay_in = socket.socketpair()
        relay_out, receiver = socket.socketpair()
        with sender, relay_in, relay_out, receiver, mock.patch.object(tailscale, 'RELAY_LIMIT', 32):
            sender.sendall(b'd' * 64)
            with self.assertRaisesRegex(ValueError, 'byte limit'):
                tailscale._pipe(relay_in, relay_out, time.monotonic() + 1)
