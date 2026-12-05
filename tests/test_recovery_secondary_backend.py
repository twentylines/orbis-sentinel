"""Real private TLS material plus protected fixture review/lease; no host writes."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import http.client
from http.cookies import SimpleCookie
import json
import socket
import ssl
import subprocess
import threading
import time
import unittest
from unittest.mock import patch

from orbis_sentinel import recovery_backend_tls as tls
from orbis_sentinel import recovery_gateway as gateway
from orbis_sentinel import recovery_secondary_admission as admission
from orbis_sentinel import recovery_secondary_backend as subject
from orbis_sentinel import recovery_secondary_listener as listener
from orbis_sentinel import recovery_secondary_material as material
from orbis_sentinel import recovery_secondary_review as review
from orbis_sentinel.bootstrap_source import digest, encoded
import test_recovery_backend_tls as pair_fixtures
import test_recovery_secondary_admission as lease_fixtures
import test_recovery_secondary_sessions as session_fixtures
from test_recovery_secondary_review import review_inputs

PAIR = pair_fixtures.PAIR


class SecondaryBackendTests(unittest.TestCase):
    def setUp(self):
        self.pairs = pair_fixtures.Pairs('test_prepare_returns_stable_exact_role_separated_custody')
        self.pairs.setUp()
        self.addCleanup(self.pairs.doCleanups)
        self.lease = lease_fixtures.SecondaryAdmissionLeaseTests('test_reader_refuses_a_writer_already_holding_the_lock')
        self.lease.setUp()
        self.addCleanup(self.lease.doCleanups)
        primary_digest = self.pairs.prepare()
        with tls.held_prepared_pair(self.pairs.plan, {**self.pairs.intent, 'pairSha256': primary_digest}) as primary:
            self.primary_keys = primary.public_keys
        self.secondary = self.pairs.root / 'secondary-listener'
        self.authority = self.pairs.root / 'secondary-authority'
        for change in (patch.object(tls, 'SECONDARY_LISTENER_ROOT', self.secondary),
                       patch.object(tls, 'SECONDARY_AUTHORITY_ROOT', self.authority)):
            change.start()
            self.addCleanup(change.stop)
        self.primary_snapshot = self.snapshot_dirs(self.pairs.receiver, self.pairs.private)
        self.port = self.lease.inputs['backend']['port']
        self.pair = self.prepare()
        self.record_path = self.secondary / self.pair.pair_id / tls.MANIFEST
        self.record = tls._document(self.record_path.read_bytes())
        self.lease.remote_pair = self.pair.pair_sha256
        self.lease.inputs['backend']['clientLeafSha256'] = self.pair.client_leaf_sha256
        self.publish_review()

    def prepare(self, **options):
        values = {
            'operation': self.lease.operation, 'package_sha256': self.lease.inputs['package_sha256'],
            'predecessor': self.lease.primary, 'provisioning': self.lease.inputs['provisioning'],
            'listen_port': self.port, 'verify_primary': lambda: self.lease.primary,
            'primary_public_keys': self.primary_keys,
        }
        return material.prepare_provisional_pair(**(values | options))

    def publish_review(self):
        self.lease.inputs['observation']['backendBindingSha256'] = digest(encoded(self.lease.inputs['backend']))
        self.lease.review = review.prepare_review(**self.lease.inputs)
        self.lease.binding.update(reviewSha256=digest(self.lease.review),
                                  remotePairSha256=self.lease.remote_pair,
                                  remoteBackend=dict(self.lease.inputs['backend']))
        self.lease.approval = {'schema': admission.APPROVAL, **self.lease.binding,
                               'approvalId': 'a' * 64}
        self.lease.complete = {'schema': admission.COMPLETE, **self.lease.binding,
                               'approvalSha256': digest(encoded(self.lease.approval)), 'phase': 'complete'}
        self.lease.write_footprint()

    @staticmethod
    def snapshot_dirs(*roots):
        return {str(file): (file.stat().st_ino, file.read_bytes()) for root in roots
                for file in root.rglob('*') if file.is_file()}

    def snapshots(self):
        return self.snapshot_dirs(self.secondary, self.authority, self.pairs.receiver, self.pairs.private), self.lease.snapshot()

    def hold(self):
        return subject.hold_secondary_backend(self.lease.verifier, self.pair.pair_id)

    def client(self):
        issuer = self.authority / self.pair.pair_id
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_verify_locations(cafile=issuer / 'ca.pem')
        context.load_cert_chain(issuer / 'client.pem', issuer / 'client-key.pem')
        return context

    def exchange(self, spec, client):
        raw_client, raw_server = socket.socketpair()
        def server():
            with spec.peer.authenticate(raw_server, time.monotonic() + 2, threading.Event()) as secured:
                secured.settimeout(2)
                return secured.recv(2)
        with raw_client, raw_server, ThreadPoolExecutor(1) as pool:
            future = pool.submit(server)
            try:
                with client.wrap_socket(raw_client, server_hostname=spec.server_name) as secured:
                    secured.settimeout(2)
                    secured.sendall(b'ok')
            except ssl.SSLError:
                pass
            return future.result(timeout=3)

    def test_observed_material_matches_held_route_and_real_tls_peer(self):
        before = self.snapshots()
        with self.hold() as spec:
            spec.verify()
            self.assertTrue(self.lease.in_verifier)
            self.assertEqual(spec.material_sha256, self.pair.pair_sha256)
            self.assertEqual(spec.transport.port, self.port)
            self.assertEqual(spec.server_name, tls.backend_server_name(self.pair.pair_id))
            self.assertEqual(spec.server_leaf_sha256, self.record['server']['leafSha256'])
            self.assertEqual(spec.transport.client_leaf_sha256, self.record['client']['leafSha256'])
            self.assertEqual(self.exchange(spec, self.client()), b'ok')
        self.assertFalse(self.lease.in_verifier)
        self.assertEqual(self.snapshots(), before)
        self.assertEqual(self.snapshot_dirs(self.pairs.receiver, self.pairs.private), self.primary_snapshot)
        with self.assertRaises(ValueError):
            spec.verify()
        with self.assertRaises((OSError, ValueError)):
            spec.peer.verify()

    def test_same_authority_wrong_client_leaf_does_not_gain_admission(self):
        client = self.pairs.same_authority_different_client(issuer=self.authority / self.pair.pair_id)
        with self.hold() as spec, self.assertRaises(ValueError):
            self.exchange(spec, client)

    def test_reviewed_client_pin_is_not_used_as_observed_material(self):
        self.lease.inputs['backend']['clientLeafSha256'] = 'f' * 64
        self.publish_review()
        before = self.snapshots()
        with self.assertRaises(ValueError), self.hold():
            self.fail('Reviewed fields must not replace the observed client certificate')
        self.assertEqual(self.snapshots(), before)

    def test_reviewed_endpoint_cannot_replace_manifest_bound_port(self):
        # Update all independently reviewed profile hashes, leaving the actual
        # material unchanged. A valid review still cannot rewrite its identity.
        self.set_review_port(self.port + 1)
        self.publish_review()
        with self.assertRaises(ValueError), self.hold():
            self.fail('Crossed material endpoint accepted')

    def set_review_port(self, port):
        self.lease.inputs['backend']['port'] = port
        profile = review.profile(encoded({**review._tailscale_input(self.lease.inputs['provisioning'])[0],
                                          'upstreamPort': port}))
        profile_sha = digest(encoded(profile))
        self.lease.inputs['verification']['edge']['profileSha256'] = profile_sha
        self.lease.inputs['observation']['profileSha256'] = profile_sha
        self.lease.inputs['observation']['policyConfigurationSha256'] = digest(encoded(self.lease.inputs['verification']))

    def test_matching_review_cannot_hide_changed_server_key(self):
        path = self.record_path.parent / 'server-key.pem'
        original = path.read_bytes()
        path.write_bytes(tls._new_key())
        try:
            with self.assertRaises(ValueError), self.hold():
                self.fail('Changed server key accepted')
        finally:
            path.write_bytes(original)

    def test_changed_material_or_source_during_lease_refuses(self):
        with self.assertRaises(ValueError), self.hold() as spec:
            self.lease.remote_pair = 'e' * 64
            spec.verify()

    def test_material_manifest_cannot_change_after_validation(self):
        path = self.record_path
        original = path.read_bytes()
        try:
            with self.assertRaises(ValueError), self.hold() as spec:
                path.write_bytes(original + b'\n')
                spec.verify()
        finally:
            path.write_bytes(original)

    def test_missing_secondary_material_never_uses_primary_namespace(self):
        with self.assertRaises(FileNotFoundError), patch.object(tls, 'SECONDARY_LISTENER_ROOT', self.pairs.receiver), self.hold():
            self.fail('Missing separate material was accepted')

    def test_staged_pair_does_not_borrow_or_modify_the_primary_roles(self):
        issuer = self.authority / self.pair.pair_id
        listener = self.record_path.parent
        self.assertEqual(set(child.name for child in issuer.iterdir()), tls.AUTHORITY_FILES)
        self.assertEqual(set(child.name for child in listener.iterdir()), tls.LISTENER_FILES)
        self.assertEqual(self.snapshot_dirs(self.pairs.receiver, self.pairs.private), self.primary_snapshot)
        with tls._held_generation(self.record['binding'], self.pair.pair_id, self.pair.pair_sha256) as secondary:
            self.assertTrue(self.primary_keys.isdisjoint(secondary.public_keys))

    def test_staged_pair_replays_only_for_the_same_bound_predecessor(self):
        before = self.snapshots()
        self.assertEqual(self.prepare(expected_sha256=self.pair.pair_sha256), self.pair)
        changed = replace(self.lease.primary, setup_sha256='f' * 64)
        with self.assertRaises(ValueError):
            self.prepare(verify_primary=lambda: changed)
        with self.assertRaises(ValueError):
            self.prepare(expected_sha256='e' * 64)
        self.assertEqual(self.snapshots(), before)

    def prepare_live_backend(self):
        real_socket, real_socketpair, real_popen = socket.socket, socket.socketpair, subprocess.Popen
        paired = session_fixtures.SecondaryRecoverySessionsTests(
            'test_default_off_keeps_primary_passkey_password_and_existing_publication')
        paired.setUp()
        self.addCleanup(paired.doCleanups)
        # Publication has finished with the fixture's no-runtime-I/O guards.
        # The listener stage uses real local sockets and OpenSSL.
        for change in (patch.object(socket, 'socket', real_socket), patch.object(socket, 'socketpair', real_socketpair),
                       patch.object(subprocess, 'Popen', real_popen)):
            change.start()
            self.addCleanup(change.stop)
        setup = paired.publication.binding
        self.lease.primary = replace(self.lease.primary, installation_id=setup.installation,
                                     setup_sha256=setup.sha256, primary_pair_sha256=setup.backend.pair_sha256)
        self.lease.inputs = review_inputs(self.lease.primary, self.lease.origin)
        with socket.socket() as unused:
            unused.bind(('127.0.0.1', 0))
            self.port = unused.getsockname()[1]
        self.set_review_port(self.port)
        self.pair = self.prepare()
        self.lease.remote_pair = self.pair.pair_sha256
        self.lease.inputs['backend']['clientLeafSha256'] = self.pair.client_leaf_sha256
        self.lease.binding.update(installationId=setup.installation, setupSha256=setup.sha256,
                                  primaryPairSha256=setup.backend.pair_sha256,
                                  remoteEdge={key: self.lease.inputs['observation'][key]
                                              for key in admission.EDGE_FIELDS})
        self.publish_review()
        paired.store.close()
        paired.store = paired.open(lambda: admission.hold_active(self.lease.verifier))
        return paired, setup

    def test_live_backend_preserves_local_session_when_secondary_authority_is_lost(self):
        paired, setup = self.prepare_live_backend()
        local = paired.login()
        self.assertEqual(admission.active_pair_generation(), self.pair.pair_id)
        verification = threading.BoundedSemaphore(1)
        cookies = SimpleCookie()

        def call(action, data=None, *, context=None, headers=None):
            client = self.client() if context is None else context
            with socket.create_connection(('127.0.0.1', self.port), timeout=4) as raw:
                with client.wrap_socket(raw, server_hostname=tls.backend_server_name(self.pair.pair_id)) as wire:
                    request = http.client.HTTPConnection('127.0.0.1', self.port, timeout=4)
                    request.sock = wire
                    values = {'Host': 'recovery.example.ts.net:9443',
                              'Cookie': '; '.join(name + '=' + cookie.value for name, cookie in cookies.items())}
                    if data is not None:
                        values.update({'Origin': self.lease.origin, 'Content-Type': 'application/json'})
                    values.update(headers or {})
                    path = action if action.startswith('/') else gateway.API + '/' + action
                    request.request('GET' if data is None else 'POST', path,
                                    body=json.dumps(data) if data is not None else None, headers=values)
                    response = request.getresponse()
                    for value in response.headers.get_all('Set-Cookie', []):
                        cookies.load(value)
                    body = response.read()
                    if response.getheader('Content-Type').startswith('application/json'):
                        body = json.loads(body)
                    return response.status, body

        with listener.SecondaryRecoveryHTTPServer(
                sessions=paired.store, setup=setup, verify_current=self.lease.verifier, generation=self.pair.pair_id,
                status=lambda: gateway.build_status(gateway.ComponentStatus(None, None, 'unavailable'),
                                                    gateway.ComponentStatus('0.1.0-dev.33', None, 'healthy')),
                key_verification=verification) as server:
            thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01})
            thread.start()
            try:
                untrusted = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                untrusted.load_verify_locations(cafile=self.authority / self.pair.pair_id / 'ca.pem')
                with self.assertRaises((OSError, http.client.HTTPException)):
                    call('session', context=untrusted)
                page_status, page = call(gateway.BASE + '/')
                self.assertEqual(page_status, 200)
                self.assertIn(b'data-recovery-access="tailscale"', page)
                self.assertEqual(call('session'), (200, {'authenticated': False}))
                self.assertEqual(call('session', headers={gateway.LOCAL_EDGE_PUBLICATION: 'wrong'})[0], 503)
                status, issued = call('challenge', {'method': 'recovery-key'})
                self.assertEqual(status, 200)
                credentials = {'method': 'recovery-key', 'recoveryKey': paired.key}
                with verification:
                    self.assertEqual(call('login', {'challenge': issued['challenge'], 'credentials': credentials})[0], 429)
                self.assertEqual(call('login', {'challenge': issued['challenge'], 'credentials': credentials}),
                                 (200, {'authenticated': True}))
                self.assertTrue(call('session')[1]['authenticated'])
                self.assertEqual(call('status')[1]['components']['orbis']['state'], 'unavailable')
                self.lease.remote_pair = 'e' * 64
                with self.assertRaises((OSError, http.client.HTTPException)):
                    call('session')
                self.assertEqual(paired.check_session(local)['method'], 'recovery-key')
            finally:
                server.shutdown()
                thread.join()


if __name__ == '__main__':
    unittest.main()
