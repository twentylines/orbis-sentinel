"""Use real retained role keys and the existing TLS handshake with held approval."""

from concurrent.futures import ThreadPoolExecutor
import socket
import ssl
import threading
import time
import unittest
from unittest.mock import Mock, patch

from orbis_sentinel import recovery_backend_tls as tls
from orbis_sentinel import recovery_https_edge as edge
from orbis_sentinel import recovery_secondary_edge_client as subject
import test_recovery_secondary_backend as fixtures


class SecondaryEdgeClientTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.SecondaryBackendTests('test_staged_pair_does_not_borrow_or_modify_the_primary_roles')
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        change = patch.object(subject.publisher, '_root')
        change.start()
        self.addCleanup(change.stop)

    def hold(self):
        return subject.hold_secondary_edge_client(self.fixture.lease.verifier, self.fixture.pair.pair_id)

    def exchange(self, backend, peer):
        raw_client, raw_server = socket.socketpair()
        def serve():
            with peer.authenticate(raw_server, time.monotonic() + 3, threading.Event()) as connection:
                connection.settimeout(3)
                body = connection.recv(2)
                connection.sendall(body)
                return body
        with raw_client, raw_server, ThreadPoolExecutor(1) as pool:
            pending = pool.submit(serve)
            try:
                with backend.authenticate(raw_client) as connection:
                    connection.settimeout(3)
                    connection.sendall(b'ok')
                    observed = connection.recv(2)
            except BaseException:
                try:
                    pending.result(timeout=4)
                except (OSError, ValueError):
                    pass
                raise
            self.assertEqual(pending.result(timeout=4), b'ok')
            return observed

    def test_real_scoped_client_uses_exact_pair_sni_and_existing_backend_class(self):
        before = self.fixture.snapshots()
        original_authenticate = edge.BackendTLS.authenticate
        with self.fixture.hold() as server, self.hold() as client:
            self.assertIs(type(client.backend), edge.BackendTLS)
            self.assertIs(edge.BackendTLS.authenticate, original_authenticate)
            self.assertEqual(client.pair_sha256, self.fixture.pair.pair_sha256)
            self.assertEqual(client.client_leaf_sha256, self.fixture.pair.client_leaf_sha256)
            self.assertEqual(client.server_leaf_sha256, self.fixture.record['server']['leafSha256'])
            self.assertEqual(client.server_name, tls.backend_server_name(self.fixture.pair.pair_id))
            self.assertEqual(client.backend._tls.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(client.backend._tls.check_hostname)
            self.assertTrue(client.backend._tls.verify_flags & ssl.VERIFY_X509_STRICT)
            self.assertEqual(self.exchange(client.backend, server.peer), b'ok')
        self.assertEqual(self.fixture.snapshots(), before)

    def test_escaped_client_and_backend_refuse_before_using_connection(self):
        with self.hold() as client:
            backend = client.backend
        raw = Mock()
        with self.assertRaises(ValueError):
            backend.authenticate(raw)
        raw.assert_not_called()
        self.assertEqual(raw.mock_calls, [])
        with self.assertRaises(ValueError):
            client.verify()
        with self.assertRaises(ValueError):
            _ = client.backend

    def test_actual_client_key_cannot_be_replaced_by_a_matching_review(self):
        path = self.fixture.authority / self.fixture.pair.pair_id / 'client-key.pem'
        path.write_bytes(tls._new_key())
        with self.assertRaises(ValueError), self.hold():
            self.fail('Unrelated private client key was accepted')

    def test_missing_or_readable_authority_material_is_refused(self):
        path = self.fixture.authority / self.fixture.pair.pair_id / 'client.pem'
        path.chmod(0o644)
        with self.assertRaises(ValueError), self.hold():
            self.fail('Readable client credential accepted')

    def test_secondary_client_does_not_trust_original_primary_server(self):
        primary = self.fixture.pairs
        with tls.open_listener(primary.marker_body, primary.plan['markerSha256'], primary.config_body) as peer, self.hold() as client:
            with self.assertRaises(ssl.SSLError):
                self.exchange(client.backend, peer)

    def test_default_server_pin_check_still_refuses_a_crossed_leaf(self):
        with self.fixture.hold() as server, self.hold() as client:
            backend = client.backend
            backend._leaf = 'f' * 64
            with self.assertRaises(ValueError):
                self.exchange(backend, server.peer)

    def test_lost_current_approval_refuses_handshake_without_affecting_primary(self):
        before = self.fixture.primary_snapshot
        with self.assertRaises(ValueError), self.hold() as client:
            self.fixture.lease.remote_pair = 'e' * 64
            client.backend.authenticate(Mock())
        self.assertEqual(self.fixture.snapshot_dirs(self.fixture.pairs.receiver, self.fixture.pairs.private), before)

    def test_changing_authority_bytes_during_scope_refuses(self):
        path = self.fixture.authority / self.fixture.pair.pair_id / 'client.pem'
        original = path.read_bytes()
        try:
            with self.assertRaises(ValueError), self.hold() as client:
                path.write_bytes(original + b'\n')
                client.verify()
        finally:
            path.write_bytes(original)

    def test_repr_does_not_contain_credential_material(self):
        with self.hold() as client:
            printable = repr(client)
            self.assertNotIn('PRIVATE KEY', printable)
            self.assertNotIn('BEGIN CERTIFICATE', printable)
            self.assertNotIn('_backend=', printable)
            self.assertNotIn('_verify=', printable)

    def test_root_gate_refuses_before_any_secondary_material_is_read(self):
        with patch.object(subject.publisher, '_root', side_effect=ValueError('Root required')), \
             patch.object(subject, 'hold_secondary_backend') as reader, self.assertRaises(ValueError), self.hold():
            self.fail('Root-only builder accepted an unprivileged call')
        reader.assert_not_called()


if __name__ == '__main__':
    unittest.main()
