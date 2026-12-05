"""Real TLS handshakes using a fixture CA and no HTTP/backend service."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import os
import socket
import ssl
import sys
import unittest
from unittest.mock import patch

from orbis_sentinel import recovery_secondary_tls_health as health
from orbis_sentinel.bootstrap_source import digest, fail
import test_recovery_secondary_renewal as renewal_fixture


class SecondaryTlsHealthTests(unittest.TestCase):
    def setUp(self):
        source = renewal_fixture.SecondaryRenewalTests(
            'test_prepares_trusted_successor_preserves_active_custody_and_replays_in_place')
        source.setUp()
        self.addCleanup(source.doCleanups)
        self.source = source
        self.credentials = source.certificates / 'health-credentials'
        self.credentials.mkdir(mode=0o700)
        self.chain = self.credentials / 'secondary-edge-chain'
        self.key = self.credentials / 'secondary-edge-key'
        source.write(self.chain, source.new_chain)
        source.write(self.key, source.new_key)
        self.chain.chmod(0o400)
        self.key.chmod(0o400)
        self.directory = os.open(self.credentials, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        self.addCleanup(os.close, self.directory)
        # Darwin's loopback interface has no 127.0.0.2 alias. Use only its
        # present loopback interface for this socket fixture and change no host
        # addresses. Linux runs this fixture on the product loopback address.
        if sys.platform == 'darwin':
            bind = patch.object(health.edge, 'TAILSCALE_BIND', '127.0.0.1')
            bind.start()
            self.addCleanup(bind.stop)
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(self.listener.close)
        self.listener.bind((health.edge.TAILSCALE_BIND, 0))
        self.listener.listen(1)
        port = self.listener.getsockname()[1]
        health_port = patch.object(health, 'HEALTH_PORT', port)
        health_port.start()
        self.addCleanup(health_port.stop)
        listener_info = os.fstat(self.listener.fileno())
        listener_inode = listener_info.st_ino
        if sys.platform == 'darwin':
            # Inject Linux's socket inode and SO_ACCEPTCONN facts. Darwin
            # reports inode zero and does not provide this socket option.
            # The fixture below still uses the actual bound TCP listener.
            listener_inode = 1
            identity = patch.object(health, '_socket_identity', return_value=(listener_info.st_mode, listener_inode, 1))
            identity.start()
            self.addCleanup(identity.stop)
        self.identity = health.SecondaryTlsHealthIdentity(
            f'https://{source.hostname}:{4433 if port != 4433 else 4434}', digest(b'fixture reviewed stage'),
            health.retained._certificate_sha(source.new_chain), digest(source.new_chain), digest(source.new_key),
            listener_inode)
        self.approved = True
        readonly = patch.object(health, '_read_only', return_value=True)
        readonly.start()
        self.addCleanup(readonly.stop)
        self.client = ssl.create_default_context(cafile=str(source.ca))
        self.client.set_alpn_protocols(['h2', 'http/1.1'])
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.addCleanup(self.pool.shutdown)

    def verify(self, identity):
        if not self.approved or identity != self.approved_identity:
            fail()

    def serve(self, identity=None):
        self.approved_identity = identity or self.identity
        return health.serve_tls_health_once(self.listener, self.directory, self.approved_identity, self.verify)

    def connect(self, *, name=None):
        with socket.create_connection(self.listener.getsockname(), timeout=2) as raw:
            with self.client.wrap_socket(raw, server_hostname=self.source.hostname if name is None else name) as peer:
                self.assertEqual(digest(peer.getpeercert(binary_form=True)), self.identity.leaf_sha256)
                self.assertIsNone(peer.selected_alpn_protocol())
                try:
                    peer.sendall(b'GET /orbis-recovery/ HTTP/1.1\r\nHost: fixture\r\n\r\n')
                    application = peer.recv(8192)
                except (ConnectionResetError, BrokenPipeError, ssl.SSLEOFError):
                    application = b''
                self.assertEqual(application, b'')

    def replace_credential(self, path, body):
        path.unlink()
        self.source.write(path, body)
        path.chmod(0o400)

    def test_handshake_authenticates_exact_leaf_without_http_or_backend(self):
        self.listener.settimeout(4)
        with (patch.object(health.edge, '_request', side_effect=AssertionError('HTTP parsed')) as request,
              patch.object(health.edge, 'BackendTLS', side_effect=AssertionError('backend created')) as backend):
            outcome = self.pool.submit(self.serve)
            self.connect()
            self.assertIsNone(outcome.result(timeout=3))
            request.assert_not_called()
            backend.assert_not_called()
        self.assertEqual(self.listener.gettimeout(), 4)

    def test_root_observer_uses_one_trusted_hostname_handshake_and_exact_leaf(self):
        with (patch.object(health.publisher, '_root'),
              patch.object(health.publisher, '_tls', return_value=self.client)):
            outcome = self.pool.submit(self.serve)
            self.assertEqual(health.observe_tls_health(self.identity.origin), self.identity.leaf_sha256)
            self.assertIsNone(outcome.result(timeout=3))
            outcome = self.pool.submit(self.serve)
            with self.assertRaises(ssl.SSLError):
                health.observe_tls_health(self.identity.origin.replace(self.source.hostname, 'other.example.ts.net'))
            with self.assertRaises(ssl.SSLError):
                outcome.result(timeout=3)

    def test_wrong_sni_is_refused(self):
        outcome = self.pool.submit(self.serve)
        with self.assertRaises(ssl.SSLError):
            self.connect(name='other.example.ts.net')
        with self.assertRaises(ssl.SSLError):
            outcome.result(timeout=3)

    def test_extra_backend_credential_and_writable_store_refuse_before_loading(self):
        extra = self.credentials / 'secondary-backend-client-key'
        self.source.write(extra, b'fixture only')
        with patch.object(health.edge, '_credential', wraps=health.edge._credential) as load:
            with self.assertRaises(ValueError):
                self.serve()
            extra.unlink()
            with patch.object(health, '_read_only', return_value=False), self.assertRaises(ValueError):
                self.serve()
            load.assert_not_called()

    def test_exact_digest_and_key_correspondence(self):
        with self.assertRaises(ValueError):
            self.serve(replace(self.identity, leaf_sha256=digest(b'foreign leaf')))
        old_key = (self.source.old / 'key.pem').read_bytes()
        self.replace_credential(self.key, old_key)
        with self.assertRaises(ValueError):
            self.serve()
        with self.assertRaises(ValueError):
            self.serve(replace(self.identity, key_sha256=digest(old_key)))

    def test_correct_pair_for_another_hostname_refuses(self):
        chain, key = self.source.issue('foreign-health', days=8, host='other.example.ts.net')
        self.replace_credential(self.chain, chain)
        self.replace_credential(self.key, key)
        with self.assertRaises(ValueError):
            self.serve(replace(self.identity, chain_sha256=digest(chain), key_sha256=digest(key),
                               leaf_sha256=health.retained._certificate_sha(chain)))

    def test_same_name_substitute_chain_or_symlink_refuses(self):
        self.replace_credential(self.chain, self.source.old_chain)
        with self.assertRaises(ValueError):
            self.serve()
        self.chain.unlink()
        self.chain.symlink_to(self.source.old / 'chain.pem')
        with self.assertRaises(OSError):
            self.serve()

    def test_listener_binding_and_pending_authority(self):
        with self.assertRaises(ValueError):
            self.serve(replace(self.identity, listener_inode=self.identity.listener_inode + 1))
        with self.assertRaises(ValueError):
            self.serve(replace(self.identity, origin='https://localhost:9443'))
        self.approved = False
        with self.assertRaises(ValueError):
            self.serve()

    def test_idle_connection_expires_then_restores_listener(self):
        self.listener.settimeout(4)
        with patch.object(health, '_TIMEOUT', 0.25):
            outcome = self.pool.submit(self.serve)
            with socket.create_connection(self.listener.getsockname(), timeout=2):
                with self.assertRaises(TimeoutError):
                    outcome.result(timeout=3)
        self.assertEqual(self.listener.gettimeout(), 4)
