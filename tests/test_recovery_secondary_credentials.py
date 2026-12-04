"""Real mTLS pair with synthetic immutable credentials and activation authority."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
import os
import shutil
import socket
import stat
import struct
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from orbis_sentinel import recovery_backend_tls as material, recovery_https_edge as edge, recovery_https_install as retained
from orbis_sentinel import recovery_secondary_credentials as receiver
from orbis_sentinel.bootstrap_source import digest, encoded
import test_recovery_secondary_backend as fixtures


class SecondaryCredentialAccessTests(unittest.TestCase):
    uid = 62001

    def allowed(self, mode, acl, *, uid=0, gid=0, access=0o5):
        info = SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=gid)
        with (patch.object(receiver.sys, 'platform', 'linux'),
              patch.object(receiver.os, 'geteuid', return_value=self.uid),
              patch.object(receiver.os, 'getxattr', return_value=acl, create=True)):
            return receiver._private_access(4, info, access)

    def test_accepts_systemd_acl_mask_only_for_the_current_dynamic_user(self):
        undefined = 0xffffffff
        for access in (0o4, 0o5):
            owner = (0x01, access, undefined)
            user = (0x02, access, self.uid)
            group = (0x04, 0, undefined)
            mask = (0x10, access, undefined)
            other = (0x20, 0, undefined)
            stamp = stat.S_IFDIR if access == 0o5 else stat.S_IFREG
            mode = stamp | access * 0o110
            for entries, expected in (((owner, user, group, mask, other), True),
                                      ((owner, (0x02, access, self.uid + 1), group, mask, other), False),
                                      ((owner, user, (0x04, access, undefined), mask, other), False),
                                      ((owner, user, group, (0x08, access, 52689), mask, other), False)):
                acl = struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *entry) for entry in entries)
                self.assertEqual(self.allowed(mode, acl, access=access), expected)
            self.assertFalse(self.allowed(mode, b'', access=access))

    def test_owner_only_delivery_is_supported_and_group_mode_requires_root_group(self):
        self.assertTrue(self.allowed(stat.S_IFDIR | 0o500, b'', uid=self.uid, gid=self.uid))
        self.assertFalse(self.allowed(stat.S_IFDIR | 0o505, b''))
        self.assertFalse(self.allowed(stat.S_IFDIR | 0o550, b'', gid=52689))


class SecondaryCredentialTests(unittest.TestCase):
    def setUp(self):
        openssl = patch.object(retained, 'SSL_TOOL', shutil.which('openssl'))
        openssl.start()
        self.addCleanup(openssl.stop)
        self.fixture = fixtures.SecondaryBackendTests('test_staged_pair_does_not_borrow_or_modify_the_primary_roles')
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.directory = self.fixture.pairs.root/'systemd-credentials'
        self.directory.mkdir(mode=0o700)
        self.addCleanup(lambda: self.directory.chmod(0o700))
        for change in (patch.object(receiver, 'DIRECTORY', str(self.directory)),
                       patch.object(edge, '_privileges'),
                       patch.dict(os.environ, {'CREDENTIALS_DIRECTORY': str(self.directory)}),
                       patch.object(receiver.os, 'fstatvfs', return_value=SimpleNamespace(f_flag=os.ST_RDONLY))):
            change.start()
            self.addCleanup(change.stop)
        self.config = retained._canonical(self.fixture.lease.review)['tailscaleProfile']
        pair = self.fixture.pair.pair_id
        authority, listener = self.fixture.authority/pair, self.fixture.secondary/pair
        key_path = self.fixture.pairs.root/'public-key.pem'
        key_path.write_bytes(retained._key())
        key_path.chmod(0o600)
        chain = retained._ssl('req', '-new', '-x509', '-key', str(key_path), '-days', '3',
                              '-subj', '/CN=recovery.example.ts.net',
                              '-addext', 'subjectAltName=DNS:recovery.example.ts.net',
                              '-addext', 'basicConstraints=CA:FALSE', '-addext', 'keyUsage=digitalSignature',
                              '-addext', 'extendedKeyUsage=serverAuth')
        public_key = retained._ssl('pkey', '-passin', 'pass:', '-pubout', value=key_path.read_bytes())
        files = {
            'secondary-edge-profile': encoded(self.config), 'secondary-edge-chain': chain,
            'secondary-edge-key': key_path.read_bytes(), 'secondary-backend-pair': self.fixture.record_path.read_bytes(),
            'secondary-backend-ca': (authority/'ca.pem').read_bytes(),
            'secondary-backend-server': (listener/'server.pem').read_bytes(),
            'secondary-backend-client': (authority/'client.pem').read_bytes(),
            'secondary-backend-client-key': (authority/'client-key.pem').read_bytes(),
        }
        record = self.fixture.record
        dates = material._validity(chain)
        self.envelope = {
            'schema': receiver.SCHEMA, 'role': 'secondary', 'phase': 'active',
            'activationReceiptSha256': digest(b'fixture-native-activation'),
            'approvalSha256': digest(b'fixture-root-approval'),
            'publicTrustReceiptSha256': digest(b'fixture-public-trust-verification'),
            'publicGeneration': digest(b'fixture-public-generation'), 'backendGeneration': pair,
            'backendPairSha256': self.fixture.pair.pair_sha256,
            'origin': self.config['origin'], 'backendAddress': '127.0.0.1',
            'backendPort': self.config['upstreamPort'], 'relayPort': 19443,
            'profileSha256': digest(files['secondary-edge-profile']), 'publicChainSha256': digest(chain),
            'publicLeafSha256': retained._certificate_sha(chain), 'publicKeySha256': digest(public_key),
            'backendServerName': material.backend_server_name(pair),
            'backendServerLeafSha256': record['server']['leafSha256'],
            'backendCaFileSha256': digest(files['secondary-backend-ca']),
            'backendClientLeafSha256': record['client']['leafSha256'],
            'backendClientFileSha256': digest(files['secondary-backend-client']),
            'backendClientKeySha256': digest(files['secondary-backend-client-key']),
            'notBeforeSec': max(dates[0], record['caNotBeforeSec'], record['server']['notBeforeSec'], record['client']['notBeforeSec']),
            'notAfterSec': min(dates[1], record['caNotAfterSec'], record['server']['notAfterSec'], record['client']['notAfterSec']),
        }
        for name, body in files.items():
            self.write(name, body)
        self.seal_envelope()

    def write(self, name, body):
        self.directory.chmod(0o700)
        path = self.directory/name
        if path.exists():
            path.chmod(0o600)
        path.write_bytes(body)
        path.chmod(0o400)
        self.directory.chmod(0o500)

    def seal_envelope(self):
        self.write('secondary-backend-envelope', encoded(self.envelope))
        self.proof = receiver.SecondaryEdgeActivationProof(
            digest(encoded(self.envelope)), self.envelope['activationReceiptSha256'],
            self.envelope['approvalSha256'], self.envelope['publicTrustReceiptSha256'])

    @contextmanager
    def activation(self):
        # This is explicit fixture authority, not real issuer/systemd proof.
        yield lambda: self.proof

    def hold(self, verifier=None):
        return receiver.hold_secondary_credentials(self.activation if verifier is None else verifier)

    def exchange(self, client, peer):
        raw_client, raw_server = socket.socketpair()
        def serve():
            with peer.authenticate(raw_server, time.monotonic()+3, threading.Event()) as secured:
                secured.settimeout(3)
                body = secured.recv(2)
                secured.sendall(body)
                return body
        with raw_client, raw_server, ThreadPoolExecutor(1) as pool:
            pending = pool.submit(serve)
            with client.authenticate(raw_client) as secured:
                secured.settimeout(3)
                secured.sendall(b'ok')
                observed = secured.recv(2)
            self.assertEqual(pending.result(timeout=4), b'ok')
            return observed

    def test_matching_material_receives_exact_backend_and_performs_real_mtls(self):
        original = edge.BackendTLS.authenticate
        with self.fixture.hold() as server, self.hold() as received:
            self.assertIs(type(received.backend), edge.BackendTLS)
            self.assertIs(edge.BackendTLS.authenticate, original)
            self.assertEqual(received.config, self.config)
            self.assertEqual(received.backend._server_name, material.backend_server_name(self.fixture.pair.pair_id))
            self.assertEqual(received.backend._leaf, self.fixture.record['server']['leafSha256'])
            self.assertEqual(self.exchange(received.backend, server.peer), b'ok')
            self.assertNotIn('PRIVATE KEY', repr(received))

    def test_root_written_bundle_matches_the_receiver_and_replays_without_exporting_primary_material(self):
        from orbis_sentinel import recovery_secondary_admission as admission
        from orbis_sentinel import recovery_secondary_credential_writer as writer
        from orbis_sentinel import recovery_secondary_https_namespace as secondary
        from orbis_sentinel import recovery_secondary_https_stage as stage

        lease = self.fixture.lease
        state = self.fixture.pairs.root / 'public-secondary'
        certificate_pair = (self.directory / 'secondary-edge-key').read_bytes() + (
            self.directory / 'secondary-edge-chain').read_bytes()
        with (patch.object(secondary, 'STATE', state), patch.object(secondary, '_verify_public_chain'),
              patch.object(stage.tailscale, 'request_recovery_certificate', return_value=certificate_pair),
              patch.object(stage.tailscale, 'verify_transport_binding')):
            generation, stage_sha256 = stage.prepare_secondary_https(operation=lease.operation,
                package_sha256=lease.inputs['package_sha256'], predecessor=lease.primary,
                provisioning=lease.inputs['provisioning'], listen_port=lease.inputs['backend']['port'],
                verify_primary=lambda: lease.primary)
            policy = lease.inputs['verification']
            policy['edge'].update(generation=generation, certificateSha256=self.envelope['publicLeafSha256'])
            lease.inputs['observation'].update(policy['edge'], policyConfigurationSha256=digest(encoded(policy)))
            lease.binding['remoteEdge'] = {name: policy['edge'][name] for name in admission.EDGE_FIELDS}
            self.fixture.publish_review()
            current = writer.SecondaryCredentialAuthority(digest(encoded(lease.approval)),
                digest(encoded(lease.complete)), digest(b'fixture-completed-activation'),
                digest(b'fixture-independent-public-trust'), stage_sha256)

            @contextmanager
            def authority():
                yield lambda: current

            with secondary.hold_staged_secondary_https(secondary.NAME, generation, stage_sha256,
                    lease.primary, lambda: lease.primary, verify_public=True) as public:
                arguments = self.fixture.pair.pair_id, lease.verifier, authority
                self.proof = writer.prepare_secondary_edge_credentials(public, *arguments)
                directory = state / 'credential-bundles' / self.proof.envelope_sha256
                first = {file.name: file.stat().st_ino for file in directory.iterdir()}
                self.assertEqual(set(first), set(receiver.CREDENTIALS))
                self.assertEqual(writer.prepare_secondary_edge_credentials(public, *arguments), self.proof)
                self.assertEqual({file.name: file.stat().st_ino for file in directory.iterdir()}, first)
                self.assertEqual(self.fixture.snapshot_dirs(self.fixture.pairs.receiver, self.fixture.pairs.private),
                                 self.fixture.primary_snapshot)
                # Model systemd copying protected source files to its read-only mount.
                for name in first:
                    self.write(name, (directory / name).read_bytes())
                with self.fixture.hold() as server, self.hold() as received:
                    self.assertEqual(received.public_generation, generation)
                    self.assertEqual(self.exchange(received.backend, server.peer), b'ok')

    def test_missing_or_staging_only_verifier_never_loads_credentials(self):
        with patch.object(edge, '_credential') as loading, self.assertRaises(ValueError), receiver.hold_secondary_credentials(None):
            self.fail('No activation authority accepted')
        loading.assert_not_called()
        self.proof = SimpleNamespace(activation_verified=False)
        with self.assertRaises(ValueError), self.hold():
            self.fail('Staging observation accepted')

    def test_wrong_environment_or_unsealed_directory_refuses(self):
        with patch.dict(os.environ, {'CREDENTIALS_DIRECTORY': '/run/credentials/orbis-sentinel-recovery-https.service'}), \
             self.assertRaises(ValueError), self.hold():
            self.fail('Primary credential namespace accepted')
        with patch.object(receiver.os, 'fstatvfs', return_value=SimpleNamespace(f_flag=0)), self.assertRaises(ValueError), self.hold():
            self.fail('Writable mount accepted')

    def test_pending_or_legacy_credentials_are_not_adopted(self):
        for name in ('edge-profile', '.secondary-backend-client.pending'):
            self.write(name, b'foreign')
            with self.subTest(name=name), self.assertRaises(ValueError), self.hold():
                self.fail('Foreign inventory accepted')
            self.directory.chmod(0o700)
            (self.directory/name).unlink()
            self.directory.chmod(0o500)

    def test_writable_key_is_refused_by_existing_fd_reader(self):
        (self.directory/'secondary-backend-client-key').chmod(0o600)
        with self.assertRaises(ValueError), self.hold():
            self.fail('Writable key accepted')

    def test_staged_role_phase_and_unreviewed_fields_refuse_even_with_fixture_proof(self):
        for field, value in (('role', 'primary'), ('phase', 'staged'), ('schema', 'legacy')):
            old = self.envelope[field]
            self.envelope[field] = value
            self.seal_envelope()
            with self.subTest(field=field), self.assertRaises(ValueError), self.hold():
                self.fail('Invalid envelope accepted')
            self.envelope[field] = old

    def test_matching_envelope_does_not_substitute_for_actual_client_private_key(self):
        wrong = retained._key()
        self.write('secondary-backend-client-key', wrong)
        self.envelope['backendClientKeySha256'] = digest(wrong)
        self.seal_envelope()
        with self.assertRaises(ValueError), self.hold():
            self.fail('Wrong actual client key accepted')

    def test_borrowed_primary_pair_is_refused(self):
        original = (self.fixture.pairs.receiver/fixtures.PAIR/material.MANIFEST).read_bytes()
        self.write('secondary-backend-pair', original)
        self.envelope['backendPairSha256'] = digest(original)
        self.seal_envelope()
        with self.assertRaises(ValueError), self.hold():
            self.fail('Borrowed primary material accepted')

    def test_sni_endpoint_generation_and_lifetime_are_exact(self):
        changes = [('backendServerName', edge.BACKEND_NAME), ('backendPort', edge.LOCAL_UPSTREAM_PORT),
                   ('publicGeneration', self.envelope['backendGeneration']),
                   ('backendClientLeafSha256', 'f'*64), ('notAfterSec', self.envelope['notAfterSec']-1)]
        for field, value in changes:
            old = self.envelope[field]
            self.envelope[field] = value
            self.seal_envelope()
            with self.subTest(field=field), self.assertRaises(ValueError), self.hold():
                self.fail('Crossed binding accepted')
            self.envelope[field] = old

    def test_exact_public_leaf_and_private_key_must_match(self):
        wrong = retained._key()
        self.write('secondary-edge-key', wrong)
        self.envelope['publicKeySha256'] = digest(retained._ssl('pkey', '-passin', 'pass:', '-pubout', value=wrong))
        self.seal_envelope()
        with self.assertRaises(ValueError), self.hold():
            self.fail('Crossed public key accepted')

    def test_lost_independent_approval_or_scope_refuses_before_handshake(self):
        with self.assertRaises(ValueError), self.hold() as received:
            self.proof = replace(self.proof, approval_sha256='f'*64)
            received.backend.authenticate(Mock())
        self.seal_envelope()
        with self.hold() as received:
            backend = received.backend
        raw = Mock()
        with self.assertRaises(ValueError):
            backend.authenticate(raw)
        self.assertEqual(raw.mock_calls, [])

    def test_unprivileged_runtime_checks_precede_credential_reads(self):
        with patch.object(edge, '_privileges', side_effect=ValueError('Invalid identity')), \
             patch.object(edge, '_credential') as reader, self.assertRaises(ValueError), self.hold():
            self.fail('Invalid runtime identity accepted')
        reader.assert_not_called()

    def test_public_edge_key_cannot_be_reused_from_private_backend_role(self):
        path = self.fixture.authority/self.fixture.pair.pair_id/'client-key.pem'
        reused = path.read_bytes()
        chain = retained._ssl('req', '-new', '-x509', '-key', str(path), '-days', '3',
                              '-subj', '/CN=recovery.example.ts.net',
                              '-addext', 'subjectAltName=DNS:recovery.example.ts.net',
                              '-addext', 'basicConstraints=CA:FALSE', '-addext', 'keyUsage=digitalSignature',
                              '-addext', 'extendedKeyUsage=serverAuth')
        self.write('secondary-edge-chain', chain)
        self.write('secondary-edge-key', reused)
        self.envelope.update(publicChainSha256=digest(chain), publicLeafSha256=retained._certificate_sha(chain),
                             publicKeySha256=digest(retained._ssl('pkey', '-passin', 'pass:', '-pubout', value=reused)))
        dates, record = material._validity(chain), self.fixture.record
        self.envelope['notBeforeSec'] = max(dates[0], record['caNotBeforeSec'], record['server']['notBeforeSec'], record['client']['notBeforeSec'])
        self.envelope['notAfterSec'] = min(dates[1], record['caNotAfterSec'], record['server']['notAfterSec'], record['client']['notAfterSec'])
        self.seal_envelope()
        with self.assertRaises(ValueError), self.hold():
            self.fail('Public/private key reuse accepted')


if __name__ == '__main__':
    unittest.main()
