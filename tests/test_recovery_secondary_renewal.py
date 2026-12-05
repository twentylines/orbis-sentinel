"""Offline fixture exercising real private custody, certificate checks, and replay."""

from contextlib import contextmanager, nullcontext
from dataclasses import asdict, replace
import fcntl
import os
from pathlib import Path
import shutil
import unittest
from unittest.mock import Mock, patch

from orbis_sentinel import recovery_https_install as retained, recovery_secondary_admission as admission
from orbis_sentinel import recovery_secondary_https_namespace as secondary, recovery_secondary_startup as startup
from orbis_sentinel.bootstrap_source import digest, encoded
from orbis_sentinel.recovery_secondary_https_activation import SecondaryHttpsWitness
from orbis_sentinel.recovery_secondary_policy import SecondaryPolicyObservation
from orbis_sentinel import recovery_secondary_renewal as renewal
import test_recovery_secondary_backend as backend_fixtures


class SecondaryRenewalTests(unittest.TestCase):
    hostname = 'recovery.example.ts.net'

    def setUp(self):
        self.openssl = shutil.which('openssl')
        if not self.openssl:
            self.skipTest('OpenSSL fixture binary unavailable')
        patcher = patch.object(retained, 'SSL_TOOL', self.openssl)
        patcher.start()
        self.addCleanup(patcher.stop)
        fixture = backend_fixtures.SecondaryBackendTests('test_observed_material_matches_held_route_and_real_tls_peer')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture = fixture
        self.lease = fixture.lease
        self.primary = self.lease.primary
        self.state = fixture.pairs.root / 'secondary-public'
        patcher = patch.object(secondary, 'STATE', self.state)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.certificates = fixture.pairs.root / 'testing-ca'
        self.certificates.mkdir(mode=0o700)
        self.ca_key = self.certificates / 'ca.key'
        self.ca = self.certificates / 'ca.pem'
        self.write(self.ca_key, retained._key())
        self.write(self.ca, retained._ssl(
            'req', '-new', '-x509', '-key', str(self.ca_key), '-days', '90', '-subj', '/CN=Offline Renewal Test CA',
            '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0', '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
            '-addext', 'subjectKeyIdentifier=hash'))
        empty_store = self.certificates / 'empty'
        empty_store.mkdir(mode=0o700)
        patcher = patch.object(retained, 'CONTROL_ENV', {**retained.CONTROL_ENV,
                              'SSL_CERT_FILE': str(self.ca), 'SSL_CERT_DIR': str(empty_store)})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.old_chain, old_key = self.issue('old', days=3)
        self.new_chain, self.new_key = self.issue('next', days=8)
        profile = retained._canonical(self.lease.review)['tailscaleProfile']
        self.edge_digest = digest(encoded(profile))
        self.old_gen = self.lease.inputs['verification']['edge']['generation']
        self.old = self.state / 'generations' / self.old_gen
        for directory in (self.state, self.old.parent, self.old, self.state / 'launch-authorizations'):
            directory.mkdir(mode=0o700)
        old_facts = encoded({
            'certificateSha256': retained._certificate_sha(self.old_chain),
            'publicKeySha256': digest(retained._certificate_key(self.old_chain)),
            'chainSha256': digest(self.old_chain), 'trustSha256': None,
            'leafExpiresAtSec': retained._certificate_expiry(self.old_chain),
        })
        stage = encoded({
            'schema': secondary.STAGE, 'namespace': secondary.NAME, 'generation': self.old_gen,
            'installationId': self.primary.installation_id,
            'primaryPredecessorSha256': digest(encoded(asdict(self.primary))), 'profileSha256': self.edge_digest,
            'factsSha256': digest(old_facts), 'chainSha256': digest(self.old_chain), 'keySha256': digest(old_key),
        })
        for name, body in {'profile.json': encoded(profile), 'chain.pem': self.old_chain, 'key.pem': old_key,
                           'facts.json': old_facts, 'stage.json': stage}.items():
            self.write(self.old / name, body)
        scope = self.lease.inputs['verification']
        scope['edge'].update(receiptSha256=digest(stage), certificateSha256=retained._certificate_sha(self.old_chain))
        remote = self.lease.inputs['observation']
        remote.update(scope['edge'], policyConfigurationSha256=digest(encoded(scope)))
        self.lease.binding['remoteEdge'] = {name: remote[name] for name in admission.EDGE_FIELDS}
        fixture.publish_review()
        self.package = {'version': '0.1.0-dev.34', 'packageSha256': self.lease.inputs['package_sha256'],
                        'sourceCommit': 'a' * 40, 'profileSha256': 'b' * 64}
        launch = {'schema': startup.LAUNCH, 'operationId': self.lease.operation,
                  'approvalSha256': digest(encoded(self.lease.approval)), 'reviewSha256': digest(self.lease.review),
                  'publicGeneration': self.old_gen, 'publicStageSha256': digest(stage),
                  'publicCertificateSha256': scope['edge']['certificateSha256'], 'packageSha256': self.package['packageSha256'],
                  'backendGeneration': fixture.pair.pair_id, 'backendPairSha256': fixture.pair.pair_sha256}
        selected = {'schema': startup.SELECTION, 'operationId': launch['operationId'],
                    'approvalSha256': launch['approvalSha256'], 'launchSha256': digest(encoded(launch)),
                    'unitPlanSha256': 'c' * 64, 'envelopeSha256': 'd' * 64, 'packageBinding': self.package}
        owner = self.state / 'launch-authorizations'
        self.write(owner / startup.SELECTION_FILE, encoded(selected))
        self.write(owner / f'{self.lease.operation}.json', encoded(launch))
        self.edge = SecondaryHttpsWitness(self.old_gen, self.edge_digest, scope['edge']['certificateSha256'],
                                          selected['unitPlanSha256'], 'e' * 64, self.verify_witness)
        self.effective_policy = SecondaryPolicyObservation(digest(encoded(scope)), remote['nodeSha256'],
                                                           remote['policySha256'], encoded(scope))
        self.witness_available = True
        self.journal = self.state / renewal.DIRECTORY

    @staticmethod
    def write(path, body):
        path.write_bytes(body)
        path.chmod(0o600)

    def issue(self, name, *, days, host=None, key=None, trusted=True):
        key = key or retained._key()
        hostname = host or self.hostname
        key_path = self.certificates / f'{name}.key'
        self.write(key_path, key)
        args = ['-key', str(key_path), '-subj', '/CN=' + hostname,
                '-addext', 'subjectAltName=DNS:' + hostname,
                '-addext', 'basicConstraints=critical,CA:FALSE',
                '-addext', 'keyUsage=critical,digitalSignature',
                '-addext', 'extendedKeyUsage=serverAuth']
        if not trusted:
            return retained._ssl('req', '-new', '-x509', '-days', str(days), *args), key
        csr = retained._ssl('req', '-new', *args)
        extensions = self.certificates / f'{name}.cnf'
        self.write(extensions, (f'subjectAltName=DNS:{hostname}\nbasicConstraints=critical,CA:FALSE\n'
                    'keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n'
                    'authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n').encode())
        number = int(digest(name.encode())[:12], 16)
        chain = retained._ssl('x509', '-req', '-CA', str(self.ca), '-CAkey', str(self.ca_key), '-days', str(days),
                              '-set_serial', str(number), '-extfile', str(extensions), value=csr)
        return chain, key

    def verify_witness(self):
        if not self.witness_available:
            raise ValueError('Synthetic active wire witness drift')

    @contextmanager
    def hold_edge(self):
        yield self.edge

    @contextmanager
    def hold_policy(self):
        yield lambda: self.effective_policy

    def authority(self):
        return dict(inspect_primary=lambda: self.primary, inspect_package=lambda: self.package,
                    hold_active_edge=self.hold_edge, hold_current_policy=self.hold_policy)

    def prepare(self, chain=None, key=None):
        return renewal.prepare_secondary_renewal(self.new_chain if chain is None else chain,
                                                 self.new_key if key is None else key, **self.authority())

    def hold(self, result, digest_override=None):
        return renewal.hold_secondary_renewal(result.predecessor_slot, digest_override or result.receipt_sha256,
                                             **self.authority())

    def snapshot(self):
        roots = (self.state, self.lease.store, self.fixture.authority, self.fixture.secondary,
                 self.fixture.pairs.private, self.fixture.pairs.receiver)
        collected = {}
        for root in roots:
            for path in root.rglob('*'):
                if self.journal != path and self.journal not in path.parents:
                    collected[path] = (path.lstat().st_ino, path.lstat().st_mode,
                                       path.readlink() if path.is_symlink() else path.read_bytes() if path.is_file() else None)
        return collected

    def test_prepares_trusted_successor_preserves_active_custody_and_replays_in_place(self):
        before = self.snapshot()
        result = self.prepare()
        folder = self.journal / result.predecessor_slot
        self.assertEqual({file.name for file in folder.iterdir()}, renewal.RECORD_FILES)
        self.assertEqual((folder / 'chain.pem').read_bytes(), self.new_chain)
        self.assertEqual(list(self.old.parent.iterdir()), [self.old])
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(len(list(self.journal.iterdir())), 1)
        first = {file.name: file.stat().st_ino for file in folder.iterdir()}
        self.assertEqual(self.prepare(), result)
        with self.hold(result) as (observed, verify):
            self.assertEqual(result, observed)
            verify()
        with self.assertRaises(ValueError):
            verify()
        self.assertEqual({file.name: file.stat().st_ino for file in folder.iterdir()}, first)
        record = (folder / renewal.RECEIPT).read_bytes()
        self.assertNotIn(b'admin@example.com', record)
        self.assertNotIn(b'PRIVATE KEY', record)

    def test_installed_stage_action_reserves_one_candidate_without_changing_active_authority(self):
        active = self.snapshot()
        verify_daemon = Mock()
        verify_package = Mock()
        approved = retained._canonical(self.lease.review)
        def effective_policy():
            return self.effective_policy

        stage = dict(package={'binding': self.package}, verify_package=verify_package,
                     inspect_primary=lambda: self.primary, policy_inputs=self.state / 'protected-policy-source')
        peer = (321, verify_daemon)
        with (patch.object(startup, '_hold_secondary_startup', return_value=nullcontext(
                  (None, None, None, self.edge, effective_policy, None))) as startup_hold,
              patch.object(renewal, 'hold_running_companion', return_value=nullcontext(peer)) as companion_hold,
              patch.object(renewal.tailscale, 'request_recovery_certificate',
                           return_value=self.new_key + self.new_chain) as request):
            with patch.object(retained, 'RENEWAL_WINDOW_SECONDS', 0):
                self.assertEqual(startup.stage_secondary_public_renewal(**stage)['phase'],
                                 'secondary-public-renewal-not-due')
            companion_hold.assert_not_called()
            request.assert_not_called()
            self.assertFalse(self.journal.exists())
            prepared = startup.stage_secondary_public_renewal(**stage)
            self.assertEqual(prepared['phase'], 'secondary-public-renewal-candidate-staged')
            startup_hold.assert_called_with(**stage, system=None)
            companion_hold.assert_called_once_with(self.primary.installation_id)
            request.assert_called_once_with(approved['tailscaleBinding'], approved['tailscaleProfile'],
                                            expected_node_sha256=approved['remoteObservation']['nodeSha256'],
                                            expected_peer_pid=321)
            self.assertGreater(verify_daemon.call_count, 1)
            with renewal.hold_secondary_renewal(prepared['predecessorSlot'], prepared['receiptSha256'],
                                                **self.authority()) as (result, verify):
                verify()
                self.assertEqual(result.certificate_sha256, retained._certificate_sha(self.new_chain))
            self.assertEqual(startup.stage_secondary_public_renewal(**stage), prepared)
            companion_hold.assert_called_once()
            request.assert_called_once()
            self.assertEqual(self.snapshot(), active)

    def test_joined_request_refuses_revoked_policy_before_reserving_candidate(self):
        original = self.effective_policy

        def request(*_, **_options):
            self.effective_policy = replace(original, node_sha256='0' * 64)
            return self.new_key + self.new_chain

        with (patch.object(renewal, 'hold_running_companion', return_value=nullcontext((321, lambda: None))),
              patch.object(renewal.tailscale, 'request_recovery_certificate', side_effect=request),
              self.assertRaises(ValueError)):
            renewal.prepare_requested_secondary_renewal(**self.authority())
        self.assertEqual(list(self.journal.iterdir()), [])

    def test_rejects_wrong_host_wrong_key_untrusted_and_shorter_certificate(self):
        alternate, alternate_key = self.issue('foreign', days=9, host='not-approved.example.ts.net')
        untrusted, untrusted_key = self.issue('untrusted', days=9, trusted=False)
        shorter, shorter_key = self.issue('shorter', days=2)
        for chain, key in ((alternate, alternate_key), (untrusted, untrusted_key),
                           (shorter, shorter_key), (self.new_chain, alternate_key),
                           (self.new_chain, self.new_key + b'foreign trailing bytes\n')):
            with self.subTest(certificate=retained._certificate_sha(chain)), self.assertRaises(ValueError):
                self.prepare(chain, key)
            self.assertFalse(self.journal.exists())
        with self.assertRaises(ValueError):
            self.prepare(self.old_chain, (self.old / 'key.pem').read_bytes())
        self.assertFalse(self.journal.exists())

    def test_rejects_backend_key_reuse(self):
        client_key = self.fixture.authority / self.fixture.pair.pair_id / 'client-key.pem'
        chain, key = self.issue('reused-backend', days=10, key=client_key.read_bytes())
        with self.assertRaises(ValueError):
            self.prepare(chain, key)
        self.assertFalse(self.journal.exists())

    def test_rejects_changed_primary_admin_policy_and_wire_identity(self):
        initial = self.primary
        self.primary = replace(self.primary, primary_pair_sha256='9' * 64)
        with self.assertRaises(ValueError):
            self.prepare()
        self.primary = initial
        policy = self.effective_policy
        self.effective_policy = replace(policy, policy_sha256='9' * 64)
        with self.assertRaises(ValueError):
            self.prepare()
        scope = retained._canonical(policy._configuration)
        scope['administratorIds']['admin@example.com'] = 999
        altered = encoded(scope)
        self.effective_policy = replace(policy, configuration_sha256=digest(altered), _configuration=altered)
        with self.assertRaises(ValueError):
            self.prepare()
        self.effective_policy = policy
        self.witness_available = False
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertFalse(self.journal.exists())

    def test_rejects_a_different_successor_for_the_same_epoch(self):
        result = self.prepare()
        alternate, alternate_key = self.issue('alternate-next', days=9)
        with self.assertRaises(ValueError):
            self.prepare(alternate, alternate_key)
        self.assertEqual({item.name for item in self.journal.iterdir()}, {result.predecessor_slot})
        self.assertEqual(self.prepare(), result)

    def test_interruption_resumes_exact_pending_candidate_while_reader_refuses_pending(self):
        real_rename = os.rename

        def interrupted(source, target, **options):
            if source == f'.{target}.preparing':
                raise OSError('synthetic interruption before the directory commit')
            return real_rename(source, target, **options)

        before = self.snapshot()
        with patch.object(renewal.os, 'rename', side_effect=interrupted), self.assertRaises(OSError):
            self.prepare()
        pending, = self.journal.iterdir()
        record = (pending / renewal.RECEIPT).read_bytes()
        value = retained._canonical(record)
        with self.assertRaises((OSError, ValueError)), renewal.hold_secondary_renewal(
                value['predecessorSlot'], digest(record), **self.authority()):
            self.fail('Interrupted candidate was treated as completed')
        result = self.prepare()
        self.assertFalse(pending.exists())
        self.assertEqual(result.receipt_sha256, digest(record))
        self.assertEqual(self.snapshot(), before)

    def test_foreign_receipt_and_tampered_candidate_are_refused(self):
        result = self.prepare()
        with self.assertRaises(ValueError), self.hold(result, 'f' * 64):
            self.fail('Foreign receipt digest passed')
        self.write(self.journal / result.predecessor_slot / 'facts.json', b'{}')
        with self.assertRaises(ValueError), self.hold(result):
            self.fail('Tampered candidate passed')
        with self.assertRaises(ValueError):
            self.prepare()

    def test_journal_lock_excludes_another_preflight_and_holds_against_custody_change(self):
        result = self.prepare()
        descriptor = os.open(self.journal, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                self.prepare()
        finally:
            os.close(descriptor)
        with self.assertRaises(ValueError), self.hold(result):
            self.witness_available = False

    def test_rejects_active_stage_replacement_and_missing_published_admission(self):
        active = self.lease.store / 'active'
        active.unlink()
        with self.assertRaises((OSError, ValueError)):
            self.prepare()
        active.symlink_to('operations/' + self.lease.operation)
        old_stage = self.old / 'stage.json'
        self.write(old_stage, old_stage.read_bytes() + b'\n')
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertFalse(self.journal.exists())

    def test_rejects_a_package_rebind_and_preserves_an_unrelated_journal_path(self):
        approved = self.package
        self.package = {**approved, 'packageSha256': 'f' * 64}
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertFalse(self.journal.exists())
        self.package = approved
        foreign = self.fixture.pairs.root / 'foreign-renewal-journal'
        foreign.mkdir(mode=0o700)
        self.journal.symlink_to(foreign)
        with self.assertRaises((OSError, ValueError)):
            self.prepare()
        self.assertTrue(self.journal.is_symlink())
        self.assertEqual(list(foreign.iterdir()), [])
