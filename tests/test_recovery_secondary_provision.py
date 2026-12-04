"""Local fixtures for the inactive secondary provisioning transaction."""

from dataclasses import replace
from ipaddress import ip_address
import os
import unittest
from unittest.mock import Mock, patch

from orbis_sentinel import recovery_backend_tls as tls, recovery_https_install as retained
from orbis_sentinel import recovery_secondary_admission as admission
from orbis_sentinel import recovery_secondary_https_namespace as namespace
from orbis_sentinel import recovery_secondary_provision as subject, recovery_tailscale as tailscale
from orbis_sentinel.bootstrap_source import decode, digest, encoded
import test_recovery_backend_tls as pair_fixture
import test_recovery_secondary_https_namespace as https_fixture


class SecondaryProvisionTests(unittest.TestCase):
    def setUp(self):
        self.https = https_fixture.SecondaryHttpsNamespaceTests()
        self.https.setUp()
        self.addCleanup(self.https.doCleanups)
        self.pairs = pair_fixture.Pairs()
        self.pairs.setUp()
        self.addCleanup(self.pairs.doCleanups)
        pair_sha = self.pairs.prepare()
        self.primary_intent = {**self.pairs.intent, 'pairSha256': pair_sha}
        self.primary = replace(self.https.predecessor, primary_pair_sha256=pair_sha)
        self.current = self.primary
        self.root = self.https.area
        self.store = self.root / 'provision-state'
        self.inputs = self.root / 'inputs'
        self.daemon = self.root / 'daemon'
        self.remote_listener = self.root / 'remote-listener'
        self.remote_authority = self.root / 'remote-authority'
        self.admission = self.root / 'admission'
        self.policy = self.root / 'policy'
        for directory in (self.inputs, self.daemon, self.policy):
            directory.mkdir(mode=0o700)
        self.provisioning_file = self.inputs / 'provisioning.json'
        self.provisioning = {'schema': retained.TAILSCALE_INPUT, 'origin': self.https.public['origin'],
                             'tailnet': 'example', 'nodeId': 'node-id', 'tag': 'tag:orbis-recovery',
                             'relayPort': 19443}
        self.write(self.provisioning_file, encoded(self.provisioning))
        self.node = ((111, 222, 333), frozenset({ip_address('100.64.20.1')}), 'nodekey:' + '2' * 64)
        certificate = (self.https.folder / 'key.pem').read_bytes() + self.https.chain
        self.issue = self.mock(tailscale, 'request_recovery_certificate', return_value=certificate)
        self.observe_node = self.mock(tailscale, '_observe_node', return_value=self.node)
        self.mock(tailscale, '_request', side_effect=AssertionError('unexpected network request'))
        self.mock(tailscale, '_control_request', side_effect=AssertionError('unexpected provider request'))
        self.package_check = Mock()
        self.public_trust = self.mock(namespace, '_verify_public_chain')
        self.mock(tailscale, 'SOCKET_DIR', self.daemon)
        self.mock(tls, 'SECONDARY_LISTENER_ROOT', self.remote_listener)
        self.mock(tls, 'SECONDARY_AUTHORITY_ROOT', self.remote_authority)
        self.mock(subject, 'STORE', self.store)
        self.mock(admission, 'STORE', self.admission)
        self.arguments = {'operation': '4' * 64, 'package_sha256': '5' * 64, 'predecessor': self.primary,
                          'inputs': self.inputs, 'listen_port': self.https.public['upstreamPort'],
                          'verify_primary': lambda: self.current, 'hold_primary_keys': self.hold_primary,
                          'verify_package': self.package_check}

    def mock(self, obj, name, *args, **kwargs):
        change = patch.object(obj, name, *args, **kwargs)
        self.addCleanup(change.stop)
        return change.start()

    @staticmethod
    def write(path, body):
        path.write_bytes(body)
        path.chmod(0o600)

    @staticmethod
    def snapshot(*directories):
        return {str(file): (file.stat().st_ino, file.read_bytes()) for directory in directories
                for file in directory.rglob('*') if file.is_file()}

    def hold_primary(self):
        return tls.held_prepared_pair(self.pairs.plan, self.primary_intent)

    def prepare(self, **changes):
        return subject.prepare_secondary_provision(**(self.arguments | changes))

    def hold_review(self, prepared, **changes):
        arguments = self.arguments | {'receipt_sha256': prepared.receipt_sha256, 'policy_inputs': self.policy}
        return subject.hold_prepared_secondary_review(**(arguments | changes))

    def prepare_policy(self, prepared):
        verification = {
            'schema': tailscale.GATED_SCHEMA, 'tailnet': 'example', 'nodeId': 'node-id',
            'tag': 'tag:orbis-recovery', 'relayPort': 19443, 'administrators': ['admin@example.com'],
            'administratorIds': {'admin@example.com': 335}, 'denied': ['member@example.com'],
            'installationId': self.primary.installation_id, 'edge': prepared.edge_reference,
        }
        self.write(self.policy / 'verification.json', encoded(verification))
        self.write(self.policy / 'policy-token', b'synthetic provider credential')
        self.mock(tailscale, '_policy_credential', return_value=lambda: 'synthetic scoped token')
        self.mock(tailscale, '_verify_control_node')
        self.mock(tailscale, '_verify_active_policy', return_value='6' * 64)

    def test_exact_replay_reuses_trusted_stage_and_disjoint_keys_without_selecting_a_route(self):
        original = self.snapshot(self.https.primary, self.pairs.root)
        prepared = self.prepare()
        first = self.snapshot(self.root)
        self.assertEqual(self.prepare(), prepared)
        self.assertEqual(self.snapshot(self.root), first)
        self.assertEqual(self.snapshot(self.https.primary, self.pairs.root), original)
        self.issue.assert_called_once()
        self.assertGreaterEqual(self.public_trust.call_count, 2)
        self.assertTrue(self.package_check.called)
        receipt_path = self.store / subject.RECEIPT
        receipt = receipt_path.read_bytes()
        self.assertEqual(digest(receipt), prepared.receipt_sha256)
        self.assertEqual(receipt_path.stat().st_mode & 0o777, 0o600)
        value = decode(receipt)
        self.assertEqual(value['primaryPredecessorSha256'], digest(encoded(subject.asdict(self.primary))))
        self.assertEqual(value['packageSha256'], self.arguments['package_sha256'])
        self.assertEqual((value['httpsPort'], value['relayPort'], value['backendPort']), (9443, 19443, 19444))
        self.assertNotIn(b'.ts.net', receipt)
        self.assertNotIn(b'-----BEGIN', receipt)
        self.assertFalse((self.https.secondary / 'active').exists())
        self.assertFalse(self.admission.exists())

    def test_failed_public_trust_leaves_only_bound_intent_and_foreign_retry_refuses(self):
        self.public_trust.side_effect = ValueError('fixture untrusted certificate')
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertEqual(os.listdir(self.store), [subject.INTENT])
        self.assertFalse(self.remote_authority.exists())
        self.assertFalse(self.remote_listener.exists())
        before = self.snapshot(self.root)
        with self.assertRaises(ValueError):
            self.prepare(package_sha256='a' * 64)
        self.assertEqual(self.snapshot(self.root), before)
        self.issue.assert_called_once()
        self.public_trust.side_effect = None
        self.assertTrue(self.prepare().receipt_sha256)
        self.assertEqual(self.issue.call_count, 2)

    def test_changed_inputs_ports_predecessor_or_confirmed_node_do_not_reuse_the_receipt(self):
        self.prepare()
        before = self.snapshot(self.root)
        for changes in ({'operation': 'a' * 64}, {'package_sha256': 'b' * 64}, {'listen_port': 19445}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.prepare(**changes)
        self.current = replace(self.primary, main_sha256='2' * 64)
        with self.assertRaises(ValueError):
            self.prepare(predecessor=self.current)
        self.current = self.primary
        self.observe_node.return_value = (*self.node[:2], 'nodekey:' + '3' * 64)
        with self.assertRaises(ValueError):
            self.prepare()
        self.observe_node.return_value = self.node
        for changed in ({**self.provisioning, 'nodeId': 'other-node'}, {**self.provisioning, 'relayPort': 19445}):
            with self.subTest(changed=changed):
                self.write(self.provisioning_file, encoded(changed))
                with self.assertRaises(ValueError):
                    self.prepare()
        self.write(self.provisioning_file, encoded(self.provisioning))
        self.assertEqual(self.snapshot(self.root), before)
        self.issue.assert_called_once()

    def test_completed_receipt_never_reissues_missing_stage_or_backend(self):
        prepared = self.prepare()
        key = self.remote_listener / prepared.backend.pair_id / 'server-key.pem'
        staged = self.https.folder.parent / prepared.generation / 'stage.json'
        for path in (key, staged):
            with self.subTest(path=path):
                hidden = path.with_name(path.name + '.held')
                path.rename(hidden)
                try:
                    before = self.snapshot(self.root)
                    with self.assertRaises((OSError, ValueError)):
                        self.prepare()
                    self.assertEqual(self.snapshot(self.root), before)
                finally:
                    hidden.rename(path)
        self.issue.assert_called_once()

    def test_exact_pending_receipt_is_reconciled_without_regenerating(self):
        prepared = self.prepare()
        receipt = self.store / subject.RECEIPT
        pending = self.store / subject.PENDING_RECEIPT
        receipt.rename(pending)
        self.prepare_policy(prepared)
        with self.assertRaises(ValueError), self.hold_review(prepared):
            self.fail('pending receipt authorized review')
        original = pending.read_bytes()
        self.write(pending, encoded({**decode(original), 'backendPort': 19445}))
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertFalse(receipt.exists())
        self.write(pending, original)
        self.assertEqual(self.prepare(), prepared)
        self.assertEqual(receipt.read_bytes(), original)
        self.assertFalse(pending.exists())
        self.issue.assert_called_once()

    def test_preflight_holds_exact_inputs_and_bound_policy_until_review_exits(self):
        prepared = self.prepare()
        self.prepare_policy(prepared)
        with self.hold_review(prepared) as observe:
            provision = observe()
            result = decode(provision.review)
            self.assertEqual(provision.remote_pair_sha256, prepared.backend.pair_sha256)
            self.assertEqual(result['packageSha256'], self.arguments['package_sha256'])
            self.assertEqual(result['backendEndpoint']['port'], self.arguments['listen_port'])
            self.assertEqual(result['remoteObservation']['receiptSha256'], prepared.stage_sha256)
        with self.assertRaises(ValueError):
            observe()
        with self.assertRaises(ValueError), self.hold_review(prepared, receipt_sha256='f' * 64):
            self.fail('different receipt authorized review')
        with self.assertRaises(ValueError), self.hold_review(prepared) as observe:
            self.observe_node.return_value = (*self.node[:2], 'nodekey:' + 'e' * 64)
            observe()
        self.assertFalse(self.admission.exists())
        self.issue.assert_called_once()

    def test_missing_or_unbound_primary_pair_and_local_port_collisions_refuse_without_side_effects(self):
        with self.assertRaises(ValueError):
            self.prepare(listen_port=9444)
        self.current = replace(self.primary, primary_pair_sha256='e' * 64)
        with self.assertRaises(ValueError):
            self.prepare(predecessor=self.current)
        self.current = self.primary
        self.package_check.side_effect = ValueError('fixture signed package refusal')
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertFalse(self.store.exists())
        self.issue.assert_not_called()
