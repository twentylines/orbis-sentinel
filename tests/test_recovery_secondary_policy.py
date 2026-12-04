"""Check the separate live policy contract using controlled daemon/API fixtures."""

from ipaddress import ip_address
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from orbis_sentinel import recovery_secondary_policy as subject, recovery_sessions
from orbis_sentinel.bootstrap_source import digest, encoded
from orbis_sentinel.recovery_secondary_https_activation import SecondaryHttpsWitness
from orbis_sentinel.recovery_secondary_https_namespace import NAME, StagedSecondaryHttps, namespace


class SecondaryPolicyTests(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory(prefix='secondary-policy-')
        self.addCleanup(work.cleanup)
        self.path = Path(work.name).resolve()
        self.daemon = self.path / 'daemon'
        self.daemon.mkdir(mode=0o700)
        self.verify_source = Mock()
        self.stage = StagedSecondaryHttps(namespace(NAME), 'a' * 64, 'b' * 64,
            'https://recovery.example.ts.net:9443', 19444, 'c' * 64, 'd' * 64, 'e' * 64,
            'f' * 64, 2_000_000_000, public_trust_verified=True, _check=Mock())
        self.witness = SecondaryHttpsWitness('a' * 64, 'd' * 64, 'e' * 64, '1' * 64, '2' * 64, Mock())
        self.receipt = '3' * 64
        self.config = {'schema': subject.tailscale.GATED_SCHEMA, 'tailnet': 'example', 'nodeId': 'node-id',
                       'tag': 'tag:orbis-recovery', 'relayPort': 19443, 'administrators': ['admin@example.com'],
                       'administratorIds': {'admin@example.com': 335}, 'denied': ['member@example.com'],
                       'installationId': self.stage.installation_id,
                       'edge': {'generation': self.stage.generation, 'receiptSha256': self.receipt,
                                'certificateSha256': self.stage.certificate_sha256,
                                'profileSha256': self.stage.profile_sha256}}
        self.write('verification.json', encoded(self.config))
        self.write('policy-token', b'fixture local credential')
        self.node = ((111, 222), frozenset({ip_address('100.64.20.1')}), 'nodekey:fixture')
        self.observe_node = self.start(patch.object(subject.tailscale, '_observe_node', return_value=self.node))
        self.provider_node = self.start(patch.object(subject.tailscale, '_verify_control_node'))
        self.provider_policy = self.start(patch.object(subject.tailscale, '_verify_active_policy', return_value='4' * 64))
        self.start(patch.object(subject.publisher, '_root'))
        self.start(patch.object(subject.tailscale, '_policy_credential', return_value=lambda: 'fixture scoped credential'))
        self.start(patch.object(subject.tailscale, 'SOCKET_DIR', self.daemon))
        self.start(patch.object(recovery_sessions, '_OWNER_UID', os.getuid()))

    def start(self, change):
        result = change.start()
        self.addCleanup(change.stop)
        return result

    def write(self, name, body):
        file = self.path / name
        file.write_bytes(body)
        file.chmod(0o600)

    def hold(self, witness=None):
        return subject.hold_secondary_policy(self.path, self.stage, self.witness if witness is None else witness,
                                             self.receipt, self.verify_source)

    def test_current_policy_and_node_are_held_under_the_distinct_secondary_edge(self):
        with self.hold() as check:
            observation = check()
            self.assertEqual(observation.configuration_sha256, digest(encoded(self.config)))
            self.assertEqual(observation.policy_sha256, '4' * 64)
            self.assertEqual(len(observation.node_sha256), 64)
            self.assertEqual(self.provider_policy.call_args.args[-2:],
                             (frozenset({'admin@example.com'}), frozenset({'member@example.com'})))
        self.assertEqual(self.observe_node.call_count, 2)
        self.provider_node.assert_called_once()
        with self.assertRaises(ValueError):
            check()

    def test_foreign_receipt_and_missing_live_witness_refuse_before_provider_reads(self):
        with self.assertRaises(ValueError), self.hold(self.stage):
            self.fail('Staging alone authorized a policy read')
        self.config['edge']['receiptSha256'] = '5' * 64
        self.write('verification.json', encoded(self.config))
        with self.assertRaises(ValueError), self.hold():
            self.fail('Foreign receipt authorized a policy read')
        self.observe_node.assert_not_called()

    def test_preflight_needs_the_exact_trusted_stage_and_does_not_observe_https(self):
        with self.assertRaises(ValueError), subject.hold_secondary_preflight_policy(
                self.path, self.stage, self.verify_source):
            self.fail('Preflight accepted a reference other than the stage receipt')
        self.observe_node.assert_not_called()
        self.config['edge']['receiptSha256'] = self.stage.stage_sha256
        self.write('verification.json', encoded(self.config))
        with subject.hold_secondary_preflight_policy(self.path, self.stage, self.verify_source) as check:
            self.assertEqual(check().configuration_sha256, digest(encoded(self.config)))
        self.witness._check.assert_not_called()
        with self.assertRaises(ValueError), self.hold():
            self.fail('Live policy scope accepted the preflight reference')

    def test_changed_peer_or_rewritten_input_refuses_after_reading_policy(self):
        replacement = ((111, 999), *self.node[1:])
        self.observe_node.side_effect = (self.node, replacement)
        with self.assertRaises(ValueError), self.hold() as check:
            check()
        self.observe_node.side_effect = None
        with self.assertRaises(ValueError), self.hold() as check:
            self.write('policy-token', b'changed fixture')
            check()
