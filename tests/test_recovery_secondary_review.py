from dataclasses import replace
from hashlib import sha256
import json
import unittest

from orbis_sentinel import recovery_https_install as https
from orbis_sentinel.recovery_https_edge import profile as verify_profile
from orbis_sentinel import recovery_secondary_review as subject
from orbis_sentinel import recovery_tailscale as tailscale
from orbis_sentinel.bootstrap_source import digest, encoded


def hash_fixture(value):
    return sha256(value.encode()).hexdigest()


def review_inputs(predecessor, origin):
    provisioning = {
        'schema': https.TAILSCALE_INPUT, 'origin': origin,
        'tailnet': 'example', 'nodeId': 'node-id', 'tag': 'tag:orbis-recovery', 'relayPort': 19443,
    }
    profile, binding = https._tailscale_input(provisioning)
    backend = {'address': '127.0.0.1', 'port': 19444, 'clientLeafSha256': hash_fixture('secondary client leaf')}
    profile = verify_profile(encoded({**profile, 'upstreamPort': backend['port']}))
    edge = {name: hash_fixture(name) for name in ('generation', 'receiptSha256', 'certificateSha256')}
    edge['profileSha256'] = digest(encoded(profile))
    verification = {
        **binding, 'schema': tailscale.GATED_SCHEMA, 'administrators': ['admin@example.com'],
        'administratorIds': {'admin@example.com': 335}, 'denied': ['member@example.com'],
        'installationId': predecessor.installation_id, 'edge': edge,
    }
    return {
        'operation': hash_fixture('operation'), 'package_sha256': hash_fixture('package'),
        'predecessor': predecessor, 'provisioning': provisioning, 'backend': backend, 'verification': verification,
        'observation': {**edge, 'schema': subject.OBSERVATION, 'nodeSha256': hash_fixture('node'),
                        'nodeBindingSha256': digest(encoded(binding)), 'policySha256': hash_fixture('policy'),
                        'policyConfigurationSha256': digest(encoded(verification)),
                        'backendBindingSha256': digest(encoded(backend))},
    }


class SecondaryRecoveryReviewTests(unittest.TestCase):
    def setUp(self):
        names = https.LocalRecoveryPredecessor.__dataclass_fields__
        predecessor = https.LocalRecoveryPredecessor(**{name: hash_fixture(name) for name in names})
        self.inputs = review_inputs(predecessor, 'https://recovery.example.ts.net:9443')

    def test_review_binds_exact_local_worker_package_route_and_policy_without_secrets(self):
        records = subject.prepare_review(**self.inputs)
        plan = json.loads(records)
        original = self.inputs['predecessor']
        self.assertEqual(plan['localPredecessor']['setup_sha256'], original.setup_sha256)
        self.assertEqual(plan['localPredecessor']['primary_pair_sha256'], original.primary_pair_sha256)
        self.assertEqual(plan['packageSha256'], self.inputs['package_sha256'])
        self.assertEqual(plan['tailscaleProfile']['origin'], self.inputs['provisioning']['origin'])
        self.assertEqual(plan['backendEndpoint'], self.inputs['backend'])
        self.assertEqual(plan['remoteObservation'], self.inputs['observation'])
        self.assertEqual(plan['policyConfigurationSha256'], digest(encoded(self.inputs['verification'])))
        self.assertNotIn(b'admin@example.com', records)
        self.assertNotIn(b'member@example.com', records)
        subject.require_unchanged_review(records, digest(records), **self.inputs)

    def test_rejects_verification_for_different_installation_node_or_relay(self):
        for key, alternate in (('installationId', 'f' * 64), ('nodeId', 'other-node'), ('relayPort', 19444)):
            with self.subTest(binding=key), self.assertRaises(ValueError):
                subject.prepare_review(**{**self.inputs,
                                          'verification': {**self.inputs['verification'], key: alternate}})

    def test_defensive_checks_reject_public_edge_or_policy_observation_substitution(self):
        for key in ('profileSha256', 'certificateSha256', 'receiptSha256', 'generation',
                    'nodeBindingSha256', 'policyConfigurationSha256'):
            with self.subTest(observation=key), self.assertRaises(ValueError):
                subject.prepare_review(**{**self.inputs, 'observation': {**self.inputs['observation'], key: 'a' * 64}})

    def test_unchanged_provider_observation_cannot_approve_a_different_administrator(self):
        verification = {**self.inputs['verification'],
                        'administrators': ['other@example.com'], 'administratorIds': {'other@example.com': 980}}
        with self.assertRaises(ValueError):
            subject.prepare_review(**{**self.inputs, 'verification': verification})

    def test_secondary_endpoint_rejects_primary_relay_and_non_loopback_addresses(self):
        for fields in ({'port': 9444}, {'port': 9443}, {'port': 19443}, {'address': '0.0.0.0'},
                       {'clientLeafSha256': 'f' * 64}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                subject.prepare_review(**{**self.inputs, 'backend': {**self.inputs['backend'], **fields}})

    def test_local_certificate_worker_or_publication_changes_invalidate_review(self):
        review = subject.prepare_review(**self.inputs)
        primary = self.inputs['predecessor']
        for key in ('attachment_sha256', 'certificate_sha256', 'setup_sha256', 'primary_pair_sha256', 'main_sha256'):
            with self.subTest(predecessor=key), self.assertRaises(ValueError):
                subject.require_unchanged_review(review, digest(review), **{
                    **self.inputs, 'predecessor': replace(primary, **{key: 'b' * 64}),
                })

    def test_provider_policy_change_or_new_remote_node_invalidates_existing_review(self):
        review = subject.prepare_review(**self.inputs)
        for key in ('policySha256', 'nodeSha256'):
            with self.subTest(observation=key), self.assertRaises(ValueError):
                subject.require_unchanged_review(review, digest(review), **{
                    **self.inputs, 'observation': {**self.inputs['observation'], key: 'b' * 64},
                })

    def test_cannot_use_current_local_certificate_for_the_remote_endpoint(self):
        cert = self.inputs['predecessor'].certificate_sha256
        verification = {**self.inputs['verification'],
                        'edge': {**self.inputs['verification']['edge'], 'certificateSha256': cert}}
        observation = {**self.inputs['observation'], 'certificateSha256': cert,
                       'policyConfigurationSha256': digest(encoded(verification))}
        with self.assertRaises(ValueError):
            subject.prepare_review(**{**self.inputs, 'verification': verification, 'observation': observation})

    def test_review_content_or_other_approval_cannot_be_substituted(self):
        record = subject.prepare_review(**self.inputs)
        with self.assertRaises(ValueError):
            subject.require_unchanged_review(record, 'f' * 64, **self.inputs)
        amended = record.rstrip() + b'\n\n'
        with self.assertRaises(ValueError):
            subject.require_unchanged_review(amended, digest(amended), **self.inputs)
