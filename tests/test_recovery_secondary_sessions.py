"""Exercise scoped sessions with a published primary owner and a fixture admission lease."""

from contextlib import contextmanager
from dataclasses import replace
import json
import secrets
import threading
import unittest
from unittest import mock

from orbis_sentinel import bootstrap_source as source, recovery_listener_install as listener
from orbis_sentinel import recovery_sessions as recovery
from orbis_sentinel.controller_return import ControllerReturnApprovals
from orbis_sentinel.recovery_backend_tls import ListenerPeer, MODE
from orbis_sentinel.recovery_https_edge import LOCAL_ORIGIN, LOCAL_UPSTREAM_PORT
from orbis_sentinel.recovery_https_install import LocalRecoveryPredecessor
from orbis_sentinel import recovery_secondary_review as edge_review

import test_bootstrap_publication
from test_recovery_secondary_review import hash_fixture, review_inputs


class SecondaryRecoverySessionsTests(unittest.TestCase):
    def setUp(self):
        key = self.key = 'orbis-recovery-' + secrets.token_urlsafe(32)
        digest = recovery._recovery_key_digest(key)

        class LocalPublication(test_bootstrap_publication.PairedPublicationTests):
            key_digest = digest

            def prepare_fixture(self, **kwargs):
                def make_binding(f):
                    config = {'origin': LOCAL_ORIGIN, 'listenPort': LOCAL_UPSTREAM_PORT}
                    body = source.encoded({'schema': listener.BUILTIN_MARKER, 'operationId': 'e' * 64,
                        'installationId': f.installation, 'origin': LOCAL_ORIGIN,
                        'configSha256': source.digest(source.encoded(config)),
                        'transport': {'mode': MODE, 'pairId': 'f' * 64}})
                    backend = ListenerPeer(None, '3' * 64, lambda: None, pair_sha256='4' * 64)
                    return listener.SetupBinding(config, body, lambda: None, backend=backend)

                super().prepare_fixture(origin=LOCAL_ORIGIN, binding_factory=make_binding)

        self.publication = LocalPublication('runTest')
        self.addCleanup(self.publication.doCleanups)
        self.publication.setUp()
        self.publication.retire(self.publication.root('ready'))
        self.publication.root('publish')
        self.fixture = self.publication.fixture
        self.fixture.token_patch.stop()
        self.fixture.hex_patch.stop()
        self.binding = secrets.token_urlsafe(32)
        setup = self.publication.binding
        self.admission = recovery.SecondaryRecoveryAdmission(
            'https://recovery.unit.ts.net:9443', setup.installation, setup.sha256, setup.backend.pair_sha256, '9' * 64)
        self.active = self.admission
        self.lease_lock = threading.Lock()
        self.lease_calls = 0
        self.lease_error = None
        self.fixture.profiles.close()
        self.fixture.store.close()
        self.store = self.open(self.lease)

    def open(self, lease=None):
        store = recovery.RecoverySessions(self.fixture.root, setup=self.publication.binding,
            clock=lambda: self.fixture.now, secondary_admission=lease)
        self.addCleanup(store.close)
        return store

    @contextmanager
    def lease(self):
        with self.lease_lock:
            self.lease_calls += 1
            if self.lease_error is not None:
                raise self.lease_error
            yield self.active

    @staticmethod
    def scope(secondary):
        return {'origin': secondary.origin if secondary else LOCAL_ORIGIN, 'secondary': secondary}

    def challenge(self, secondary=None, *, method='recovery-key'):
        return self.store.challenge(method=method, browser_binding=self.binding, **self.scope(secondary))['challenge']

    def login(self, secondary=None, *, challenge=None, key=None, **changes):
        return self.store.complete_recovery_key(challenge=challenge or self.challenge(secondary),
            recovery_key=self.key if key is None else key,
            **{'browser_binding': self.binding, **self.scope(secondary), **changes})

    def check_session(self, result, admission=None, **changes):
        return self.store.session(token=result['token'], **{**self.scope(admission), **changes})

    def logout(self, result, secondary=None, **changes):
        return self.store.logout(token=result['token'], csrf=result['csrfToken'],
            **{**self.scope(secondary), **changes})

    def attempts(self):
        return self.store._db.execute('SELECT count FROM key_attempts').fetchone()[0]

    def test_review_and_paired_store_agree_on_origin_and_primary_custody(self):
        local = self.login()
        active = self.active
        names = LocalRecoveryPredecessor.__dataclass_fields__
        predecessor = LocalRecoveryPredecessor(**{
            **{name: hash_fixture(name) for name in names}, 'installation_id': active.installation,
            'setup_sha256': active.setup_sha256, 'primary_pair_sha256': active.primary_pair_sha256,
        })
        inputs = review_inputs(predecessor, active.origin)
        review = edge_review.prepare_review(**inputs)
        edge_review.require_unchanged_review(review, source.digest(review), **inputs)
        fields = json.loads(review)
        paired = fields['localPredecessor']
        # This test supplies an independently approved lease. A review alone does not grant one.
        self.active = recovery.SecondaryRecoveryAdmission(
            fields['tailscaleProfile']['origin'], paired['installation_id'], paired['setup_sha256'],
            paired['primary_pair_sha256'], source.digest(review),
        )
        remote = self.login(self.active)
        self.assertEqual(self.check_session(remote, self.active)['method'], 'recovery-key')
        with self.assertRaises(recovery.RecoverySessionError):
            self.check_session(remote, active)
        with self.assertRaises(recovery.RecoverySessionError):
            self.check_session(remote)
        self.assertEqual(self.check_session(local)['method'], 'recovery-key')

    def test_paused_admission_and_legacy_paths_do_not_mutate_local_authority(self):
        primary = self.login()
        self.assertEqual(self.lease_calls, 0)
        self.lease_error = OSError('synthetic unavailable receipt')
        for attempt in (lambda: self.challenge(self.admission),
                        lambda: self.store.authentication_options(secondary=self.admission),
                        lambda: self.check_session(primary, self.admission),
                        lambda: self.logout(primary, self.admission)):
            with self.assertRaises(recovery.RecoverySessionError):
                attempt()
        self.assertEqual(self.lease_calls, 4)
        self.assertEqual(self.attempts(), 1)
        self.assertTrue(self.store.authentication_options()['password'])
        self.assertEqual(self.check_session(primary)['method'], 'recovery-key')
        self.assertEqual(self.lease_calls, 4)
        self.logout(primary)
        with self.assertRaises(recovery.RecoverySessionError):
            self.check_session(primary)
        self.assertEqual(self.lease_calls, 4)

    def test_only_the_exact_admitted_origin_can_create_or_use_secondary_records(self):
        self.assertEqual(self.store.authentication_options(secondary=self.admission), {
            'origin': self.admission.origin, 'rpId': 'recovery.unit.ts.net', 'password': False,
            'recoveryKey': True, 'credentialIds': [], 'totp': {'password': False, 'passkey': False}})
        for method in ('password', 'passkey'):
            with self.assertRaises(recovery.RecoverySessionError):
                self.challenge(self.admission, method=method)
        challenge = self.challenge(self.admission)
        for changes in ({'origin': LOCAL_ORIGIN}, {'browser_binding': secrets.token_urlsafe(32)}):
            with self.assertRaises(recovery.RecoverySessionError):
                self.login(self.admission, challenge=challenge, **changes)
        with self.assertRaises(recovery.RecoverySessionError):
            self.login(challenge=challenge)
        with self.assertRaises(recovery.RecoverySessionError):
            self.store.complete(challenge=challenge, browser_binding=self.binding, origin=self.admission.origin,
                                verifier=mock.Mock(side_effect=AssertionError('operator verifier invoked')))
        remote = self.login(self.admission, challenge=challenge)
        self.assertEqual(self.attempts(), 1)
        for scope in ({'origin': LOCAL_ORIGIN}, {'origin': self.admission.origin, 'secondary': None}):
            with self.assertRaises(recovery.RecoverySessionError):
                self.check_session(remote, self.admission, **scope)
        with self.assertRaises(recovery.RecoverySessionError):
            self.check_session(remote, self.admission, csrf=secrets.token_urlsafe(32), fresh=True)
        with self.assertRaises(recovery.RecoverySessionError):
            self.logout(remote, self.admission, origin=LOCAL_ORIGIN)
        self.logout(remote)
        self.assertEqual(self.check_session(remote, self.admission, csrf=remote['csrfToken'], fresh=True)['principal'],
                         'recovery-key')
        self.logout(remote, self.admission)
        with self.assertRaises(recovery.RecoverySessionError):
            self.check_session(remote, self.admission)

    def test_existing_local_sessions_and_challenges_cannot_be_claimed_from_secondary(self):
        primary = self.login()
        challenge = self.challenge()
        self.fixture.now += 1
        before = tuple(self.store._db.execute('SELECT * FROM sessions').fetchone())
        for attempt in (lambda: self.login(self.admission, challenge=challenge),
                        lambda: self.check_session(primary, self.admission),
                        lambda: self.logout(primary, self.admission)):
            with self.assertRaises(recovery.RecoverySessionError):
                attempt()
        self.assertEqual(tuple(self.store._db.execute('SELECT * FROM sessions').fetchone()), before)
        self.assertEqual(self.attempts(), 1)
        self.assertEqual(self.check_session(self.login(challenge=challenge))['method'], 'recovery-key')
        self.assertEqual(self.check_session(primary)['method'], 'recovery-key')

    def test_default_off_keeps_primary_passkey_password_and_existing_publication(self):
        profile = self.publication.initial['candidate']['profile']
        for enabled, counter in ((True, 4), (False, 5)):
            with self.subTest(enabled=enabled):
                if not enabled:
                    self.store.close()
                    self.store = self.open()
                    self.assertEqual(self.store._db.execute('SELECT name FROM sqlite_temp_master').fetchall(), [])
                    with self.assertRaises(recovery.RecoverySessionError):
                        self.challenge(self.admission)
                options = self.store.authentication_options()
                self.assertTrue(options['password'])
                self.assertEqual(options['credentialIds'], [self.fixture.credential])

                for method in ('password', 'passkey'):
                    challenge = self.challenge(method=method)
                    credential = ({'id': self.fixture.credential, 'previousCounter': 3, 'newCounter': counter}
                                  if method == 'passkey' else None)
                    proof = {'schema': 'orbis.sentinel-authentication.v1', 'verified': True, 'accountId': 1,
                             'revision': profile['revision'], 'identitySha256': profile['identitySha256'],
                             'challenge': challenge, 'method': method, 'verifiedAtMs': self.fixture.now,
                             'totpStep': None, 'credential': credential}
                    verifier = mock.Mock(return_value=proof)
                    result = self.store.complete(challenge=challenge, browser_binding=self.binding,
                                                 origin=LOCAL_ORIGIN, verifier=verifier)
                    verifier.assert_called_once_with(profile['identitySha256'], challenge)
                    self.assertEqual(self.check_session(result)['method'], method)
                self.assertEqual(self.check_session(self.login())['method'], 'recovery-key')
        self.assertEqual(self.lease_calls, 0)

    def test_mismatched_receipts_installation_setup_backend_and_primary_proof_fail_closed(self):
        for wrong in (replace(self.admission, receipt_sha256='8' * 64),
                      replace(self.admission, origin='https://other.unit.ts.net:9443')):
            with self.subTest(wrong=wrong), self.assertRaises(recovery.RecoverySessionError):
                self.challenge(wrong)
        for field in ('installation', 'setup_sha256', 'primary_pair_sha256'):
            with self.subTest(field=field):
                self.active = replace(self.admission, **{field: '8' * 64})
                with self.assertRaises(recovery.RecoverySessionError):
                    self.challenge(self.active)
        for origin in ('https://other.unit.ts.net', 'https://other.unit.ts.net:09443',
                       'https://other.unit.ts.net:9443/', 'https://OTHER.unit.ts.net:9443', LOCAL_ORIGIN):
            self.active = replace(self.admission, origin=origin)
            with self.subTest(origin=origin), self.assertRaises(recovery.RecoverySessionError):
                self.challenge(self.active)
        self.active = self.admission
        proof = self.publication.proof_file
        body = proof.read_bytes()
        proof.unlink()
        with self.assertRaises(recovery.RecoverySessionError):
            self.challenge(self.admission)
        self.fixture.write(proof, body)
        self.assertIsNotNone(self.challenge(self.admission))

    def test_replacement_receipt_rejects_old_challenges_and_sessions_on_same_origin(self):
        remote = self.login(self.admission)
        challenges = [self.challenge(self.admission) for _ in range(8)]
        with self.assertRaises(recovery.RecoverySessionError):
            self.challenge(self.admission)
        primary = self.login()
        self.active = replace(self.admission, receipt_sha256='8' * 64)
        for caller in (self.admission, self.active):
            with self.assertRaises(recovery.RecoverySessionError):
                self.login(caller, challenge=challenges[0])
            with self.assertRaises(recovery.RecoverySessionError):
                self.check_session(remote, caller)
            with self.assertRaises(recovery.RecoverySessionError):
                self.logout(remote, caller)
        successor = self.login(self.active)
        self.assertEqual(self.check_session(successor, self.active)['method'], 'recovery-key')
        self.assertEqual(self.check_session(primary)['method'], 'recovery-key')

    def test_shared_key_rate_limit_survives_owner_reopen_and_remote_rows_do_not(self):
        key_rows = [tuple(row) for row in self.store._db.execute('SELECT * FROM recovery_keys')]
        remote = self.login(self.admission)
        pending = self.challenge(self.admission)
        for number in range(9):
            with self.assertRaises(recovery.RecoverySessionError):
                self.login(self.admission if number % 2 else None, key='')
        self.assertEqual(self.attempts(), 10)
        for scope in (None, self.admission):
            with self.assertRaises(recovery.RecoverySessionError):
                self.login(scope)
        self.store.close()
        self.store = self.open(self.lease)
        self.assertEqual(self.attempts(), 10)
        self.assertEqual([tuple(row) for row in self.store._db.execute('SELECT * FROM recovery_keys')], key_rows)
        for scope in (None, self.admission):
            with self.assertRaises(recovery.RecoverySessionError):
                self.login(scope)
        self.fixture.now += 60_001
        with self.assertRaises(recovery.RecoverySessionError):
            self.login(self.admission, challenge=pending)
        with self.assertRaises(recovery.RecoverySessionError):
            self.check_session(remote, self.admission)
        self.assertEqual(self.check_session(self.login())['method'], 'recovery-key')
        self.assertEqual(self.check_session(self.login(self.admission), self.admission)['method'], 'recovery-key')

    def test_secondary_capacity_remains_bounded_and_cannot_displace_local_session(self):
        primary = self.login()
        for _ in range(4):
            self.login(self.admission)
        with self.assertRaises(recovery.RecoverySessionError):
            self.login(self.admission)
        self.assertEqual(self.check_session(primary)['method'], 'recovery-key')
        local = self.login()
        self.active = replace(self.admission, receipt_sha256='8' * 64)
        self.login(self.active)
        self.assertEqual(self.check_session(local)['method'], 'recovery-key')
        self.assertEqual(self.store._db.execute('SELECT count(*) FROM temp.secondary_sessions').fetchone()[0], 1)

    def test_secondary_lease_spans_both_key_transactions_and_fails_closed_after_retirement(self):
        challenge = self.challenge(self.admission)
        transaction = self.store._transaction

        def traced(operation):
            self.assertTrue(self.lease_lock.locked())
            return transaction(operation)

        with mock.patch.object(self.store, '_transaction', side_effect=traced) as calls:
            remote = self.login(self.admission, challenge=challenge)
            self.assertEqual(calls.call_count, 2)
        self.active = None
        with self.assertRaises(recovery.RecoverySessionError):
            self.check_session(remote, self.admission)
        self.assertEqual(self.check_session(self.login())['method'], 'recovery-key')

    def test_remote_browser_authority_cannot_approve_controller_return_or_change_key_rows(self):
        remote = self.login(self.admission)
        primary = self.login()
        scope = {'planId': '10000000-0000-4000-8000-000000000000',
                 'installationId': self.admission.installation, 'handoffSha256': 'a' * 64}
        for origin in (LOCAL_ORIGIN, self.admission.origin):
            approvals = ControllerReturnApprovals(self.store, origin=origin)
            with self.assertRaises(recovery.RecoverySessionError):
                approvals.approve(token=remote['token'], csrf=remote['csrfToken'], origin=origin, scope=scope)
        approvals = ControllerReturnApprovals(self.store, origin=LOCAL_ORIGIN)
        self.assertEqual(approvals.approve(token=primary['token'], csrf=primary['csrfToken'],
                                          origin=LOCAL_ORIGIN, scope=scope)['scope'], scope)
        revision = self.publication.initial['key']['revision']
        with self.assertRaises(recovery.RecoverySessionError):
            self.store.prepare_recovery_key(origin=LOCAL_ORIGIN, expected_revision=revision)
        with self.assertRaises(recovery.RecoverySessionError):
            self.store.revoke_recovery_key(expected_revision=revision)
        self.assertEqual(self.check_session(primary)['revision'], revision)
        self.assertEqual(self.check_session(remote, self.admission)['revision'], revision)
        self.store._db.execute('UPDATE recovery_keys SET active=0')
        with self.assertRaises(recovery.RecoverySessionError):
            self.check_session(remote, self.admission)
        with self.assertRaises(recovery.RecoverySessionError):
            self.check_session(primary)


if __name__ == '__main__':
    unittest.main()
