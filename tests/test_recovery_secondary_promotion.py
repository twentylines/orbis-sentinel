"""Real private selector and journal tests with explicit native ownership fixtures."""

from contextlib import contextmanager
from dataclasses import replace
import os
import unittest
from unittest.mock import patch

from orbis_sentinel import recovery_secondary_admission as admission, recovery_secondary_review as review_helpers
from orbis_sentinel import recovery_https_install as retained
from orbis_sentinel.bootstrap_source import digest, encoded
from orbis_sentinel import recovery_secondary_promotion as promotion
from orbis_sentinel import recovery_secondary_renewal as renewal
import secondary_promotion_fixtures as harness
import test_recovery_secondary_renewal as fixtures


class Interrupted(BaseException):
    pass


class NativeFixture:
    def __init__(self, test):
        self.test = test
        self.current = test.review.previous
        self.effects = []
        self.health = lambda target: True
        self.after_switch = lambda target: None

    def observe(self):
        return self.current

    def healthy(self, expected, permit):
        permit()
        self.test.assertEqual(self.current, expected)
        return self.health(expected)

    def switch(self, current, expected, permit):
        self.test.assertEqual(self.current, current)
        permit()
        self.test.assertTrue((self.test.slot / 'intent.json').is_file())
        try:
            with admission._hold_selected():
                self.test.fail('The exclusive admission lock was not held during the effect')
        except BlockingIOError:
            pass
        self.effects.append(expected.operation)
        self.current = expected
        self.after_switch(expected)


class PromotionJournalTests(unittest.TestCase):
    def setUp(self):
        source = fixtures.SecondaryRenewalTests('test_prepares_trusted_successor_preserves_active_custody_and_replays_in_place')
        source.setUp()
        self.addCleanup(source.doCleanups)
        self.source = source
        prepared = source.prepare()
        self.preflight = source.journal / prepared.predecessor_slot
        previous = retained._canonical((self.preflight / renewal.RECEIPT).read_bytes())['previous']
        incumbent = promotion.Deployment(source.lease.operation, digest(encoded(source.lease.complete)),
            source.old_gen, previous['previousStageSha256'], previous['previousCertificateSha256'],
            previous['previousLaunchSha256'], digest(b'owned previous unit and credentials'))
        successor = self.write_successor(prepared, digest(b'new approved operation'))
        self.review = promotion.PromotionReview(source.lease.inputs['provisioning']['origin'], prepared.predecessor_slot,
            prepared.receipt_sha256, previous['policyScopeSha256'], incumbent, successor)
        self.expected = digest(self.review.body())
        self.journal = source.state / promotion.DIRECTORY
        self.slot = self.journal / prepared.predecessor_slot
        self.active = source.lease.store / 'active'
        self.owner = NativeFixture(self)
        self.authority = True
        self.forward = True
        self.original_active_inode = self.active.lstat().st_ino
        self.protected = self.snapshot()

    def write_successor(self, prepared, operation, *, policy=None, changed_admin=False):
        source = self.source
        inputs = source.lease.inputs
        verify_inputs = {**inputs['verification'], 'edge': {**inputs['verification']['edge'],
                         'generation': prepared.generation, 'receiptSha256': prepared.stage_sha256,
                         'certificateSha256': prepared.certificate_sha256}}
        if changed_admin:
            verify_inputs['administratorIds'] = {'admin@example.com': 999}
        remote = {**inputs['observation'], **verify_inputs['edge'], 'policyConfigurationSha256': digest(encoded(verify_inputs))}
        if policy is not None:
            remote['policySha256'] = policy
        body = review_helpers.prepare_review(**{**inputs, 'operation': operation, 'verification': verify_inputs,
                                               'observation': remote})
        _, binding = admission._approval_binding(operation, body, source.fixture.pair.pair_sha256)
        approved = encoded({'schema': admission.APPROVAL, **binding, 'approvalId': digest(b'new approval')})
        terminal = encoded({'schema': admission.COMPLETE, **binding, 'approvalSha256': digest(approved), 'phase': 'complete'})
        target = source.lease.directory.parent / operation
        target.mkdir(mode=0o700, exist_ok=True)
        for name, content in {'review.json': body, 'approval.json': approved, 'complete.json': terminal}.items():
            source.write(target / name, content)
        return promotion.Deployment(operation, digest(terminal), prepared.generation, prepared.stage_sha256,
                                    prepared.certificate_sha256, digest(b'new launch'), digest(b'new owned unit and credentials'))

    def snapshot(self):
        return {path: value for path, value in self.source.snapshot().items()
                if path != self.active and path != self.journal and self.journal not in path.parents}

    @contextmanager
    def held(self):
        def verify():
            if not self.authority:
                raise ValueError('Fixture immutable approval revoked')

        def forward():
            if not self.forward:
                raise ValueError('Fixture current authorization no longer available')

        verify()
        yield self.review, self.source.effective_policy._configuration, verify, forward
        verify()

    def apply(self, requested=None):
        return harness.apply_secondary_promotion(requested or self.expected, hold_reviewed=self.held, owner=self.owner)

    def active_operation(self):
        return os.readlink(self.active).split('/')[-1]

    def ruin_new_health_after_selector(self):
        self.owner.health = lambda target: target == self.review.previous or self.active_operation() == self.review.previous.operation

    def assert_protected(self):
        self.assertEqual(self.snapshot(), self.protected)

    def test_healthy_promotion_commits_exact_pointer_and_replays_without_native_effects(self):
        result = self.apply()
        self.assertEqual(result.phase, 'committed')
        self.assertEqual(self.active_operation(), self.review.successor.operation)
        self.assertEqual(self.owner.effects, [self.review.successor.operation])
        inode = self.active.lstat().st_ino
        self.assertEqual(self.apply(), result)
        self.assertEqual(self.owner.effects, [self.review.successor.operation])
        self.assertEqual(self.active.lstat().st_ino, inode)
        self.assert_protected()

    def test_failed_native_health_rolls_back_before_admission_changes(self):
        self.owner.health = lambda target: target == self.review.previous
        result = self.apply()
        self.assertEqual(result.phase, 'rolled-back')
        self.assertEqual(self.active.lstat().st_ino, self.original_active_inode)
        self.assertEqual(self.owner.effects, [self.review.successor.operation, self.review.previous.operation])
        self.assertEqual(self.apply(), result)
        self.assertEqual(len(self.owner.effects), 2)
        self.assert_protected()

    def test_failed_post_selection_health_restores_native_and_admission(self):
        self.ruin_new_health_after_selector()
        result = self.apply()
        self.assertEqual(result.phase, 'rolled-back')
        self.assertEqual(self.active_operation(), self.review.previous.operation)
        self.assertEqual(self.owner.current, self.review.previous)
        self.assertTrue((self.slot / 'restore-selector.json').is_file())
        self.assertEqual(self.apply(), result)
        self.assert_protected()

    def test_crash_after_native_switch_replays_without_duplicate_switch(self):
        def crash(_):
            raise Interrupted()

        self.owner.after_switch = crash
        with self.assertRaises(Interrupted):
            self.apply()
        self.assertEqual(self.active.lstat().st_ino, self.original_active_inode)
        self.assertEqual(self.owner.current, self.review.successor)
        self.owner.after_switch = lambda _: None
        self.assertEqual(self.apply().phase, 'committed')
        self.assertEqual(self.owner.effects, [self.review.successor.operation])
        self.assert_protected()

    def test_crash_after_selector_swap_replays_verified_ownership_before_terminal(self):
        def crash(*_, **_options):
            raise Interrupted()

        with patch.object(promotion._Transaction, '_terminal', side_effect=crash), self.assertRaises(Interrupted):
            self.apply()
        self.assertEqual(self.active_operation(), self.review.successor.operation)
        active_inode = self.active.lstat().st_ino
        self.assertFalse((self.slot / 'result.json').exists())
        self.assertEqual(self.apply().phase, 'committed')
        self.assertEqual(self.active.lstat().st_ino, active_inode)
        self.assertEqual(len(self.owner.effects), 1)
        self.assert_protected()

    def test_crash_in_rollback_resumes_old_pointer_without_duplicate_restore(self):
        self.ruin_new_health_after_selector()

        def crash(target):
            if target == self.review.previous:
                raise Interrupted()

        self.owner.after_switch = crash
        with self.assertRaises(Interrupted):
            self.apply()
        self.assertEqual(self.owner.current, self.review.previous)
        self.assertEqual(self.active_operation(), self.review.successor.operation)
        self.owner.after_switch = lambda _: None
        self.assertEqual(self.apply().phase, 'rolled-back')
        self.assertEqual(self.owner.effects, [self.review.successor.operation, self.review.previous.operation])
        self.assertEqual(self.active_operation(), self.review.previous.operation)
        self.assert_protected()

    def test_crash_before_atomic_pointer_move_reuses_the_stamped_link(self):
        move = os.replace

        def interrupt(source, target, **kwargs):
            if source == 'promote.link' and target == 'active':
                raise Interrupted()
            return move(source, target, **kwargs)

        with patch.object(promotion.os, 'replace', side_effect=interrupt), self.assertRaises(Interrupted):
            self.apply()
        staged = self.slot / 'promote.link'
        staged_inode = staged.lstat().st_ino
        self.assertEqual(self.active.lstat().st_ino, self.original_active_inode)
        self.assertEqual(self.apply().phase, 'committed')
        self.assertEqual(self.active.lstat().st_ino, staged_inode)
        self.assertEqual(self.owner.effects, [self.review.successor.operation])
        self.assert_protected()

    def test_unstamped_staging_link_is_preserved_without_guessing_ownership(self):
        write = promotion._Transaction._write

        def interrupt(transaction, name, **fields):
            if name == 'promote-selector.json':
                raise Interrupted()
            return write(transaction, name, **fields)

        with patch.object(promotion._Transaction, '_write', interrupt), self.assertRaises(Interrupted):
            self.apply()
        inode = (self.slot / 'promote.link').lstat().st_ino
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual((self.slot / 'promote.link').lstat().st_ino, inode)
        self.assertEqual(self.active.lstat().st_ino, self.original_active_inode)
        self.assertEqual(len(self.owner.effects), 1)

    def test_foreign_native_or_same_target_replaced_inode_is_never_rolled_back_blindly(self):
        def crash(_):
            raise Interrupted()

        self.owner.after_switch = crash
        with self.assertRaises(Interrupted):
            self.apply()
        self.owner.after_switch = lambda _: None
        actual = self.owner.current
        self.owner.current = replace(actual, native_sha256='f' * 64)
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(len(self.owner.effects), 1)
        self.owner.current = actual
        changed = self.active.with_name('foreign')
        changed.symlink_to(os.readlink(self.active))
        os.replace(changed, self.active)
        self.assertNotEqual(self.active.lstat().st_ino, self.original_active_inode)
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(len(self.owner.effects), 1)

    def test_forward_authority_loss_after_switch_reconciles_without_extending_approval(self):
        def stop_forward(_):
            self.forward = False
            raise Interrupted()

        self.owner.after_switch = stop_forward
        with self.assertRaises(Interrupted):
            self.apply()
        self.owner.after_switch = lambda _: None
        self.assertEqual(self.apply().phase, 'rolled-back')
        self.assertEqual(self.active.lstat().st_ino, self.original_active_inode)
        self.assert_protected()

    def test_pending_restore_cannot_report_success_when_predecessor_is_unhealthy(self):
        self.owner.health = lambda target: target == self.review.previous and not self.owner.effects
        with self.assertRaises(ValueError):
            self.apply()
        self.assertTrue((self.slot / 'restore.json').is_file())
        self.assertFalse((self.slot / 'result.json').exists())
        self.assertEqual(self.active.lstat().st_ino, self.original_active_inode)
        self.owner.health = lambda target: target == self.review.previous
        self.assertEqual(self.apply().phase, 'rolled-back')
        self.assertEqual(len(self.owner.effects), 2)

    def test_old_leaf_expiry_after_cas_restores_exact_selector_without_public_trust(self):
        expiry = retained._certificate_expiry(self.source.old_chain)
        now = [expiry - 1]
        probed = []

        def health(target):
            probed.append(target)
            if self.active_operation() == self.review.successor.operation:
                now[0] = expiry
                return False
            return True

        self.owner.health = health
        with patch.object(promotion, 'time', side_effect=lambda: now[0]):
            self.assertEqual(self.apply().phase, 'rolled-back-unavailable')
            self.assertEqual(self.apply().phase, 'rolled-back-unavailable')
        self.assertEqual(self.active_operation(), self.review.previous.operation)
        self.assertEqual(self.owner.current, self.review.previous)
        self.assertEqual(probed.count(self.review.previous), 1)
        self.assertEqual(self.owner.effects, [self.review.successor.operation, self.review.previous.operation])
        terminal = retained._canonical((self.slot / 'result.json').read_bytes())
        self.assertEqual(terminal['phase'], 'rolled-back-unavailable')
        self.assert_protected()

    def test_expired_rollback_does_not_adopt_foreign_restored_runtime(self):
        expiry = retained._certificate_expiry(self.source.old_chain)
        now = [expiry - 1]

        def health(target):
            if self.active_operation() == self.review.successor.operation:
                now[0] = expiry
                return False
            return True

        def owner_replaced(target):
            if target == self.review.previous:
                self.owner.current = replace(target, native_sha256='0' * 64)

        self.owner.health = health
        self.owner.after_switch = owner_replaced
        with patch.object(promotion, 'time', side_effect=lambda: now[0]), self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(self.active_operation(), self.review.successor.operation)
        self.assertFalse((self.slot / 'result.json').exists())
        self.assert_protected()

    def test_revoked_immutable_authority_does_not_allow_rollback_under_an_old_receipt(self):
        def interrupt(_):
            self.authority = False
            raise Interrupted()

        self.owner.after_switch = interrupt
        with self.assertRaises(Interrupted):
            self.apply()
        with self.assertRaises(ValueError):
            self.apply()
        self.assertTrue((self.slot / 'intent.json').is_file())
        self.assertFalse((self.slot / 'restore.json').exists())
        self.assertEqual(self.owner.effects, [self.review.successor.operation])
        self.assertEqual(self.active.lstat().st_ino, self.original_active_inode)

    def test_foreign_approval_or_candidates_and_shared_lock_stop_before_native_effects(self):
        with self.assertRaises(ValueError):
            self.apply('f' * 64)
        with admission._hold_selected(), self.assertRaises(BlockingIOError):
            self.apply()
        chain = self.preflight / 'chain.pem'
        self.source.write(chain, chain.read_bytes() + b'\n')
        with self.assertRaises(ValueError):
            self.apply()
        self.assertFalse(self.journal.exists())
        self.assertEqual(self.owner.effects, [])

    def test_changed_policy_in_independently_approved_next_receipt_cannot_replace_route(self):
        prepared = self.source.prepare()
        new = self.write_successor(prepared, self.review.successor.operation, policy='9' * 64)
        self.review = replace(self.review, successor=new)
        self.expected = digest(self.review.body())
        with self.assertRaises(ValueError):
            self.apply()
        self.assertFalse(self.journal.exists())
        self.assertEqual(self.owner.effects, [])

    def test_changed_admin_id_with_same_effective_policy_hash_still_refuses(self):
        prepared = self.source.prepare()
        new = self.write_successor(prepared, self.review.successor.operation, changed_admin=True)
        self.review = replace(self.review, successor=new)
        self.expected = digest(self.review.body())
        with self.assertRaises(ValueError):
            self.apply()
        self.assertFalse(self.journal.exists())
        self.assertEqual(self.owner.effects, [])
