from contextlib import contextmanager, nullcontext
from dataclasses import replace
import fcntl
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from orbis_sentinel import recovery_https_install as https
from orbis_sentinel import recovery_secondary_admission as subject
from orbis_sentinel import recovery_secondary_review as review
from orbis_sentinel.bootstrap_source import PrivateDirectory, digest, encoded
from orbis_sentinel.recovery_sessions import SecondaryRecoveryAdmission
from test_recovery_secondary_review import hash_fixture, review_inputs


class SecondaryAdmissionLeaseTests(unittest.TestCase):
    def setUp(self):
        workspace = TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.parent = Path(workspace.name).resolve()
        self.store = self.parent / 'secondary-admission'
        self.origin = 'https://recovery.example.ts.net:9443'
        fields = https.LocalRecoveryPredecessor.__dataclass_fields__
        self.primary = https.LocalRecoveryPredecessor(**{name: hash_fixture(name) for name in fields})
        self.inputs = review_inputs(self.primary, self.origin)
        self.remote_pair = hash_fixture('secondary backend pair')
        self.operation = self.inputs['operation']
        self.directory = self.store / 'operations' / self.operation
        for path in (self.store, self.directory.parent, self.directory):
            path.mkdir(mode=0o700)
        (self.store / 'active').symlink_to('operations/' + self.operation)
        self.review = review.prepare_review(**self.inputs)
        self.binding = {'operationId': self.operation, 'reviewSha256': digest(self.review),
                        'installationId': self.primary.installation_id, 'setupSha256': self.primary.setup_sha256,
                        'primaryPairSha256': self.primary.primary_pair_sha256,
                        'remotePairSha256': self.remote_pair,
                        'remoteBackend': self.inputs['backend'],
                        'remoteEdge': {key: self.inputs['observation'][key] for key in subject.EDGE_FIELDS}}
        self.approval = {'schema': subject.APPROVAL, **self.binding, 'approvalId': hash_fixture('approval')}
        self.complete = {'schema': subject.COMPLETE, **self.binding, 'approvalSha256': digest(encoded(self.approval)),
                         'phase': 'complete'}
        self.write_footprint()
        self.observe_count = 0
        self.in_verifier = False
        for change in (patch.object(subject, 'STORE', self.store), patch.object(subject.publisher, '_root'),
                       patch('orbis_sentinel.recovery_sessions._OWNER_UID', os.geteuid())):
            change.start()
            self.addCleanup(change.stop)

    @staticmethod
    def write(path, body):
        path.write_bytes(body)
        path.chmod(0o600)

    def write_footprint(self):
        self.write(self.directory / 'review.json', self.review)
        self.write(self.directory / 'approval.json', encoded(self.approval))
        self.write(self.directory / 'complete.json', encoded(self.complete))

    def snapshot(self):
        return {str(path.relative_to(self.store)): (path.lstat().st_mode,
                str(path.readlink()) if path.is_symlink() else path.read_bytes() if path.is_file() else None)
                for path in self.store.rglob('*')}

    @contextmanager
    def verifier(self):
        self.in_verifier = True
        try:
            def observe():
                self.observe_count += 1
                return subject.CurrentSecondaryProvision(review.prepare_review(**self.inputs), self.remote_pair)

            yield observe
        finally:
            self.in_verifier = False

    def assert_refused(self, verifier=None):
        before = self.snapshot()
        with self.assertRaises((OSError, ValueError)), subject.hold_active(verifier or self.verifier):
            self.fail('A partial or changed publication yielded an admission')
        self.assertEqual(self.snapshot(), before)

    def prepare_unpublished(self, *, complete=False):
        (self.store / 'active').unlink()
        if not complete:
            (self.directory / 'complete.json').unlink()

    def publish(self, verifier=None):
        return subject.publish_initial(self.operation, digest(encoded(self.approval)), verifier or self.verifier)

    def test_initial_writer_publishes_one_exact_receipt_and_replays_without_writes(self):
        self.prepare_unpublished()
        admission = self.publish()
        self.assertEqual((self.directory / 'complete.json').read_bytes(), encoded(self.complete))
        self.assertEqual(os.readlink(self.store / 'active'), 'operations/' + self.operation)
        with subject.hold_active(self.verifier) as current:
            self.assertEqual(current, admission)
        selected = (self.store / 'active').lstat().st_ino
        terminal = (self.directory / 'complete.json').stat().st_ino
        self.assertEqual(self.publish(), admission)
        self.assertEqual((self.store / 'active').lstat().st_ino, selected)
        self.assertEqual((self.directory / 'complete.json').stat().st_ino, terminal)

    def test_review_and_approval_are_retained_before_a_distinct_activation(self):
        self.prepare_unpublished()
        for name in ('review.json', 'approval.json'):
            (self.directory / name).unlink()
        proposal = subject.CurrentSecondaryProvision(self.review, self.remote_pair)
        result = subject.stage_secondary_review(self.operation, proposal, self.verifier)
        self.assertEqual(result, (digest(self.review), self.remote_pair))
        self.assertEqual({entry.name for entry in self.directory.iterdir()}, {'review.json'})
        self.assertFalse((self.store / 'active').exists())
        with self.assertRaises((OSError, ValueError)), subject.hold_active(self.verifier):
            self.fail('An unapproved review granted admission')

        identifier = self.approval['approvalId']
        with self.assertRaises(ValueError):
            subject.approve_secondary_review(self.operation, result[0], 'e' * 64, identifier, self.verifier)
        self.assertEqual({entry.name for entry in self.directory.iterdir()}, {'review.json'})
        approved = subject.approve_secondary_review(self.operation, *result, identifier, self.verifier)
        self.assertEqual(approved, digest(encoded(self.approval)))
        self.assertFalse((self.store / 'active').exists())
        self.assertEqual(subject.approve_secondary_review(self.operation, *result, identifier, self.verifier), approved)
        admission = subject.publish_initial(self.operation, approved, self.verifier)
        with subject.hold_active(self.verifier) as actual:
            self.assertEqual(admission, actual)

    def test_writer_replays_matching_pending_selector_from_interrupted_publication(self):
        self.prepare_unpublished(complete=True)
        (self.store / subject.PENDING).symlink_to('operations/' + self.operation)
        self.assert_refused()
        expected = self.publish()
        self.assertFalse((self.store / subject.PENDING).is_symlink())
        with subject.hold_active(self.verifier) as result:
            self.assertEqual(result, expected)

    def test_launch_approval_is_held_only_in_the_exact_unpublished_operation(self):
        approval = digest(encoded(self.approval))
        with self.assertRaises(ValueError), subject.hold_secondary_launch_approval(
                self.operation, approval, self.verifier):
            self.fail('Published remote authority was treated as pending startup')
        self.prepare_unpublished()
        with self.assertRaises(ValueError), subject.hold_secondary_launch_approval(
                self.operation, 'f' * 64, self.verifier):
            self.fail('Foreign approval was accepted')
        with subject.hold_secondary_launch_approval(self.operation, approval, self.verifier) as (held, verify):
            self.assertEqual(held, subject.SecondaryLaunchApproval(self.operation, self.review, approval,
                                                                   self.remote_pair))
            verify()
            self.assertFalse((self.store / 'active').exists())
            with self.assertRaises(BlockingIOError):
                self.publish()
        self.assertEqual(set(path.name for path in self.directory.iterdir()), {'review.json', 'approval.json'})

    def test_retained_launch_custody_survives_publication_and_revokes_on_retirement(self):
        approved = digest(encoded(self.approval))
        self.prepare_unpublished()
        with subject.hold_retained_secondary_launch_approval(self.operation, approved) as (pending, verify):
            verify()
            self.assertFalse((self.store / 'active').exists())
        complete = self.publish()
        with subject.hold_retained_secondary_launch_approval(self.operation, approved) as (published, verify):
            verify()
            self.assertEqual(published, pending)
        subject.retire_active(self.operation, complete.receipt_sha256)
        with self.assertRaises(ValueError), subject.hold_retained_secondary_launch_approval(self.operation, approved):
            self.fail('Retired recovery approval could still start a service')

    def test_transport_scope_carries_exact_endpoint_pair_and_client_identity(self):
        with subject.hold_active_transport(self.verifier) as scope:
            self.assertEqual(scope.admission.origin, self.origin)
            self.assertEqual((scope.address, scope.port), ('127.0.0.1', 19444))
            self.assertEqual(scope.client_leaf_sha256, self.inputs['backend']['clientLeafSha256'])
            self.assertEqual(scope.remote_pair_sha256, self.remote_pair)

    def test_writer_rejects_foreign_pending_selector_without_runtime_verification(self):
        self.prepare_unpublished(complete=True)
        (self.store / subject.PENDING).symlink_to('operations/' + hash_fixture('other operation'))
        before = self.snapshot()
        with self.assertRaises(ValueError):
            self.publish()
        self.assertEqual(self.observe_count, 0)
        self.assertEqual(self.snapshot(), before)

    def test_writer_requires_approved_digest_and_an_exclusive_lock(self):
        self.prepare_unpublished()
        before = self.snapshot()
        with self.assertRaises(ValueError):
            subject.publish_initial(self.operation, 'f' * 64, self.verifier)
        with PrivateDirectory(self.store) as reader:
            fcntl.flock(reader.fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.publish()
        self.assertEqual(self.observe_count, 0)
        self.assertEqual(self.snapshot(), before)

    def test_writer_retires_only_its_new_selector_when_live_provision_changes(self):
        self.prepare_unpublished()
        pair = self.remote_pair

        @contextmanager
        def verifier():
            def observe():
                current_pair = 'd' * 64 if (self.store / 'active').is_symlink() else pair
                return subject.CurrentSecondaryProvision(self.review, current_pair)

            yield observe

        with self.assertRaises(ValueError):
            self.publish(verifier)
        self.assertFalse((self.store / 'active').is_symlink())
        self.assertEqual((self.directory / 'complete.json').read_bytes(), encoded(self.complete))
        self.assert_refused()
        expected = self.publish()
        with subject.hold_active(self.verifier) as result:
            self.assertEqual(result, expected)

    def test_retirement_revokes_and_prevents_reuse_of_the_same_admission(self):
        selected = subject.active_pair_generation()
        self.assertEqual(len(selected), 64)
        self.assertEqual(subject.active_pair_generation(), selected)
        self.assertEqual(self.observe_count, 0)
        complete_sha256 = digest(encoded(self.complete))
        retired = subject.retire_active(self.operation, complete_sha256)
        self.assertFalse((self.store / 'active').is_symlink())
        self.assertEqual(retired, digest((self.directory / 'retired.json').read_bytes()))
        self.assertEqual(subject.retire_active(self.operation, complete_sha256), retired)
        with self.assertRaises((OSError, ValueError)):
            subject.active_pair_generation()
        with self.assertRaises(ValueError):
            self.publish()
        self.assert_refused()
        self.assertEqual(self.observe_count, 0)

    def test_retirement_resumes_after_writing_marker_without_opening_network(self):
        complete_sha256 = digest(encoded(self.complete))
        expected = encoded({'schema': subject.RETIRED, 'operationId': self.operation,
                            'completeSha256': complete_sha256})
        self.write(self.directory / 'retired.json', expected)
        self.assert_refused()
        self.assertEqual(subject.retire_active(self.operation, complete_sha256), digest(expected))
        self.assertFalse((self.store / 'active').is_symlink())
        self.assertEqual(self.observe_count, 0)

    def test_retirement_wrong_receipt_cannot_disable_current_route(self):
        before = self.snapshot()
        with self.assertRaises(ValueError):
            subject.retire_active(self.operation, 'f' * 64)
        self.assertEqual(self.snapshot(), before)

    def test_current_exact_receipt_holds_the_writer_lock_through_consumer_and_recheck(self):
        before = self.snapshot()
        with subject.hold_active(self.verifier) as result:
            self.assertTrue(self.in_verifier)
            self.assertEqual(self.observe_count, 1)
            self.assertEqual(result, SecondaryRecoveryAdmission(
                self.origin, self.primary.installation_id, self.primary.setup_sha256,
                self.primary.primary_pair_sha256, digest(encoded(self.complete))))
            with PrivateDirectory(self.store) as writer, self.assertRaises(BlockingIOError):
                fcntl.flock(writer.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.assertFalse(self.in_verifier)
        self.assertEqual(self.observe_count, 2)
        self.assertEqual(self.snapshot(), before)
        with PrivateDirectory(self.store) as writer:
            fcntl.flock(writer.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_reader_refuses_a_writer_already_holding_the_lock(self):
        with PrivateDirectory(self.store) as writer:
            fcntl.flock(writer.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assert_refused()
        self.assertEqual(self.observe_count, 0)

    def test_missing_or_pending_footprints_never_invoke_live_verification(self):
        for name in subject.PUBLIC_FILES:
            with self.subTest(name=name):
                path = self.directory / name
                pending = path.with_name('.' + name + '.pending')
                path.rename(pending)
                self.assert_refused()
                pending.rename(path)
                self.write(pending, b'partial')
                self.assert_refused()
                pending.unlink()
        for name in ('.active.pending', 'writer-fence.json', '.writer-fence.json.pending'):
            path = self.store / name
            self.write(path, b'protected incomplete publication')
            self.assert_refused()
            path.unlink()
        operation_pending = self.directory.parent / '.secondary.pending'
        operation_pending.mkdir(mode=0o700)
        self.assert_refused()
        operation_pending.rmdir()
        (self.store / 'active').unlink()
        self.assert_refused()
        self.assertEqual(self.observe_count, 0)

    def test_refuses_unsafe_modes_symlinks_and_invalid_selection(self):
        approval = self.directory / 'approval.json'
        approval.chmod(0o644)
        self.assert_refused()
        approval.unlink()
        approval.symlink_to(self.directory / 'review.json')
        self.assert_refused()
        approval.unlink()
        self.write(approval, encoded(self.approval))
        selector = self.store / 'active'
        selector.unlink()
        selector.symlink_to(self.directory)
        self.assert_refused()
        self.assertEqual(self.observe_count, 0)

    def test_review_approval_terminal_and_remote_pair_tampering_refuse(self):
        self.write(self.directory / 'review.json', self.review + b'\n')
        self.assert_refused()
        self.write_footprint()
        self.write(self.directory / 'review.json', self.review.replace(self.origin.encode(), b'https://fork.example.ts.net:9443'))
        self.assert_refused()
        self.write_footprint()
        for key in ('operationId', 'reviewSha256', 'installationId', 'setupSha256', 'primaryPairSha256', 'remotePairSha256'):
            with self.subTest(key=key):
                changed = {**self.approval, key: hash_fixture('unapproved replacement')}
                self.write(self.directory / 'approval.json', encoded(changed))
                self.assert_refused()
                self.write_footprint()
                self.write(self.directory / 'complete.json', encoded({**self.complete, **{key: changed[key]}}))
                self.assert_refused()
                self.write_footprint()
        for name, value in (('phase', 'prepared'), ('approvalSha256', hash_fixture('other approval')),
                            ('remoteEdge', {**self.binding['remoteEdge'], 'generation': hash_fixture('other edge')})):
            self.write(self.directory / 'complete.json', encoded({**self.complete, name: value}))
            self.assert_refused()
        non_distinct = {'remotePairSha256': self.primary.primary_pair_sha256}
        approval = {**self.approval, **non_distinct}
        complete = {**self.complete, **non_distinct, 'approvalSha256': digest(encoded(approval))}
        self.write(self.directory / 'approval.json', encoded(approval))
        self.write(self.directory / 'complete.json', encoded(complete))
        self.assert_refused()
        self.assertEqual(self.observe_count, 0)

    def test_explicit_live_verification_is_required_and_validates_the_remote_pair(self):
        with self.assertRaises(ValueError), subject.hold_active(None):
            self.fail('Missing verifier yielded an admission')
        self.assert_refused(lambda: None)
        self.assert_refused(lambda: nullcontext(None))
        self.assert_refused(lambda: nullcontext(lambda: True))
        self.assert_refused(lambda: nullcontext(lambda: subject.CurrentSecondaryProvision(self.review, '0' * 64)))
        self.inputs['predecessor'] = replace(self.primary, setup_sha256=hash_fixture('new setup'))
        self.assert_refused()

    def test_live_change_or_same_target_selector_replacement_rejects_context_exit(self):
        with self.assertRaises(ValueError), subject.hold_active(self.verifier):
            self.inputs['observation']['policySha256'] = hash_fixture('changed provider policy')
        self.inputs = review_inputs(self.primary, self.origin)
        with self.assertRaises(ValueError), subject.hold_active(self.verifier):
            self.remote_pair = hash_fixture('changed pair')
        self.remote_pair = self.binding['remotePairSha256']
        with self.assertRaises(ValueError), subject.hold_active(self.verifier):
            replaced = self.store / '.replaced'
            replaced.symlink_to('operations/' + self.operation)
            replaced.replace(self.store / 'active')
        with self.assertRaises(ValueError), subject.hold_active(self.verifier):
            replacement = self.directory / '.replacement'
            self.write(replacement, encoded(self.complete))
            replacement.replace(self.directory / 'complete.json')
