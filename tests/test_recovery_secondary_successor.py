"""Exercise exact successor authorization without switching a live selector."""

from contextlib import contextmanager, redirect_stderr
from dataclasses import replace
import fcntl
from io import StringIO
import unittest
from unittest.mock import patch

from orbis_sentinel import recovery_secondary_admission as admission
from orbis_sentinel import recovery_secondary_https_namespace as secondary
from orbis_sentinel import recovery_secondary_install as native
from orbis_sentinel import recovery_secondary_renewal as renewal
from orbis_sentinel import recovery_secondary_startup as startup
from orbis_sentinel import recovery_secondary_successor as successor, runtime
from orbis_sentinel.bootstrap_source import PrivateDirectory, digest, encoded
import test_recovery_secondary_promotion_native as fixture_module


class SecondarySuccessorTests(unittest.TestCase):
    def setUp(self):
        fixture = fixture_module.NativePromotionObservationTests(
            'test_compares_both_signed_plans_under_one_admission_and_refuses_mixed_files')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.install_exact(fixture.review.previous)
        self.fixture = fixture
        self.source = fixture.source
        selection, _ = fixture.records[fixture.review.previous.operation]
        self.source.edge = replace(self.source.edge, unit_plan_sha256=selection['unitPlanSha256'])
        self.held = fixture.fixture.active
        self.slot = fixture.review.predecessor_slot
        self.preflight = fixture.review.preflight_sha256
        staged = native.retained._canonical((self.source.journal / self.slot / renewal.RECEIPT).read_bytes())
        self.operation = staged['operationId']
        self.admission_directory = self.source.lease.directory.parent / self.operation
        self.launches = self.source.state / 'launch-authorizations'
        (self.source.state / 'credential-bundles').chmod(0o700)
        self.protected = self.source.snapshot()
        self.authorized = self.launches / (self.operation + '.renewal-approved.json')

        @contextmanager
        def hold_startup(**_options):
            with (startup._held_startup_selection() as (selected, _, prior, _, _),
                  secondary.hold_staged_secondary_https(secondary.NAME, self.source.old_gen,
                      staged['previous']['previousStageSha256'], self.source.primary, lambda: self.source.primary,
                      verify_public=True) as incumbent):
                yield selected, prior, incumbent, self.source.edge, lambda: self.source.effective_policy, None

        change = patch.object(startup, '_hold_secondary_startup', side_effect=hold_startup)
        change.start()
        self.addCleanup(change.stop)

    def inspect(self, approved=None):
        return successor.prepare_successor(self.slot, self.preflight, package=self.fixture.package,
            verify_package=lambda: True, inspect_primary=lambda: self.source.primary,
            inspect_primary_scope=lambda: (self.source.primary, self.fixture.scope),
            policy_inputs=self.source.state / 'policy-root', approved_sha256=approved)

    def assert_incumbent_held(self):
        current = self.source.snapshot()
        self.assertEqual({path: current[path] for path in self.protected}, self.protected)
        self.assertFalse(self.admission_directory.exists())

    def test_exact_review_and_approval_retain_one_inert_native_successor(self):
        with patch.object(native, '_signed_out_secondary') as signed_out:
            review = self.inspect()
            self.assertEqual(review['phase'], 'secondary-certificate-successor-reviewed')
            self.assertFalse(self.authorized.exists())
            with self.assertRaises(ValueError):
                self.inspect('0' * 64)
            self.assertFalse(self.authorized.exists())
            approved = self.inspect(review['reviewSha256'])
            self.assertEqual(approved, {**review, 'phase': 'secondary-certificate-successor-approved'})
            original = self.authorized.stat()
            self.assertEqual(self.inspect(review['reviewSha256']), approved)
            self.assertEqual(self.authorized.stat().st_ino, original.st_ino)
            self.assertGreaterEqual(signed_out.call_count, 3)
        saved = native.retained._canonical(self.authorized.read_bytes())
        self.assertEqual(saved['schema'], successor.APPROVAL)
        self.assertEqual(digest(encoded(saved['review'])), review['reviewSha256'])
        self.assertEqual(saved['selection']['operationId'], self.operation)
        self.assertEqual(saved['selection']['approvalSha256'], digest(encoded(saved['secondaryApproval'])))
        self.assertEqual(saved['secondaryReview']['backendEndpoint'], self.source.lease.inputs['backend'])
        bundle = self.source.state / 'credential-bundles' / saved['selection']['envelopeSha256']
        self.assertEqual(digest((bundle / 'secondary-backend-envelope').read_bytes()),
                         saved['selection']['envelopeSha256'])
        self.assertNotIn(b'PRIVATE KEY', self.authorized.read_bytes())
        with successor.hold_approved_successor(self.operation, review['reviewSha256'], package=self.fixture.package,
                verify_package=lambda: True, inspect_primary_scope=lambda: (self.source.primary, self.fixture.scope)) as (
                held_review, selected, reviewed_bytes, approved_bytes, complete, verify):
            verify()
            self.assertEqual(selected, saved['selection'])
            self.assertEqual(digest(complete), held_review.successor.admission_sha256)
            self.assertEqual(native.retained._canonical(reviewed_bytes), saved['secondaryReview'])
            self.assertEqual(native.retained._canonical(approved_bytes), saved['secondaryApproval'])
        self.assert_incumbent_held()
        with admission._hold_selected() as (current, _, _):
            self.assertEqual(current.public_generation, self.source.old_gen)

    def test_approved_native_plan_reads_under_exclusive_lock_without_granting_ordinary_startup(self):
        with patch.object(native, '_signed_out_secondary'):
            expected = self.inspect()['reviewSha256']
            self.inspect(expected)
        kwargs = {'package': self.fixture.package, 'verify_package': lambda: True,
                  'inspect_primary_scope': lambda: (self.source.primary, self.fixture.scope)}
        with PrivateDirectory(admission.STORE) as store:
            fcntl.flock(store.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with successor.hold_approved_successor(self.operation, expected, **kwargs) as (
                    review, selection, ordinary, approved, terminal, verify):
                verify()
                self.assertEqual(digest(terminal), review.successor.admission_sha256)
                approval, _ = admission._approval_parts(self.operation, ordinary, approved, digest(approved))
                launch = (self.launches / (self.operation + '.json')).read_bytes()
                with self.assertRaises(ValueError):
                    startup._launch_record(launch, selection, approval)
                with self.assertRaises(BlockingIOError), startup._held_startup_selection():
                    self.fail('The ordinary signed broker may not acquire shared admission during promotion')
        self.assertFalse(self.admission_directory.exists())
        saved = native.retained._canonical(self.authorized.read_bytes())
        saved['selection']['unitPlanSha256'] = '0' * 64
        self.source.write(self.authorized, encoded(saved))
        with self.assertRaises(ValueError), successor.hold_approved_successor(self.operation, expected, **kwargs):
            self.fail('Changed protected native plan acquired review authority')
        self.assert_incumbent_held()

    def test_refuses_live_policy_drift_and_unhealthy_incumbent_before_approval(self):
        original = self.source.effective_policy
        self.source.effective_policy = replace(original, policy_sha256='0' * 64)
        with patch.object(native, '_signed_out_secondary') as signed_out, self.assertRaises(ValueError):
            self.inspect()
        signed_out.assert_not_called()
        self.source.effective_policy = original
        with patch.object(native, '_signed_out_secondary', side_effect=ValueError), self.assertRaises(ValueError):
            self.inspect()
        self.assertFalse(self.authorized.exists())
        self.assert_incumbent_held()

    def test_installed_commands_only_dispatch_their_fixed_review_and_approval(self):
        with patch.object(successor, 'run_successor', return_value=0) as run:
            self.assertEqual(runtime.main(['--review-secondary-certificate-successor', self.slot, self.preflight]), 0)
            run.assert_called_once_with(self.slot, self.preflight)
            run.reset_mock()
            arguments = [self.slot, self.preflight, 'a' * 64]
            self.assertEqual(runtime.main(['--approve-secondary-certificate-successor', *arguments]), 0)
            run.assert_called_once_with(*arguments)
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                runtime.main(['--approve-secondary-certificate-successor', *arguments, '--disk-path', '/'])
            run.assert_called_once()
