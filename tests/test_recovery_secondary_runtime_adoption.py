"""Compare, adopt and restore only the signed secondary launcher effects."""

from contextlib import contextmanager
import errno
import fcntl
import os
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from orbis_sentinel import recovery_secondary_admission as admission, recovery_secondary_install as native
from orbis_sentinel import recovery_secondary_runtime_adoption as adoption, recovery_secondary_startup as startup
from orbis_sentinel import recovery_secondary_promotion as promotion
from orbis_sentinel.bootstrap_source import digest
import test_recovery_secondary_native_actuator as fixtures
from test_recovery_secondary_pre_cas_broker import InterruptedPublication


class RuntimeAdoptionTests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.NativeActuatorTests('test_actual_exact_replacements_commit_and_ordinary_pair_opens')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture = fixture
        self.previous = fixture.source_fixture.package
        members = {name: {'bytes': 1, 'sha256': digest(name.encode())}
                   for name in adoption.CAPABILITIES.union(native.retained.EDGE_PACKAGE_MEMBERS)}
        self.installation = {'version': '0.1.0-dev.51', 'sha256': '2' * 64, 'sourceCommit': '1' * 40, 'files': members}
        self.candidate = {**self.previous, 'binding': native.retained._edge_package_binding(self.installation),
                          'launcher': '/opt/orbis-sentinel/releases/0.1.0-dev.51/bin/orbis-sentinel',
                          'producer': {'installation': self.installation}}
        self.selection = admission._canonical(fixture.fixture.pointer.read_bytes())
        self.launch = admission._canonical((fixture.fixture.pointer.parent /
                                           (fixture.original.operation + '.json')).read_bytes())
        self.review = admission._canonical(fixture.source.lease.review)
        self.scope = fixture.source_fixture.scope
        self.active = fixture.fixture.fixture.held
        self.inode = self.active.lstat().st_ino
        self.launchers = []
        registry = fixture.source.state.parent / 'signed-runtime-registry'
        registry.mkdir(mode=0o700)
        self.activation_path = registry / 'activation.lock'
        self.activation_path.touch(mode=0o600)
        for setting in (patch.object(adoption.publisher, '_producer', return_value={'installation': self.installation}),
                        patch.object(adoption.publisher, 'STATE', registry),
                        patch.object(native.retained, 'STATE', registry),
                        patch.object(native.retained, '_retain_runtime')):
            setting.start()
            self.addCleanup(setting.stop)

    @contextmanager
    def package(self, *, recovery_binding):
        self.assertEqual(recovery_binding, self.candidate['binding'])
        yield self.candidate, lambda: True

    def observe(self):
        with self.activation_path.open('rb') as lock, self.assertRaises(BlockingIOError):
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        with admission._hold_selected() as (transport, _, verify):
            self.assertEqual(transport.remote_pair_sha256, self.launch['backendPairSha256'])
            self.assertEqual(transport.port, self.review['backendEndpoint']['port'])
            self.assertEqual(self.active.lstat().st_ino, self.inode)
            verify()
        with startup._held_launch_files() as (selected, raw, held):
            local = SimpleNamespace(_package=self.package)
            with adoption.hold_adopted_runtime(local, self.previous, selected, raw) as (
                    effective, verify):
                verify()
                held()
                self.launchers.append(effective['launcher'])
                self.assertEqual(effective['binding'], self.previous['binding'])
                self.assertEqual(raw, (self.fixture.fixture.pointer.parent /
                    (self.selection['operationId'] + '.json')).read_bytes())
        return True

    def plan(self):
        return adoption.review_installed_runtime(self.previous, self.candidate, self.selection, self.launch,
                                                 self.review, self.scope, lambda: True)

    def apply(self, verify=None, **callbacks):
        return adoption.adopt_secondary_runtime(self.previous, self.candidate, self.selection, self.launch, self.review,
            self.scope, lambda: True, self.observe if verify is None else verify, system=self.fixture.manager,
            **callbacks)

    def test_selected_capabilities_and_launcher_only_adoption_reopen_same_pair(self):
        record, mutable, stable = self.plan()
        files = {path: path.stat().st_ino for path, _, _, _ in stable}
        self.assertEqual(len(mutable), 7)
        self.assertEqual(self.apply(), 'runtime-adopted')
        self.assertEqual(self.launchers, [self.previous['launcher'], self.candidate['launcher']])
        self.assertEqual(record['backendPairSha256'], self.launch['backendPairSha256'])
        self.assertEqual(record['packageBinding'], self.selection['packageBinding'])
        self.assertEqual({path: path.stat().st_ino for path in files}, files)
        self.assertEqual(admission.active_pair_generation(), self.launch['backendGeneration'])
        self.assertEqual(self.apply(), 'runtime-adopted')
        self.assertEqual(self.launchers[-1], self.candidate['launcher'])

    def test_policy_or_capability_changes_and_unselected_release_refuse(self):
        _, mutable, _ = self.plan()
        frozen = {path: path.read_bytes() for path, *_ in mutable}
        missing = next(iter(adoption.CAPABILITIES.difference(native.retained.EDGE_PACKAGE_MEMBERS)))
        complete = self.installation['files'].pop(missing)
        with self.assertRaises(ValueError):
            self.apply()
        self.installation['files'][missing] = complete
        name = next(iter(self.candidate['relayTemplates']))
        altered = {**self.candidate, 'relayTemplates': {**self.candidate['relayTemplates'], name: b'foreign'}}
        with self.assertRaises(ValueError):
            adoption.review_installed_runtime(self.previous, altered, self.selection, self.launch, self.review,
                                              self.scope, lambda: True)
        with patch.object(adoption.publisher, '_producer', return_value={
                'installation': {**self.installation, 'sha256': '7' * 64}}), self.assertRaises(ValueError):
            self.apply()
        self.assertEqual({path: path.read_bytes() for path in frozen}, frozen)

    def test_rejected_new_shared_path_restores_exact_previous_files(self):
        _, mutable, _ = self.plan()
        expected = {path: before for path, _, before, _ in mutable}

        def verify():
            self.observe()
            return len(self.launchers) != 2

        self.assertEqual(self.apply(verify), 'runtime-restored')
        self.assertEqual(self.launchers, [self.previous['launcher'], self.candidate['launcher'], self.previous['launcher']])
        self.assertEqual({path: path.read_bytes() for path in expected}, expected)
        self.assertEqual(self.active.lstat().st_ino, self.inode)

    def test_rollback_waits_for_a_real_reader_and_does_not_retry_transaction_errors(self):
        _, mutable, _ = self.plan()
        expected = {path: before for path, _, before, _ in mutable}
        fd = os.open(admission.STORE, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)

        def failed_probe():
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            raise TimeoutError('cold secondary fixture')

        def release_reader(_):
            fcntl.flock(fd, fcntl.LOCK_UN)

        with patch.object(promotion, 'sleep', side_effect=release_reader) as pause:
            self.assertEqual(self.apply(verify_after=failed_probe), 'runtime-restored')
            pause.assert_called_once()
        self.assertEqual({path: path.read_bytes() for path in expected}, expected)
        self.assertEqual(self.active.lstat().st_ino, self.inode)

        with patch.object(promotion, 'sleep') as pause, self.assertRaises(BlockingIOError):
            with promotion._hold_promotion_store(wait_for_readers=True):
                raise BlockingIOError(errno.EAGAIN, 'fixture body')
        pause.assert_not_called()

        with (patch.object(promotion, 'monotonic', side_effect=[10, 12]), patch.object(promotion, 'sleep') as pause,
              self.assertRaises(BlockingIOError)):
            self.apply(verify_after=failed_probe)
        pause.assert_not_called()
        self.assertEqual({path: path.read_bytes() for path in expected}, {path: after for path, _, _, after in mutable})
        self.assertEqual(self.active.lstat().st_ino, self.inode)

    def test_failed_retained_https_requires_authority_before_switch_and_trusted_candidate_after(self):
        _, mutable, _ = self.plan()
        prior = {path: before for path, _, before, _ in mutable}
        with self.assertRaises(ValueError):
            self.apply(verify_before=lambda: False)
        self.assertEqual({path: path.read_bytes() for path in prior}, prior)

        def old_https_failed():
            self.assertEqual({path: path.read_bytes() for path in prior}, prior)
            raise ConnectionRefusedError()

        def candidate_failed():
            self.assertTrue(self.observe())
            self.assertEqual(self.launchers[-1], self.candidate['launcher'])
            raise ConnectionRefusedError()

        with self.assertRaises(ConnectionRefusedError):
            self.apply(old_https_failed, verify_before=self.observe, verify_after=candidate_failed)
        self.assertEqual({path: path.read_bytes() for path in prior}, prior)
        self.assertEqual(self.active.lstat().st_ino, self.inode)
        self.assertEqual(self.apply(old_https_failed, verify_before=self.observe, verify_after=self.observe),
                         'runtime-adopted')
        self.assertEqual(self.launchers[-1], self.candidate['launcher'])

    def test_interrupted_exact_switch_replays_without_changing_admission(self):
        _, mutable, _ = self.plan()
        first = mutable[0][0]
        next_path = mutable[1][0]
        replace = native.retained._replace_layout_file

        def interrupt(staged, path, *options):
            if path == next_path:
                raise InterruptedPublication
            return replace(staged, path, *options)

        with (patch.object(native.retained, '_replace_layout_file', side_effect=interrupt),
              self.assertRaises(InterruptedPublication)):
            self.apply()
        self.assertEqual(first.read_bytes(), mutable[0][3])
        self.assertEqual(mutable[-1][0].read_bytes(), mutable[-1][2])
        self.assertEqual(self.apply(), 'runtime-adopted')
        self.assertEqual(self.active.lstat().st_ino, self.inode)
        self.assertEqual(self.launchers[-1], self.candidate['launcher'])

    def test_existing_core_installer_contract_stays_single_phase(self):
        phase = 'runtime-current'
        local = SimpleNamespace(adopt_runtime=lambda: {'phase': phase})
        verify = lambda: True
        with (patch.object(native.retained, 'EdgeInstall', return_value=local) as writer,
              patch.object(adoption, 'adopt_installed_secondary_runtime') as secondary):
            for state, receipt in ((None, 'runtime-current'), ('runtime-current', 'runtime-current'),
                                   ('runtime-adopted', 'runtime-verified'), ('runtime-restored', 'runtime-rolled-back')):
                with self.subTest(secondary=state):
                    secondary.return_value = state
                    self.assertEqual(native.retained.run('adopt-runtime', None, None, None, verify_package=verify),
                                     {'phase': receipt})
            writer.assert_called_with(verify)
            secondary.assert_called_with(local)
            secondary.reset_mock()
            phase = 'runtime-renewal-pending'
            self.assertEqual(native.retained.run('adopt-runtime', None, None, None, verify_package=verify),
                             {'phase': phase})
            secondary.assert_not_called()
