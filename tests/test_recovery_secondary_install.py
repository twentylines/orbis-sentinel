"""Test isolated, resumable native unit installation without a live manager."""

from contextlib import contextmanager, redirect_stderr, redirect_stdout
from io import StringIO
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from orbis_sentinel import recovery_secondary_install as subject
from orbis_sentinel import recovery_secondary_broker as broker, recovery_secondary_relay as relay
from orbis_sentinel import recovery_secondary_units as units, recovery_tailscale_units as relay_units
from orbis_sentinel import recovery_https_edge as https, recovery_secondary_https_namespace as names, recovery_sessions
from orbis_sentinel import recovery_secondary_startup as startup
from orbis_sentinel import recovery_tailscale_companion_install as companion
from orbis_sentinel.bootstrap_source import digest, encoded


class SecondaryInstallTests(unittest.TestCase):
    def setUp(self):
        area = TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.path = Path(area.name).resolve()
        self.state, self.system_units = (self.path / name for name in ('secondary', 'units'))
        for folder in (self.state, self.system_units):
            folder.mkdir(mode=0o700)
        self.patch(names, 'STATE', self.state)
        self.patch(subject.retained, 'UNIT_ROOT', self.system_units)
        self.patch(units, 'UNIT_DIRECTORY', str(self.system_units))
        self.patch(broker, 'UNIT_DIRECTORY', str(self.system_units))
        self.patch(recovery_sessions, '_OWNER_UID', os.geteuid())
        self.patch(subject.publisher, '_root', Mock())
        current = names.namespace(names.NAME)
        templates = Path(__file__).resolve().parents[1] / 'packaging/systemd'
        self.package = {'binding': {'packageSha256': 'a' * 64},
                        'launcher': '/opt/orbis-sentinel/releases/0.1.0-dev.34/bin/orbis-sentinel',
                        'units': {name: (templates / name).read_bytes() for name in units.PRIMARY_TEMPLATES},
                        'relayTemplates': {name: (templates / name).read_bytes() for name in (*relay_units.NAMES, relay_units.BOOT)}}
        public = {'schema': https.PROFILE, 'origin': 'https://test.example.ts.net:9443', 'bind': https.TAILSCALE_BIND,
                  'allow': '127.0.0.0/8', 'upstreamPort': 19444}
        plan = units.plan(self.package['units'], current, self.package['launcher'], 'a' * 64, encoded(public),
                          'b' * 64, 'c' * 64, 'd' * 64, proof_broker=True)
        selection = {'operationId': 'f' * 64, 'launchSha256': 'e' * 64,
                     'unitPlanSha256': digest(encoded(plan)), 'envelopeSha256': 'd' * 64,
                     'packageBinding': self.package['binding']}
        launch = {'packageSha256': 'a' * 64, 'publicGeneration': 'b' * 64, 'backendGeneration': 'c' * 64,
                  'publicStageSha256': '3' * 64}
        self.primary = dict.fromkeys(subject.retained.LocalRecoveryPredecessor.__dataclass_fields__, '1' * 64)
        self.origin = public['origin']
        review = {'tailscaleProfile': public, 'tailscaleBinding': {'relayPort': 19443},
                  'localPredecessor': self.primary}

        @contextmanager
        def held():
            yield selection, launch, review, b'fixture review', lambda: None

        self.patch(subject, '_held_startup_selection', held)
        self.local_starts = (broker.SOCKET, current.socket, current.service)
        self.native = Mock()
        self.native.state.side_effect = self.state_of_unit
        self.consequences = []
        self.running = set()
        self.native.start.side_effect = self.start_unit

    def patch(self, target, name, value):
        changes = patch.object(target, name, value)
        changes.start()
        self.addCleanup(changes.stop)

    def state_of_unit(self, unit):
        target = self.system_units / unit
        drop_in = self.system_units / (unit + '.d') / '10-installation.conf'
        return {'LoadState': 'loaded' if target.exists() else 'not-found',
                'ActiveState': 'active' if unit in self.running else 'inactive',
                'FragmentPath': str(target) if target.exists() else '',
                'DropInPaths': str(drop_in) if drop_in.exists() else '', 'NeedDaemonReload': 'no'}

    def start_unit(self, unit):
        self.running.add(unit)
        self.consequences.append(unit)

    def install(self):
        return subject.install_secondary_native(self.package, lambda: None, system=self.native)

    def test_existing_foreign_files_are_preserved_before_group_or_service_changes(self):
        foreign = self.system_units / broker.SOCKET
        foreign.write_bytes(b'foreign unit')
        with self.assertRaises(ValueError):
            self.install()
        self.assertEqual(foreign.read_bytes(), b'foreign unit')
        self.native.ensure_group.assert_not_called()
        self.native.start.assert_not_called()

    def test_stock_systemd_rejects_bare_template_and_boot_reopens_only_loaded_units(self):
        probe = 'orbis-sentinel-recovery-secondary-tailscale@orbis-vacancy-probe.service'

        def stock_manager(unit):
            if unit == relay.SERVICE:
                raise ValueError('systemd requires a template instance')
            return self.state_of_unit(unit)

        self.native.state.side_effect = stock_manager
        self.install()
        self.assertIn(probe, [entry.args[0] for entry in self.native.state.call_args_list])
        self.assertTrue((self.system_units / relay.SERVICE).is_file())
        self.assertFalse((self.system_units / probe).exists())
        self.native.state.reset_mock()
        self.native.start.reset_mock()
        with patch.object(subject, 'broker_group_id', return_value=937):
            subject.install_secondary_native(self.package, lambda: None, system=self.native, resume=True)
        self.assertEqual([entry.args[0] for entry in self.native.state.call_args_list], list(self.local_starts))
        self.assertEqual([entry.args[0] for entry in self.native.start.call_args_list], list(self.local_starts))

    def test_unit_search_refuses_a_foreign_relay_instance_before_vacancy_probe(self):
        self.native.locate_units.side_effect = subject.SecondaryNativeSystem.locate_units
        foreign = self.system_units / 'orbis-sentinel-recovery-secondary-tailscale@foreign.service'
        foreign.write_bytes(b'foreign relay instance')
        with patch.object(subject.retained, '_command', return_value=os.fsencode(self.system_units)):
            with self.assertRaises(ValueError):
                self.install()
        self.native.state.assert_not_called()
        self.native.ensure_group.assert_not_called()
        self.assertEqual(foreign.read_bytes(), b'foreign relay instance')

    def test_boot_cannot_install_missing_files_or_repair_modified_service(self):
        with self.assertRaises((OSError, ValueError)):
            subject.install_secondary_native(self.package, lambda: None, system=self.native, resume=True)
        self.native.start.assert_not_called()
        self.install()
        known = self.system_units / broker.SOCKET
        known.write_bytes(b'changed service')
        self.native.start.reset_mock()
        self.native.ensure_group.reset_mock()
        with patch.object(subject, 'broker_group_id', return_value=937), self.assertRaises(ValueError):
            subject.install_secondary_native(self.package, lambda: None, system=self.native, resume=True)
        self.native.start.assert_not_called()
        self.native.ensure_group.assert_not_called()
        self.assertEqual(known.read_bytes(), b'changed service')

    def test_secondary_boot_enable_replays_and_preserves_foreign_dependencies(self):
        self.install()
        folder = self.system_units / relay_units.BOOT_WANTS
        folder.mkdir()
        unit = self.system_units / subject.BOOT
        link = folder / subject.BOOT
        link.symlink_to('../foreign.service')
        with patch.object(subject.retained, '_command') as command, self.assertRaises(ValueError):
            subject._register_secondary_boot(self.package, lambda: None, self.native)
        command.assert_not_called()
        self.assertEqual(os.readlink(link), '../foreign.service')
        self.assertFalse(unit.exists())
        link.unlink()

        def enable(*arguments):
            self.assertEqual(arguments, (subject.retained.SYSTEMCTL, 'enable', subject.BOOT))
            link.symlink_to('../' + subject.BOOT)

        with patch.object(subject.retained, '_command', side_effect=enable) as command:
            subject._register_secondary_boot(self.package, lambda: None, self.native)
            first = unit.stat().st_ino
            subject._register_secondary_boot(self.package, lambda: None, self.native)
        command.assert_called_once()
        self.assertEqual(unit.stat().st_ino, first)
        self.assertIn(subject.BOOT_COMMAND, unit.read_text())
        self.assertIn('WantedBy=multi-user.target', unit.read_text())

    def test_enabled_boot_uses_its_retained_launcher_after_a_collector_upgrade(self):
        self.install()
        folder = self.system_units / relay_units.BOOT_WANTS
        folder.mkdir()
        with patch.object(subject.retained, '_command',
                side_effect=lambda *_: (folder / subject.BOOT).symlink_to('../' + subject.BOOT)):
            subject._register_secondary_boot(self.package, lambda: None, self.native)
        retained_launcher = Path(self.package['launcher'])
        self.assertIn(f'{retained_launcher} {subject.BOOT_COMMAND}', (self.system_units / subject.BOOT).read_text())
        retained = retained_launcher.parent.parent
        current = retained.parent / '0.1.0-dev.42'
        publisher = subject.publisher
        boot_process = SimpleNamespace(argv=[str(retained_launcher)], flags=SimpleNamespace(isolated=True),
                                       pycache_prefix=None, dont_write_bytecode=True)

        @contextmanager
        def selection():
            yield {'packageBinding': self.package['binding']}, b'selected runtime', lambda: None

        @contextmanager
        def package(*, recovery_binding):
            self.assertEqual(recovery_binding, self.package['binding'])
            yield self.package, lambda: None

        def retained_runtime(_pins, binding, *, require_launcher):
            self.assertEqual(binding, self.package['binding'])
            self.assertTrue(require_launcher)
            publisher._running_from(retained)
            return {'installation': binding}

        local = SimpleNamespace(_package=package, inspect_local_startup_owner=Mock())
        boot = {'MainPID': str(os.getpid()), 'ActiveState': 'activating'}
        with (patch.object(publisher, 'sys', boot_process),
              patch.object(publisher, '__file__', str(retained / 'src/orbis_sentinel/host_source_publication.py')),
              patch.object(publisher, '_activation_lock'),
              patch.object(publisher, '_producer', side_effect=lambda _pins: publisher._running_from(current)) as producer,
              patch.object(startup, '_held_launch_files', selection),
              patch.object(startup.retained, '_retained_runtime', side_effect=retained_runtime) as held,
              patch.object(startup.retained, 'EdgeInstall', return_value=local),
              patch.object(subject, 'SecondaryNativeSystem', return_value=self.native),
              patch.object(subject.retained.EdgeSystem, '_show', return_value=boot),
              patch.object(companion, '_require_daemon_context'),
              patch.object(companion, 'resume_companion') as resume_companion,
              patch.object(subject, 'enable_secondary_native', return_value={'phase': 'tailscale-recovery-listening'}) as start,
              redirect_stdout(StringIO()), redirect_stderr(StringIO())):
            self.assertEqual(subject.run_secondary_install(resume=True), 0)
            held.assert_called_once()
            resume_companion.assert_called_once_with(local, self.primary['installation_id'])
            start.assert_called_once()
            self.assertIs(start.call_args.args[0], self.package)
            self.assertTrue(start.call_args.kwargs['resume'])
            producer.assert_not_called()
            self.assertEqual(subject.run_secondary_install(), 1)
            producer.assert_called_once()
            self.assertEqual(start.call_count, 1)

    def test_local_install_retries_the_exact_files_and_leaves_remote_relay_inactive(self):
        self.native.start.side_effect = OSError('fixture interrupted before local startup')
        with self.assertRaises(OSError):
            self.install()
        before = {item.name: item.stat().st_ino for item in self.system_units.rglob('*') if item.is_file()}
        self.native.start.reset_mock()
        self.native.start.side_effect = None
        plan = self.install()
        self.assertEqual(len(plan['files']), 7)
        self.assertEqual([call.args[0] for call in self.native.start.call_args_list], list(self.local_starts))
        self.assertNotIn(relay.SOCKET, self.local_starts)
        self.assertEqual({item.name: item.stat().st_ino for item in self.system_units.rglob('*') if item.is_file()},
                         before)

    def test_relay_starts_only_after_the_signed_out_worker_responds(self):
        @contextmanager
        def stage(*_, **_kwargs):
            yield SimpleNamespace(origin=self.origin, verify=Mock())

        def publish(**_kwargs):
            self.consequences.append('published local approval')
            return SimpleNamespace(origin=self.origin)

        def observed(*_args):
            self.consequences.append('verified signed-out session')

        with (patch.object(subject, 'publish_secondary_startup', side_effect=publish),
              patch.object(subject, 'hold_staged_secondary_https', stage),
              patch.object(subject, '_signed_out_secondary', side_effect=ValueError),
              patch.object(subject.time, 'monotonic', side_effect=[0, 9])):
            with self.assertRaises(ValueError):
                subject.enable_secondary_native(self.package, lambda: None, lambda: None, system=self.native)
        self.assertNotIn(relay.SOCKET, self.running)
        self.consequences.clear()
        with (patch.object(subject, 'publish_secondary_startup', side_effect=publish),
              patch.object(subject, 'hold_staged_secondary_https', stage),
              patch.object(subject, '_signed_out_secondary', side_effect=observed)):
            result = subject.enable_secondary_native(self.package, lambda: None, lambda: None, system=self.native)
        self.assertEqual(result['phase'], 'tailscale-recovery-listening')
        self.assertEqual(self.consequences, [*self.local_starts, 'published local approval',
                                            'verified signed-out session', relay.SOCKET])

    def test_existing_service_uses_the_retained_signed_package_after_a_component_upgrade(self):
        binding = {'version': '0.1.0-dev.34', 'packageSha256': '1' * 64,
                   'sourceCommit': '2' * 40, 'profileSha256': '3' * 64}
        verify_files = Mock()
        retained_package = Mock()

        @contextmanager
        def retained_selection():
            yield {'packageBinding': binding}, b'retained selection', verify_files

        @contextmanager
        def package(*, recovery_binding):
            self.assertEqual(recovery_binding, binding)
            yield retained_package, lambda: None

        actor = SimpleNamespace(_package=package)
        with (patch.object(startup, '_held_launch_files', retained_selection),
              patch.object(startup.retained, '_retained_runtime', return_value={'installation': binding}) as archived,
              patch.object(startup.retained, 'EdgeInstall', return_value=actor),
              patch.object(startup.publisher, '_producer') as current):
            with startup.hold_configured_secondary_package() as (local, actual, verify):
                self.assertIs(local, actor)
                self.assertIs(actual, retained_package)
                verify()
            self.assertEqual(archived.call_args.args[1], binding)
            self.assertTrue(archived.call_args.kwargs['require_launcher'])
            current.assert_not_called()

    def test_current_collector_activates_a_review_that_already_selected_the_older_package(self):
        retained = {**self.package, 'launcher': '/opt/orbis-sentinel/releases/0.1.0-dev.43/bin/orbis-sentinel'}
        binding = {**retained['binding'], 'version': '0.1.0-dev.43'}
        retained['binding'] = binding
        current = Path('/opt/orbis-sentinel/releases/0.1.0-dev.44')
        publisher = subject.publisher
        process = SimpleNamespace(argv=[str(current / 'bin/orbis-sentinel')],
                                  flags=SimpleNamespace(isolated=True), pycache_prefix=None, dont_write_bytecode=True)

        @contextmanager
        def selection():
            yield {'packageBinding': binding}, b'protected launch selection', lambda: None

        @contextmanager
        def package(*, recovery_binding):
            self.assertEqual(recovery_binding, binding)
            yield retained, lambda: None

        local = SimpleNamespace(_package=package, inspect_local_startup_owner=Mock())
        with (patch.object(publisher, 'sys', process),
              patch.object(publisher, '__file__', str(current / 'src/orbis_sentinel/host_source_publication.py')),
              patch.object(publisher, '_activation_lock'),
              patch.object(publisher, '_producer', side_effect=lambda _pins: publisher._running_from(current)) as check,
              patch.object(startup, '_held_launch_files', selection),
              patch.object(startup.retained, 'EdgeInstall', return_value=local),
              patch.object(subject, 'enable_secondary_native', return_value={'phase': 'tailscale-recovery-listening'}) as start,
              patch.object(subject, '_register_secondary_boot') as boot,
              redirect_stdout(StringIO()), redirect_stderr(StringIO())):
            self.assertEqual(subject.run_secondary_install(), 0)
        check.assert_called_once()
        self.assertIs(start.call_args.args[0], retained)
        self.assertIs(boot.call_args.args[0], retained)


if __name__ == '__main__':
    unittest.main()
