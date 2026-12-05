"""Exercise the fixed writer with a protected local filesystem and fake systemd."""

from contextlib import contextmanager
import ctypes
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase, mock

from orbis_sentinel import recovery_sessions
from orbis_sentinel import recovery_tailscale_companion_install as install
from orbis_sentinel import recovery_tailscale_companion_plan as companion


INSTALLATION = 'a' * 64
BINARY = {'path': '/usr/sbin/tailscaled', 'sha256': 'b' * 64, 'bytes': 8192, 'elfMachine': 183}


def fixture_move(parent, source, destination):
    if sys.platform == 'linux':
        return LINUX_MOVE(parent, source, destination)
    rename = ctypes.CDLL(None, use_errno=True).renameatx_np
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(parent, os.fsencode(source), parent, os.fsencode(destination), 4):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    os.fsync(parent)


LINUX_MOVE = install._move


class SystemFixture:
    def __init__(self, unit, runtime):
        self.unit, self.runtime = unit, runtime
        self.loaded = False
        self.status = ('inactive', 0)
        self.events = []
        self.refuse = False
        self.error = None

    def vacant(self):
        if self.unit.exists() or self.loaded or self.status != ('inactive', 0) or self.refuse:
            companion.refuse()

    def observe(self, plan, *, allow_reload=False):
        if self.unit.read_text() != plan['files'][companion.UNIT] or self.refuse:
            companion.refuse()
        if not self.loaded:
            if allow_reload:
                return 'unloaded', 0
            companion.refuse()
        return self.status

    def reload(self):
        self.events.append('reload')
        self.loaded = True

    def check_start_environment(self):
        self.events.append('environment')

    def start(self):
        self.events.append('start')
        self.runtime.mkdir(mode=0o700)
        self.status = ('active', 1337)
        if self.error is not None:
            raise self.error

    def stop(self):
        self.events.append('stop')
        self.status = ('inactive', 0)
        self.runtime.rmdir()

    def prove_socket(self, pid, _):
        self.events.append('peer')
        if pid != 1337 or not self.runtime.is_dir():
            companion.refuse()


class CompanionWriterTests(TestCase):
    def setUp(self):
        checkout = Path(__file__).resolve().parents[1]
        temporary = TemporaryDirectory(prefix='.companion-install-fixture-', dir=checkout)
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.units, state_parent, run = (root / name for name in ('units', 'state', 'run'))
        for path in (self.units, state_parent, run):
            path.mkdir(mode=0o700)
        self.unit, self.state, self.running = self.units / companion.UNIT, state_parent / 'companion', run / 'companion'
        self.system = SystemFixture(self.unit, self.running)
        self.pair = INSTALLATION
        self.predecessor_checks = []
        self.check_binary = mock.Mock()
        self.writer = install.CompanionInstall(self, directory=self.units, state=self.state, runtime=self.running,
                                               system=self.system)
        for patch in (
                mock.patch.object(install.publication, '_root'),
                mock.patch.object(recovery_sessions, '_OWNER_UID', os.getuid()),
                mock.patch.object(companion, 'hold_approved_binary', self._binary),
                mock.patch.object(install, '_move', fixture_move)):
            patch.start()
            self.addCleanup(patch.stop)
        self.native = self.units / 'tailscaled.service'
        self.native.write_bytes(b'unrelated native service')
        self.native_state = state_parent / 'tailscale'
        self.native_state.mkdir()
        (self.native_state / 'tailscaled.state').write_bytes(b'unrelated native state')
        self.addCleanup(self.assert_native_unchanged)

    @contextmanager
    def _held_local_predecessor(self, *, probe):
        self.assertFalse(probe)
        self.predecessor_checks.append('held')
        yield SimpleNamespace(installation_id=self.pair), None, None
        self.predecessor_checks.append('released')

    @contextmanager
    def _binary(self, path, digest):
        if (path, digest) != (BINARY['path'], BINARY['sha256']):
            companion.refuse()
        self.assertEqual(self.predecessor_checks[-1], 'held')
        self.check_binary()
        yield dict(BINARY), self.check_binary
        self.check_binary()

    def assert_native_unchanged(self):
        self.assertEqual(self.native.read_bytes(), b'unrelated native service')
        self.assertEqual((self.native_state / 'tailscaled.state').read_bytes(), b'unrelated native state')

    def apply(self, **overrides):
        arguments = {'installation_id': INSTALLATION, 'binary_path': BINARY['path'], 'approved_sha256': BINARY['sha256']}
        return self.writer.apply(**{**arguments, **overrides})

    def test_checked_launch_executes_the_held_descriptor_only_after_exact_native_start_receipt(self):
        launcher = '/opt/orbis-sentinel/releases/0.1.0-dev.34/bin/orbis-sentinel'
        self.assertEqual(self.apply(activate=True, launcher=launcher)['phase'], 'companion-socket-ready')
        self.assertIn('ExecStart=/usr/bin/python3 -I -B ' + launcher, self.unit.read_text())

        @contextmanager
        def held_binary(path, digest):
            self.assertEqual((path, digest), (BINARY['path'], BINARY['sha256']))
            yield BINARY, lambda: 51

        with (mock.patch.object(install, '_require_daemon_context'),
              mock.patch.object(install, 'STATE', self.state),
              mock.patch.object(install, 'UNIT_ROOT', self.units),
              mock.patch.object(install, 'CompanionSystem', return_value=self.system),
              mock.patch.object(companion, 'hold_approved_binary', held_binary),
              mock.patch.object(install.publication, '_activation_lock'),
              mock.patch.object(install.publication, '_producer', return_value={'installation': {'version': '0.1.0-dev.34'}}),
              mock.patch.object(install.os, 'getpid', return_value=1337),
              mock.patch.object(install.os, 'execve') as execute):
            install.run_companion_daemon(BINARY['path'], BINARY['sha256'], INSTALLATION)
            execute.assert_called_once_with(51, companion.daemon_command(BINARY['path']),
                                            {'PATH': os.defpath, 'LANG': 'C', 'STATE_DIRECTORY': str(self.state),
                                             'TS_LOGS_DIR': str(self.state)})
            start = self.state.parent / install.START
            start.unlink()
            with self.assertRaises((ValueError, OSError)):
                install.run_companion_daemon(BINARY['path'], BINARY['sha256'], INSTALLATION)
            self.assertEqual(execute.call_count, 1)

    def test_restart_requires_the_prior_start_and_the_retained_signed_package(self):
        version = '0.1.0-dev.34'
        launcher = f'/opt/orbis-sentinel/releases/{version}/bin/orbis-sentinel'
        binding = {'version': version, 'packageSha256': 'a' * 64, 'sourceCommit': 'b' * 40, 'profileSha256': 'c' * 64}
        prepared = self.apply(launcher=launcher)
        authority = self.state.parent / install.PACKAGE
        authority.write_bytes(companion.encoded({'binding': binding, 'planSha256': prepared['planSha256'],
            'arguments': [BINARY['path'], BINARY['sha256'], INSTALLATION]}))
        authority.chmod(0o600)

        @contextmanager
        def hold_binary(path, digest):
            self.assertEqual((path, digest), (BINARY['path'], BINARY['sha256']))
            yield BINARY, lambda: None

        def initialize_writer(writer, edge):
            writer.edge, writer.directory, writer.state, writer.runtime, writer.system = (
                edge, self.units, self.state, self.running, self.system)

        with (mock.patch.object(install, 'STATE', self.state), mock.patch.object(install, 'UNIT_ROOT', self.units),
              mock.patch.object(install.CompanionInstall, '__init__', initialize_writer),
              mock.patch.object(install, '_retained_runtime', return_value={'installation': {'version': version}}) as retained,
              mock.patch.object(install, '_edge_package_binding', return_value=binding),
              mock.patch.object(companion, 'hold_approved_binary', hold_binary)):
            self.system.events.clear()
            with self.assertRaises(OSError):
                install.resume_companion(self.writer.edge, INSTALLATION)
            self.assertNotIn('start', self.system.events)
            self.apply(launcher=launcher, activate=True)
            self.system.stop()
            self.system.events.clear()
            install.resume_companion(self.writer.edge, INSTALLATION)
            self.assertEqual(self.system.events, ['environment', 'start', 'peer'])
            descriptor = os.open(self.units, os.O_RDONLY)
            poll = mock.Mock()
            poll.poll.return_value = []
            self.system.events.clear()
            with (mock.patch.object(install, 'CompanionSystem', return_value=self.system),
                  mock.patch.object(install.os, 'pidfd_open', return_value=descriptor, create=True) as process,
                  mock.patch.object(install.select, 'poll', return_value=poll)):
                with self.assertRaises(ValueError), install.hold_running_companion('f' * 64):
                    self.fail('An unrelated installation held the companion')
                process.assert_not_called()
                with install.hold_running_companion(INSTALLATION) as (pid, verify):
                    self.assertEqual(pid, 1337)
                    verify()
                    poll.poll.return_value = [(descriptor, install.select.POLLIN)]
                    with self.assertRaises(ValueError):
                        verify()
                    poll.poll.return_value = []
                process.assert_called_once_with(1337)
            self.assertEqual(retained.call_args.kwargs, {'require_launcher': False})
            self.assertEqual(self.system.events, ['peer', 'peer', 'peer'])

    def test_install_and_replay_are_inactive_and_exact(self):
        installed = self.apply()
        files = (self.unit, self.state, self.state / install.RECEIPT)
        identities = [path.stat().st_ino for path in files]
        self.assertEqual(installed['phase'], 'companion-installed')
        self.assertEqual([path.stat().st_mode & 0o777 for path in files], [0o644, 0o700, 0o600])
        self.assertEqual(self.apply(), installed)
        self.assertEqual([path.stat().st_ino for path in files], identities)
        self.assertEqual(self.system.events, ['reload'])
        self.assertEqual(self.predecessor_checks, ['held', 'released'] * 2)
        self.assertEqual(installed['authentication'], 'explicit-provider-consent-required')

    def test_activation_and_lost_reply_recheck_existing_socket_without_restart(self):
        self.system.error = OSError('systemd reply lost')
        with self.assertRaisesRegex(OSError, 'reply lost'):
            self.apply(activate=True)
        ready = self.apply(activate=True)
        self.assertEqual(ready['phase'], 'companion-socket-ready')
        self.assertEqual(self.system.events, ['reload', 'environment', 'start', 'peer'])
        self.assertEqual(ready, self.apply())
        self.assertEqual(self.system.events.count('start'), 1)

    def test_interrupted_publication_after_state_move_retries_exact_inode(self):
        def interrupt(parent, source, destination):
            fixture_move(parent, source, destination)
            if destination == self.state.name:
                raise OSError('fixture lost state move reply')

        with mock.patch.object(install, '_move', interrupt), self.assertRaisesRegex(OSError, 'move reply'):
            self.apply()
        identity = self.state.stat().st_ino
        self.assertFalse(self.unit.exists())
        self.assertEqual(self.apply()['phase'], 'companion-installed')
        self.assertEqual(self.state.stat().st_ino, identity)

    def test_interrupted_publication_after_unit_move_retries_exact_inode(self):
        def interrupt(parent, source, destination):
            fixture_move(parent, source, destination)
            if destination == self.unit.name:
                raise OSError('fixture lost unit move reply')

        with mock.patch.object(install, '_move', interrupt), self.assertRaisesRegex(OSError, 'move reply'):
            self.apply()
        identity = self.unit.stat().st_ino
        self.assertEqual(self.apply()['phase'], 'companion-installed')
        self.assertEqual(self.unit.stat().st_ino, identity)

    def test_existing_directory_or_runtime_is_foreign(self):
        for foreign in (self.state, self.running):
            foreign.mkdir(mode=0o700)
            with self.subTest(path=foreign), self.assertRaises(ValueError):
                self.apply(activate=True)
            self.assertTrue(foreign.is_dir())
            self.assertFalse((self.state.parent / install.INTENT).exists())
            foreign.rmdir()

    def test_byte_identical_foreign_unit_is_never_claimed(self):
        body = companion.plan(BINARY, INSTALLATION)['files'][companion.UNIT]
        self.unit.write_text(body)
        old = self.unit.stat().st_ino
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(self.unit.read_text(), body)
        self.assertEqual(self.unit.stat().st_ino, old)
        self.assertFalse(self.state.exists())

    def test_replaced_owned_unit_refused_even_when_bytes_are_identical(self):
        self.apply()
        old = self.unit.with_suffix('.saved')
        self.unit.rename(old)
        self.unit.write_bytes(old.read_bytes())
        self.unit.chmod(0o644)
        with self.assertRaises(ValueError):
            self.apply()
        self.assertTrue(old.is_file())
        self.assertEqual(self.system.events, ['reload'])

    def test_foreign_state_contents_refused_before_activation(self):
        self.apply()
        alien = self.state / 'tailscaled.state'
        alien.write_text('pre-seeded provider configuration')
        with self.assertRaises(ValueError):
            self.apply(activate=True)
        self.assertEqual(alien.read_text(), 'pre-seeded provider configuration')
        self.assertEqual(self.system.events, ['reload'])

    def test_wrong_paired_owner_or_digest_leaves_no_files(self):
        with self.assertRaises(ValueError):
            self.apply(installation_id='c' * 64)
        with self.assertRaises(ValueError):
            self.apply(approved_sha256='c' * 64)
        self.assertFalse(self.state.exists())
        self.assertFalse(self.unit.exists())
        self.assertEqual(self.system.events, [])

    def test_environment_or_binary_drift_refuses_start(self):
        self.apply()
        with mock.patch.object(self.system, 'check_start_environment', side_effect=ValueError), self.assertRaises(ValueError):
            self.apply(activate=True)
        self.assertFalse((self.state.parent / install.START).exists())
        with mock.patch.object(self, 'check_binary', mock.Mock(side_effect=[None, None, ValueError])), self.assertRaises(ValueError):
            self.apply(activate=True)
        self.assertEqual(self.system.events, ['reload', 'environment'])

    def test_active_foreign_daemon_with_exact_unit_but_without_start_record_refused(self):
        self.apply()
        self.system.start()
        with self.assertRaises(ValueError):
            self.apply(activate=True)
        self.assertEqual(self.system.events, ['reload', 'start'])

    def test_foreign_effective_service_does_not_start(self):
        self.apply()
        self.system.refuse = True
        with self.assertRaises(ValueError):
            self.apply(activate=True)
        self.assertEqual(self.system.events, ['reload'])

    def test_failing_socket_proof_stops_only_this_invocations_new_service(self):
        with mock.patch.object(self.system, 'prove_socket', side_effect=ValueError), self.assertRaises(ValueError):
            self.apply(activate=True)
        self.assertEqual(self.system.events, ['reload', 'environment', 'start', 'stop'])
        self.assertFalse(self.running.exists())
        self.assertEqual(self.apply(activate=True)['phase'], 'companion-socket-ready')
        with mock.patch.object(self.system, 'prove_socket', side_effect=ValueError), self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(self.system.events.count('stop'), 1)

    def test_atomic_publish_cannot_replace_concurrent_destination(self):
        def insert_foreign(parent, source, destination):
            if destination == self.unit.name:
                self.unit.write_bytes(b'foreign concurrent systemd fragment')
                self.unit.chmod(0o644)
            fixture_move(parent, source, destination)

        with mock.patch.object(install, '_move', insert_foreign), self.assertRaises(FileExistsError):
            self.apply()
        self.assertEqual(self.unit.read_bytes(), b'foreign concurrent systemd fragment')
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(self.system.events, [])

    def test_state_hardlink_is_rejected_even_after_activation(self):
        self.apply(activate=True)
        evidence = self.native_state / 'tailscaled.state'
        related = self.state / 'tailscaled.state'
        related.hardlink_to(evidence)
        with self.assertRaises(ValueError):
            self.apply(activate=True)
        self.assertEqual(related.read_bytes(), b'unrelated native state')
        self.assertEqual(self.system.events.count('start'), 1)

    def test_replay_preserves_vendor_dns_cache_with_exact_directory_permissions(self):
        self.apply(activate=True)
        directory = self.state / 'dns-cache'
        directory.mkdir(mode=0o700)
        cache = directory / 'dns-controlplane.tailscale.com.json'
        cache.write_text('fixture cache')
        cache.chmod(0o600)
        self.assertEqual(self.apply(activate=True)['phase'], 'companion-socket-ready')
        self.assertEqual(cache.read_text(), 'fixture cache')
        directory.chmod(0o755)
        with self.assertRaises(ValueError):
            self.apply(activate=True)
        self.assertEqual(self.system.events.count('start'), 1)

    def test_restart_reopens_exact_vendor_profile_caches_without_admitting_foreign_entries(self):
        self.apply(activate=True)

        def private_file(folder, name):
            path = folder / name
            path.write_text('{}')
            path.chmod(0o600)
            return path

        for name in ('certs', 'files', 'dns-cache'):
            (self.state / name).mkdir(mode=0o700)
        for name in ('tailscaled.state', 'tailscaled.log.conf', 'derpmap.cached.json', 'tailscaled.log1.txt',
                     'tailscaled.log2.txt'):
            private_file(self.state, name)
        profile_root = self.state / 'profile-data'
        profile = profile_root / '1ab2'
        profile_root.mkdir(mode=0o700)
        profile.mkdir(mode=0o700)
        for name in ('favorites','service-client-prefs','netmap-cache'):
            (profile / name).mkdir(mode=0o700)
        existing = private_file(profile/'favorites', b'favorites'.hex())
        private_file(profile/'service-client-prefs', b'service-client-prefs'.hex())
        private_file(profile/'netmap-cache', b'self'.hex())
        private_file(profile/'netmap-cache', b'peer-nInitial'.hex())
        self.system.stop()
        self.assertEqual(self.apply(activate=True)['phase'],'companion-socket-ready')
        self.assertEqual(self.system.events.count('start'),2)
        self.system.stop()

        for folder,unknown in ((self.state,'foreign-top-level'), (profile_root,'unexpected-profile'),
                               (profile,'foreign-cache'), (profile/'favorites',b'foreign-leaf'.hex()),
                               (profile/'netmap-cache',b'unrecognized-key'.hex())):
            with self.subTest(category=unknown):
                unrelated = private_file(folder,unknown)
                with self.assertRaises(ValueError):
                    self.apply(activate=True)
                self.assertEqual(unrelated.read_text(),'{}')
                unrelated.unlink()
        existing.chmod(0o644)
        with self.assertRaises(ValueError):
            self.apply(activate=True)
        existing.unlink()
        existing.symlink_to(self.native_state/'tailscaled.state')
        with self.assertRaises((OSError,ValueError)):
            self.apply(activate=True)
        existing.unlink()
        self.assertEqual(self.system.events.count('start'),2)

    def test_systemd_namespace_rejects_alias_dependency_and_dropin(self):
        system = install.CompanionSystem(self.units, self.running)
        with mock.patch.object(install, '_command', return_value=str(self.units).encode()):
            system.namespace(installed=False)
            (self.units / 'foreign.service').symlink_to(self.unit)
            with self.assertRaises(ValueError):
                system.namespace(installed=False)

            (self.units / 'foreign.service').unlink()
            dependency = self.units / 'multi-user.target.wants'
            dependency.mkdir()
            (dependency / self.unit.name).symlink_to(self.unit)
            with self.assertRaises(ValueError):
                system.namespace(installed=False)
            (dependency / self.unit.name).unlink()
            (self.units / 'orbis-.service.d').mkdir()
            with self.assertRaises(ValueError):
                system.namespace(installed=False)

    def test_unloaded_systemd_unit_never_needs_service_properties(self):
        system = install.CompanionSystem(self.units, self.running)
        with (mock.patch.object(system, 'namespace'),
              mock.patch.object(install.EdgeSystem, '_show', return_value=install.UNLOADED) as show):
            self.assertEqual(system.observe(None, allow_reload=True), ('unloaded', 0))
            show.assert_called_once_with(companion.UNIT, install.IDENTITY)
            show.return_value = {**install.UNLOADED, 'MainPID': '123'}
            with self.assertRaises(ValueError):
                system.observe(None, allow_reload=True)

    def test_systemd_environment_file_check_requires_typed_empty_array(self):
        with mock.patch.object(install, '_command', return_value=b'a(sb) 0\n') as command:
            install.CompanionSystem.confirm_no_environment_files()
            self.assertEqual(command.call_args.args[-1], 'EnvironmentFiles')
            for report in (b'', b'a(sb) 1 "/fixture.env" true\n'):
                command.return_value = report
                with self.assertRaises(ValueError):
                    install.CompanionSystem.confirm_no_environment_files()
