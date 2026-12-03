"""Relay activation owns only its exact pair and preserves the fallback."""

from contextlib import redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock

from orbis_sentinel import recovery_sessions, recovery_tailscale_install as install, runtime
from orbis_sentinel import recovery_tailscale_units as units
from orbis_sentinel.bootstrap_source import decode, encoded
from test_recovery_tailscale_units import LAUNCHER, templates


POLICY = 'a' * 64
BINDING = {'installationId': '1' * 64, 'edgeReceiptSha256': '2' * 64, 'verificationSha256': '3' * 64}


class SimulatedSystemd:
    def __init__(self, directory):
        self.directory = directory
        self.active = 'inactive'
        self.events = []
        self.start_error = None
        self.lost_reply = False
        self.reject_units = False

    def check_vacant(self, _):
        if self.active != 'inactive':
            raise ValueError('fixture unrelated unit already loaded')

    def state(self):
        return {'ActiveState': self.active, 'FragmentPath': str(self.directory / units.SOCKET), 'DropInPaths': ''}

    def observe(self, plan):
        for name, body in plan['files'].items():
            if (self.directory / name).read_text() != body:
                raise ValueError('fixture loaded different unit files')
        if self.reject_units:
            raise ValueError('fixture effective settings differ')
        return self.active

    def reload(self):
        self.events.append('reload')

    def start(self):
        self.events.append('start')
        if self.start_error:
            self.active = 'failed'
            raise self.start_error
        self.active = 'active'
        if self.lost_reply:
            raise OSError('fixture start reply lost')

    def stop(self):
        self.events.append('stop')
        self.active = 'inactive'


class RelayInstallTests(TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(prefix='relay-install-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.directory, self.state = self.root / 'units', self.root / 'state'
        self.directory.mkdir()
        self.system = SimulatedSystemd(self.directory)
        self.writer = install.RelayInstall(self.directory, self.state, self.system)
        self.plan = units.plan(templates(), LAUNCHER, 9445)
        self.approved = encoded(self.plan)
        self.confirm = mock.Mock(return_value=POLICY)
        self.verify, self.verify_inputs = mock.Mock(), mock.Mock()
        owner = mock.patch.object(recovery_sessions, '_OWNER_UID', os.getuid())
        owner.start()
        self.addCleanup(owner.stop)
        self.fallback = self.directory / 'orbis-sentinel-recovery-https.socket'
        self.fallback.write_bytes(b'protected fallback fixture')

    def apply(self, binding=BINDING):
        return self.writer.apply(self.approved, binding, self.confirm, self.verify, self.verify_inputs)

    def verify_absent(self):
        self.assertEqual(set(path.name for path in self.directory.iterdir() if not path.name.startswith('.')), {
            self.fallback.name,
        })
        self.assertEqual(self.fallback.read_bytes(), b'protected fallback fixture')
        self.assertEqual(self.system.active, 'inactive')

    def test_approved_pair_is_replayed_without_another_start_or_new_files(self):
        self.system.lost_reply = True
        result = self.apply()
        self.assertEqual(result['phase'], 'relay-socket-active')
        self.assertFalse(result['persistent'])
        self.assertEqual(self.system.events, ['reload', 'start'])
        self.assertEqual(self.confirm.call_count, 2)
        self.assertEqual(self.apply(), result)
        self.assertEqual(self.system.events, ['reload', 'start'])
        intent_file = self.state / install.INTENT_FILE
        self.assertEqual(intent_file.stat().st_mode & 0o777, 0o600)
        intent = decode(intent_file.read_bytes())
        for name in units.NAMES:
            owned, staged = self.directory / name, self.directory / intent['stage'] / name
            self.assertTrue(os.path.samestat(owned.stat(), staged.stat()))
            self.assertEqual(owned.read_text(), self.plan['files'][name])
        with self.assertRaises(ValueError):
            self.apply({**BINDING, 'verificationSha256': 'f' * 64})
        self.assertEqual(self.system.events, ['reload', 'start'])

    def test_matching_foreign_file_and_dropin_are_never_claimed(self):
        foreign = self.directory / units.SOCKET
        foreign.write_text(self.plan['files'][units.SOCKET])
        identity = foreign.stat()
        with self.assertRaises(ValueError):
            self.apply()
        self.assertTrue(os.path.samestat(identity, foreign.stat()))
        self.assertFalse((self.state / install.INTENT_FILE).exists())
        foreign.unlink()
        dropin = self.directory / (units.SERVICE + '.d')
        dropin.mkdir()
        with self.assertRaises(ValueError):
            self.apply()
        self.assertTrue(dropin.is_dir())
        self.confirm.assert_not_called()
        self.assertEqual(self.system.events, [])

    def test_missing_policy_leaves_no_units_or_intent(self):
        self.confirm.side_effect = ValueError('fixture denied policy')
        self.assertEqual(self.apply()['reason'], 'policy-or-companion-unverified')
        self.verify_absent()
        self.assertFalse((self.state / install.INTENT_FILE).exists())
        self.assertEqual(self.system.events, [])

    def test_policy_revision_changes_during_start_and_owned_effects_are_rolled_back(self):
        self.confirm.side_effect = [POLICY, 'b' * 64]
        self.assertEqual(self.apply()['reason'], 'route-apply-rolled-back')
        self.assertEqual(self.system.events, ['reload', 'start', 'stop', 'reload'])
        self.verify_absent()
        self.confirm.side_effect = None
        self.assertEqual(self.apply()['phase'], 'relay-socket-active')

    def test_missing_daemon_after_success_stops_and_removes_only_owned_files(self):
        self.apply()
        self.confirm.side_effect = OSError('fixture unavailable daemon')
        self.assertEqual(self.apply()['reason'], 'policy-or-companion-unverified')
        self.verify_absent()
        self.assertEqual(self.system.events, ['reload', 'start', 'stop', 'reload'])

    def test_changed_protected_inputs_after_compile_block_start(self):
        self.verify_inputs.side_effect = [None, None, ValueError('fixture changed policy input')]
        self.assertEqual(self.apply()['reason'], 'route-apply-rolled-back')
        self.verify_absent()
        self.assertEqual(self.system.events, ['reload', 'reload'])

    def test_same_relay_bytes_in_a_foreign_inode_cannot_inherit_ownership(self):
        self.apply()
        path = self.directory / units.SOCKET
        path.unlink()
        path.write_text(self.plan['files'][units.SOCKET])
        identity = path.stat()
        with self.assertRaises(ValueError):
            self.apply()
        self.assertTrue(os.path.samestat(identity, path.stat()))
        self.assertEqual(self.system.events, ['reload', 'start'])

    def test_start_failure_rolls_back_and_effective_drift_never_starts(self):
        self.system.start_error = OSError('fixture start failed')
        self.assertEqual(self.apply()['reason'], 'route-apply-rolled-back')
        self.verify_absent()
        self.assertEqual(self.system.events, ['reload', 'start', 'stop', 'reload'])
        self.system.events.clear()
        self.system.start_error = None
        self.system.reject_units = True
        self.assertEqual(self.apply()['reason'], 'route-apply-rolled-back')
        self.assertEqual(self.system.events, ['reload', 'reload'])
        self.verify_absent()

    def test_interrupted_template_publish_is_resumed_by_inode(self):
        real_link = os.link

        def interrupt(*args, **kwargs):
            real_link(*args, **kwargs)
            raise SystemExit('fixture process terminated after durable link')

        with mock.patch.object(install.os, 'link', side_effect=interrupt):
            with self.assertRaises(SystemExit):
                self.apply()
        template = self.directory / units.SERVICE
        old = template.stat()
        self.assertFalse((self.directory / units.SOCKET).exists())
        self.assertEqual(self.apply()['phase'], 'relay-socket-active')
        self.assertTrue(os.path.samestat(old, template.stat()))

    def test_exact_pending_intent_is_reused_after_interrupted_write(self):
        initial = install._new_file

        def lose(path, body, mode):
            shadow = path.with_name(install.PENDING_INTENT)
            initial(shadow, body, mode)
            raise SystemExit('fixture interrupted before intent publication')

        with mock.patch.object(install, '_new_file', side_effect=lose), self.assertRaises(SystemExit):
            self.apply()
        pending = (self.state / install.PENDING_INTENT).read_bytes()
        self.assertEqual(self.apply()['phase'], 'relay-socket-active')
        self.assertEqual((self.state / install.INTENT_FILE).read_bytes(), pending)
        self.assertFalse((self.state / install.PENDING_INTENT).exists())


class RelaySystemTests(TestCase):
    def test_shadow_template_and_arbitrary_instance_dropin_are_refused(self):
        with TemporaryDirectory(prefix='relay-unit-path-') as temporary:
            root = Path(temporary).resolve()
            managed, vendor = root / 'managed', root / 'vendor'
            managed.mkdir()
            vendor.mkdir()
            system = install.RelaySystem(managed)
            with mock.patch.object(install, '_command', return_value=f'{managed} {vendor}\n'.encode()):
                system._unit_namespace(installed=False)
                for name in (units.SERVICE, units.SOCKET + '.d', units.SERVICE.replace('@.', '@unknown.') + '.d'):
                    foreign = vendor / name
                    foreign.touch()
                    with self.assertRaises(ValueError):
                        system._unit_namespace(installed=True)
                    foreign.unlink()
                (managed / units.SERVICE).touch()
                system._unit_namespace(installed=True)
                with self.assertRaises(ValueError):
                    system._unit_namespace(installed=False)

    def test_loaded_systemd_must_report_the_exact_scope_and_single_attested_command(self):
        directory = Path('/etc/systemd/system')
        system = install.RelaySystem(directory)
        plan = units.plan(templates(), LAUNCHER, 9445)
        command = '/usr/bin/python3 -I ' + LAUNCHER + ' --relay-recovery-tailscale ' + units.INPUTS
        listener = {
            'LoadState': 'loaded', 'ActiveState': 'inactive', 'FragmentPath': str(directory / units.SOCKET),
            'DropInPaths': '', 'NeedDaemonReload': 'no', 'Names': units.SOCKET, 'UnitFileState': 'static',
            'Listen': '127.0.0.1:9445 (Stream)', 'Accept': 'yes', 'FileDescriptorName': units.RELAY_FD_NAME,
            'MaxConnections': '8',
        }
        worker = {
            'LoadState': 'loaded', 'ActiveState': 'inactive', 'FragmentPath': str(directory / units.SERVICE),
            'DropInPaths': '', 'NeedDaemonReload': 'no', 'Names': install.TEST_INSTANCE, 'User': 'root', 'Group': 'root',
            'NoNewPrivileges': 'yes', 'CapabilityBoundingSet': 'cap_sys_ptrace',
            'ExecStart': ('{ path=/usr/bin/python3 ; argv[]=' + command + ' ; ignore_errors=no'
                          ' ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }'),
        }
        with mock.patch.object(system, '_unit_namespace'), mock.patch.object(install.EdgeSystem, '_show') as show:
            show.side_effect = [listener, worker.copy()]
            self.assertEqual(system.observe(plan), 'inactive')
            for key, changed in (('Listen', '0.0.0.0:9445 (Stream)'), ('Accept', 'no'), ('UnitFileState', 'enabled'),
                                 ('DropInPaths', '/no/overrides.conf'), ('Names', units.SOCKET + ' other.socket')):
                show.side_effect = [{**listener, key: changed}, worker.copy()]
                with self.subTest(key=key), self.assertRaises(ValueError):
                    system.observe(plan)
            show.side_effect = [listener, {**worker, 'ExecStart': worker['ExecStart'].replace(LAUNCHER, '/other/unit')}]
            with self.assertRaises(ValueError):
                system.observe(plan)

    def test_cli_is_single_explicit_flag_without_operand_and_only_attested_writer(self):
        response = {'schema': install.RESULT, 'phase': 'relay-socket-active', 'persistent': False}
        writer, verify = mock.Mock(), mock.Mock()
        writer.run.return_value = response
        with mock.patch.object(runtime, '_held_recovery_writer') as held, redirect_stdout(io.StringIO()) as output:
            held.return_value.__enter__.return_value = writer, verify
            self.assertEqual(runtime.main(['--apply-recovery-tailscale-relay']), 0)
            held.assert_called_once_with('recovery_tailscale_install')
            writer.run.assert_called_once_with(verify_package=verify)
            self.assertEqual(decode(output.getvalue()), response)
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            runtime.main(['--apply-recovery-tailscale-relay', '--https-review-sha256', POLICY])
