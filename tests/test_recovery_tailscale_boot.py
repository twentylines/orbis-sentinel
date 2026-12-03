"""Boot opt-in persists a policy checker, leaving the relay socket static."""

from contextlib import nullcontext, redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
from unittest import TestCase, mock

from orbis_sentinel import recovery_sessions, recovery_tailscale_boot as boot, recovery_tailscale_units as units, runtime
from orbis_sentinel import recovery_tailscale_install as install
from orbis_sentinel.bootstrap_source import decode, encoded
from test_recovery_tailscale_install import BINDING, POLICY, SimulatedSystemd
from test_recovery_tailscale_units import LAUNCHER, SOURCE, templates


def boot_templates():
    return {**templates(), units.BOOT: (SOURCE / 'packaging/systemd' / units.BOOT).read_bytes()}


class BootTests(TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='tailscale-boot-')
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        self.directory, self.state = root / 'units', root / 'state'
        self.directory.mkdir()
        self.system = SimulatedSystemd(self.directory)
        self.system._unit_namespace = mock.Mock()
        self.writer = boot.RelayBoot(self.directory, self.state, self.system)
        self.writer._observe_boot = mock.Mock()
        self.approved = units.plan(boot_templates(), LAUNCHER, 9445, boot=True)
        self.body = encoded(self.approved)
        self.verify, self.verify_inputs = mock.Mock(), mock.Mock()
        self.confirm = mock.Mock(return_value=POLICY)
        owner = mock.patch.object(recovery_sessions, '_OWNER_UID', os.getuid())
        owner.start()
        self.addCleanup(owner.stop)
        self.fallback = self.directory / 'orbis-sentinel-recovery-https.socket'
        self.fallback.write_bytes(b'unchanged HTTPS')
        result = self.writer.apply(self.body, BINDING, self.confirm, self.verify, self.verify_inputs)
        self.assertEqual(result['phase'], 'relay-socket-active')
        self.system.events.clear()
        self.confirm.reset_mock()
        self.unit = self.directory / units.BOOT
        self.link = self.directory / units.BOOT_WANTS / units.BOOT

    def enable(self):
        return self.writer.enable(self.body, BINDING, self.confirm, self.verify, self.verify_inputs)

    def boot(self):
        return self.writer.revalidate(self.body, BINDING, self.confirm, self.verify, self.verify_inputs)

    def test_only_boot_service_gets_one_persistent_link_and_exact_replay(self):
        self.assertFalse(self.link.exists())
        result = self.enable()
        self.assertEqual(result['phase'], 'relay-boot-enabled')
        self.assertTrue(result['persistent'])
        self.assertEqual(self.unit.read_text(), self.approved['boot']['unit'])
        self.assertEqual(self.link.readlink(), Path('../' + units.BOOT))
        self.assertEqual(set(self.link.parent.iterdir()), {self.link})
        self.assertEqual(self.system.events, ['reload', 'reload'])
        identity = self.unit.stat()
        self.assertEqual(self.enable(), result)
        self.assertTrue(os.path.samestat(identity, self.unit.stat()))
        self.assertEqual(self.system.events, ['reload', 'reload'])
        self.assertEqual(self.fallback.read_bytes(), b'unchanged HTTPS')

    def test_new_boot_uses_fresh_rechecks_and_owns_only_already_installed_units(self):
        self.enable()
        self.system.events.clear()
        self.system.active = 'inactive'
        self.confirm.reset_mock()
        with mock.patch.object(boot, '_new_file') as writer, mock.patch.object(boot.os, 'link') as link:
            self.assertEqual(self.boot()['phase'], 'relay-boot-active')
            writer.assert_not_called()
            link.assert_not_called()
        self.assertEqual(self.confirm.call_count, 2)
        self.assertEqual(self.system.events, ['start'])
        self.assertEqual(self.fallback.read_bytes(), b'unchanged HTTPS')

    def test_renewal_schedule_installs_exact_bundle_and_preserves_foreign_units(self):
        members = {name: (SOURCE / 'packaging/systemd' / name).read_bytes() for name in units.RENEWAL_UNITS}
        package = {'renewalTemplates': members, 'launcher': LAUNCHER}
        timer = self.directory / units.RENEWAL_TIMER
        timer.write_bytes(b'foreign timer')
        with mock.patch.object(boot, '_command') as command, self.assertRaises(ValueError):
            self.writer.schedule_renewal(package, self.verify)
        command.assert_not_called()
        self.assertEqual(timer.read_bytes(), b'foreign timer')
        self.assertFalse((self.directory / units.RENEWAL_SERVICE).exists())
        timer.unlink()

        def observed(name, fields):
            if 'ActiveState' in fields:
                self.assertEqual(name, units.RENEWAL_TIMER)
                return {'ActiveState': 'active', 'UnitFileState': 'enabled'}
            return {'LoadState': 'loaded', 'Names': name, 'FragmentPath': str(self.directory/name),
                    'DropInPaths': '', 'NeedDaemonReload': 'no', 'Transient': 'no'}

        with (mock.patch.object(boot.EdgeSystem, '_show', side_effect=observed),
              mock.patch.object(boot, '_command') as command):
            self.writer.schedule_renewal(package, self.verify)
            identity = timer.stat()
            self.writer.schedule_renewal(package, self.verify)
        self.assertEqual(command.call_args_list, [
            mock.call(boot.SYSTEMCTL, 'enable', '--now', units.RENEWAL_TIMER),
            mock.call(boot.SYSTEMCTL, 'enable', '--now', units.RENEWAL_TIMER),
        ])
        self.assertEqual(self.system.events, ['reload', 'reload'])
        self.assertTrue(os.path.samestat(identity, timer.stat()))
        for name, body in members.items():
            if name == units.RENEWAL_SERVICE:
                body = body.replace(b'ExecStart=/usr/bin/false', (
                    f'ExecStart=/usr/bin/python3 -I -B {LAUNCHER} --renew-tailscale-recovery-https').encode('ascii'))
            self.assertEqual((self.directory/name).read_bytes(), body)
        self.assertEqual(self.fallback.read_bytes(), b'unchanged HTTPS')

    def test_maintenance_timer_keeps_provider_units_and_writes_only_the_signed_pair(self):
        members = {name:(SOURCE/'packaging/systemd'/name).read_bytes() for name in units.MAINTENANCE_UNITS}
        package = {'maintenanceTemplates':members,'launcher':LAUNCHER}
        legacy = self.directory/units.RENEWAL_TIMER
        legacy.write_bytes(b'existing provider timer')
        timer = self.directory/units.MAINTENANCE_TIMER
        service = self.directory/units.MAINTENANCE_SERVICE
        timer.write_bytes(b'foreign maintenance timer')
        with mock.patch.object(boot,'_command') as command,self.assertRaises(ValueError):
            self.writer.schedule_maintenance(package,self.verify)
        command.assert_not_called()
        self.assertFalse(service.exists())
        timer.unlink()

        def observed(name,fields):
            if 'ActiveState' in fields:
                self.assertEqual(name,units.MAINTENANCE_TIMER)
                return {'ActiveState':'active','UnitFileState':'enabled'}
            return {'LoadState':'loaded','Names':name,'FragmentPath':str(self.directory/name),
                    'DropInPaths':'','NeedDaemonReload':'no','Transient':'no'}

        with (mock.patch.object(boot.EdgeSystem,'_show',side_effect=observed),
              mock.patch.object(boot,'_command') as command):
            self.writer.schedule_maintenance(package,self.verify)
        self.assertEqual(legacy.read_bytes(),b'existing provider timer')
        self.assertEqual(timer.read_bytes(),members[units.MAINTENANCE_TIMER])
        body = service.read_text()
        self.assertIn(f'ExecStart=/usr/bin/python3 -I -B {LAUNCHER} --maintain-recovery-certificates\n',body)
        self.assertIn('IPAddressAllow=localhost\n',body)
        self.assertIn('InaccessiblePaths=-/run/docker.sock\n',body)
        self.assertIn('ReadWritePaths=/var/lib/orbis-sentinel/recovery-https /etc/orbis-sentinel/recovery-backend '
                      '/root/.local/state/orbis-sentinel/recovery-backend\n',body)
        self.system._unit_namespace.assert_called_with(installed=True,maintenance=True)
        command.assert_called_once_with(boot.SYSTEMCTL,'enable','--now',units.MAINTENANCE_TIMER)
        self.assertEqual(self.system.events,['reload'])

    def test_provider_timer_handover_replaces_only_the_exact_inactive_service(self):
        members = {name:(SOURCE/'packaging/systemd'/name).read_bytes() for name in units.RENEWAL_UNITS}
        original = {'renewalTemplates':members,'launcher':LAUNCHER}
        selected = {**original,'launcher':'/opt/orbis-sentinel/releases/9.0.0/bin/orbis-sentinel'}
        service = self.directory/units.RENEWAL_SERVICE
        timer = self.directory/units.RENEWAL_TIMER
        old,_ = self.writer._timer_service(original,members[units.RENEWAL_SERVICE],False)
        new,launcher = self.writer._timer_service(selected,members[units.RENEWAL_SERVICE],False)
        timer.write_bytes(members[units.RENEWAL_TIMER])
        timer.chmod(0o644)
        identity = timer.stat()
        inactive = False

        def observed(name,fields):
            if fields == ('ActiveState','MainPID'):
                return {'ActiveState':'inactive' if inactive else 'activating','MainPID':'0' if inactive else '213'}
            if fields == ('ExecStart',):
                path = launcher if service.read_bytes() == new else '/usr/bin/false'
                return {'ExecStart':f'{{ path=/usr/bin/python3 ; argv[]={path} ; ignore_errors=no }}'}
            if 'ActiveState' in fields:
                return {'ActiveState':'active','UnitFileState':'enabled'}
            return {'LoadState':'loaded','Names':name,'FragmentPath':str(self.directory/name),
                    'DropInPaths':'','NeedDaemonReload':'no','Transient':'no'}

        with (mock.patch.object(boot.EdgeSystem,'_show',side_effect=observed),
              mock.patch.object(boot,'_command') as command):
            service.write_bytes(old.replace(b'ProtectHome=yes',b'ProtectHome=no'))
            service.chmod(0o644)
            with self.assertRaises(ValueError):
                self.writer.schedule_renewal(selected,self.verify,predecessor=original)
            service.write_bytes(old)
            with self.assertRaises(ValueError):
                self.writer.schedule_renewal(selected,self.verify,predecessor=original)
            command.assert_not_called()
            self.assertEqual(service.read_bytes(),old)
            inactive = True
            self.writer.schedule_renewal(selected,self.verify,predecessor=original)
            self.writer.schedule_renewal(selected,self.verify,predecessor=original)
        self.assertEqual(service.read_bytes(),new)
        self.assertEqual(timer.read_bytes(),members[units.RENEWAL_TIMER])
        self.assertTrue(os.path.samestat(identity,timer.stat()))

    def test_boot_policy_denial_keeps_units_and_prevents_start_until_retry(self):
        self.enable()
        self.system.events.clear()
        self.system.active = 'inactive'
        self.confirm.side_effect = OSError('fixture policy unreachable after reboot')
        result = self.boot()
        self.assertEqual(result['phase'], 'relay-boot-inactive')
        self.assertTrue(result['persistent'])
        self.assertEqual(self.system.events, [])
        self.assertTrue(self.link.is_symlink())
        self.assertTrue((self.directory / units.SOCKET).is_file())
        self.confirm.side_effect = None
        self.assertEqual(self.boot()['phase'], 'relay-boot-active')
        self.assertEqual(self.system.events, ['start'])

    def test_changed_policy_after_start_stops_owned_relay_and_preserves_boot_enrollment(self):
        self.enable()
        self.system.events.clear()
        self.system.active = 'inactive'
        self.confirm.side_effect = [POLICY, 'b' * 64]
        self.assertEqual(self.boot()['reason'], 'current-boot-verification-failed')
        self.assertEqual(self.system.events, ['start', 'stop'])
        self.assertEqual(self.fallback.read_bytes(), b'unchanged HTTPS')
        self.assertTrue(self.link.is_symlink())
        self.assertTrue((self.directory / units.SOCKET).is_file())

    def test_boot_with_deleted_relay_unit_never_reinstalls_or_opens_policy(self):
        self.enable()
        self.system.events.clear()
        self.confirm.reset_mock()
        (self.directory / units.SOCKET).unlink()
        with self.assertRaises(ValueError):
            self.boot()
        self.assertFalse((self.directory / units.SOCKET).exists())
        self.assertEqual(self.system.events, [])
        self.confirm.assert_not_called()

    def test_foreign_same_target_wants_link_is_preserved(self):
        self.link.parent.mkdir()
        self.link.symlink_to('../' + units.BOOT)
        before = self.link.lstat()
        with self.assertRaises(ValueError):
            self.enable()
        self.assertTrue(os.path.samestat(before, self.link.lstat()))
        self.assertFalse(self.unit.exists())
        self.assertEqual(self.system.events, [])

    def test_enable_rolls_back_boot_links_on_postcheck_without_touching_relay(self):
        self.confirm.side_effect = [POLICY, 'b' * 64]
        self.assertEqual(self.enable()['reason'], 'boot-enable-rolled-back')
        self.assertFalse(self.unit.exists())
        self.assertFalse(self.link.is_symlink())
        self.assertTrue((self.directory / units.SOCKET).exists())
        self.assertEqual(self.system.active, 'active')
        self.assertEqual(self.fallback.read_bytes(), b'unchanged HTTPS')

    def test_file_creation_interruption_replays_exact_boot_ownership(self):
        link = os.link

        def interrupt(*args, **kwargs):
            link(*args, **kwargs)
            raise SystemExit('fixture lost reply after first persistent file')

        with mock.patch.object(boot.os, 'link', side_effect=interrupt), self.assertRaises(SystemExit):
            self.enable()
        identity = self.unit.stat()
        self.assertFalse(self.link.is_symlink())
        self.assertEqual(self.enable()['phase'], 'relay-boot-enabled')
        self.assertTrue(os.path.samestat(identity, self.unit.stat()))


class BootContractTests(TestCase):
    def test_boot_approval_is_optional_and_does_not_change_nonboot_plan_bytes(self):
        self.assertEqual(units.plan(boot_templates(), LAUNCHER, 9445), units.plan(templates(), LAUNCHER, 9445))
        with self.assertRaises(ValueError):
            units.plan(templates(), LAUNCHER, 9445, boot=True)
        plan = units.plan(boot_templates(), LAUNCHER, 9445, boot=True)
        self.assertEqual(set(plan['files']), set(units.NAMES))
        self.assertIn(' --revalidate-recovery-tailscale-boot\n', plan['boot']['unit'])
        self.assertNotIn('[Install]', plan['boot']['unit'])

    def test_no_previous_boot_approval_has_sanitized_optional_result(self):
        confirm = mock.Mock()
        verify = mock.Mock()
        edge = SimpleNamespace(request={})
        scope = nullcontext(({}, edge, None, confirm, verify))
        with mock.patch.object(boot, 'held_policy_scope', return_value=scope):
            self.assertEqual(boot.run('enable', verify_package=verify), {
                'schema': boot.RESULT, 'phase': 'relay-boot-not-requested', 'persistent': False,
            })
            with self.assertRaises(ValueError):
                boot.run('revalidate', verify_package=verify)
        confirm.assert_not_called()

    def test_persistent_native_route_reports_renewal_schedule_retry(self):
        plan_templates = boot_templates()
        package = {'relayTemplates': plan_templates, 'launcher': LAUNCHER, 'renewalTemplates': {}}
        plan = units.plan(plan_templates, LAUNCHER, 9445, boot=True)
        edge = SimpleNamespace(request={'boot': True, 'nativeCertificate': True}, relay_plan=encoded(plan),
                               package=package, verify=mock.Mock())
        config = {'relayPort': 9445, 'installationId': BINDING['installationId'],
                  'edge': {'receiptSha256': BINDING['edgeReceiptSha256']}}
        verify, confirm = mock.Mock(), mock.Mock()
        with (mock.patch.object(boot, 'held_policy_scope', return_value=nullcontext(
                (config, edge, BINDING['verificationSha256'], confirm, verify))),
              mock.patch.object(boot, 'RelayBoot') as installer):
            active = installer.return_value
            active.enable.side_effect = lambda *_: {'phase': 'relay-boot-enabled', 'persistent': True}
            active.schedule_renewal.side_effect = [OSError('fixture systemd is temporarily unavailable'), None]
            self.assertIs(boot.run('enable', verify_package=verify)['renewalEnabled'], False)
            self.assertIs(boot.run('enable', verify_package=verify)['renewalEnabled'], True)
            active.schedule_renewal.assert_called_with(package, edge.verify)

    def test_effective_boot_service_rejects_changed_capability_command_or_enablement(self):
        directory = Path('/etc/systemd/system')
        system = mock.Mock()
        writer = boot.RelayBoot(directory=directory, system=system)
        plan = units.plan(boot_templates(), LAUNCHER, 9445, boot=True)
        command = f'/usr/bin/python3 -I {LAUNCHER} --revalidate-recovery-tailscale-boot'
        facts = {
            'LoadState': 'loaded', 'FragmentPath': str(directory / units.BOOT), 'DropInPaths': '', 'Names': units.BOOT,
            'ActiveState': 'activating', 'NeedDaemonReload': 'no', 'UnitFileState': 'enabled', 'User': 'root',
            'Group': 'root', 'Type': 'oneshot', 'NoNewPrivileges': 'yes', 'CapabilityBoundingSet': 'cap_sys_ptrace',
            'ExecStart': (
                '{ path=/usr/bin/python3 ; argv[]=' + command + ' ; ignore_errors=no'
                ' ; start_time=[Wed 2026-12-02 08:00:00 UTC] ; stop_time=[n/a] ; pid=123 ; code=(null) ; status=0/0 }'
            ),
        }
        with mock.patch.object(boot.EdgeSystem, '_show', return_value=facts.copy()):
            writer._observe_boot(plan, enabled=True)
        system._unit_namespace.assert_called_once_with(installed=True, boot=True)
        for change in ({'DropInPaths': 'override.conf'}, {'UnitFileState': 'enabled-runtime'},
                       {'CapabilityBoundingSet': 'cap_sys_ptrace cap_setuid'}, {'ExecStart': facts['ExecStart'] + ' {}'}):
            with (self.subTest(change=change), mock.patch.object(boot.EdgeSystem, '_show', return_value={**facts, **change}),
                  self.assertRaises(ValueError)):
                writer._observe_boot(plan, enabled=True)

    def test_cli_uses_only_attested_boot_writer_with_no_argument(self):
        writer, verify = mock.Mock(), mock.Mock()
        writer.run.return_value = {'schema': boot.RESULT, 'phase': 'relay-boot-not-requested', 'persistent': False}
        with mock.patch.object(runtime, '_held_recovery_writer') as held, redirect_stdout(io.StringIO()) as output:
            held.return_value.__enter__.return_value = writer, verify
            self.assertEqual(runtime.main(['--enable-recovery-tailscale-boot']), 0)
            held.assert_called_once_with('recovery_tailscale_boot')
            writer.run.assert_called_once_with('enable', verify_package=verify)
            self.assertEqual(decode(output.getvalue())['phase'], 'relay-boot-not-requested')
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            runtime.main(['--revalidate-recovery-tailscale-boot', '--https-review-sha256', POLICY])
