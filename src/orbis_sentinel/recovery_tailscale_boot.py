"""Persist a reviewed boot service which can only revalidate owned relay units."""

from contextlib import closing, contextmanager
import fcntl
import os
import re
import stat
import subprocess

from . import host_source_publication as publication, recovery_sessions
from . import recovery_tailscale_units as units
from .bootstrap_source import PrivateDirectory, digest, encoded, fail, hash_value
from .recovery_https_install import EdgeSystem, SYSTEMCTL, _command, _replace_layout_file
from .recovery_listener_install import _canonical, _make_protected_directory, _new_file, _read_fixed
from .recovery_tailscale import held_policy_scope
from .recovery_tailscale_install import ERRORS, IDENTITY, INTENT, INTENT_FILE, PENDING_INTENT, STAGE_NAME, RelayInstall, _artifact
from .recovery_worker_provision import _read, _subdirectory
from .writer_journal import mount_id


RESULT = 'orbis.sentinel-recovery-tailscale-boot-result.v1'
LINK_STAGE = 'boot-link'
LINK_TARGET = '../' + units.BOOT


def _result(phase, persistent, **facts):
    return {'schema': RESULT, 'phase': phase, 'persistent': persistent, **facts}


def _link_info(parent, name):
    try:
        result = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if (not stat.S_ISLNK(result.st_mode) or result.st_uid != recovery_sessions._OWNER_UID
            or result.st_nlink not in (1, 2) or os.readlink(name, dir_fd=parent) != LINK_TARGET
            or not os.path.samestat(result, os.stat(name, dir_fd=parent, follow_symlinks=False))):
        fail()
    return result


def _owned(staged, installed):
    if installed is None:
        if staged is not None and staged.st_nlink != 1:
            fail()
        return False
    if (staged is None or staged.st_nlink != 2 or installed.st_nlink != 2
            or not os.path.samestat(staged, installed)):
        fail()
    return True


class RelayBoot(RelayInstall):
    def schedule_renewal(self, package, verify, *, predecessor=None):
        return self._schedule_timer(package,verify,maintenance=False,predecessor=predecessor)

    def schedule_maintenance(self, package, verify, *, predecessor=None):
        return self._schedule_timer(package,verify,maintenance=True,predecessor=predecessor)

    @staticmethod
    def _timer_service(package,service,maintenance):
        launcher = package['launcher']
        placeholder = b'\nExecStart=/usr/bin/false\n'
        if not units.LAUNCHER.fullmatch(launcher) or service.count(placeholder) != 1:
            fail()
        action = '--maintain-recovery-certificates' if maintenance else '--renew-tailscale-recovery-https'
        command = f'/usr/bin/python3 -I -B {launcher} {action}'
        return service.replace(placeholder,f'\nExecStart={command}\n'.encode('ascii')),command

    def _schedule_timer(self, package, verify, *, maintenance, predecessor):
        members = units.MAINTENANCE_UNITS if maintenance else units.RENEWAL_UNITS
        service_name,timer = members
        kind = 'maintenanceTemplates' if maintenance else 'renewalTemplates'
        templates = package.get(kind)
        if set(templates or {}) != set(members):
            fail()
        service,command = self._timer_service(package,templates[service_name],maintenance)
        compiled = {**templates,service_name:service}
        prior = None
        if predecessor is not None and predecessor.get(kind) == templates:
            previous = predecessor[kind]
            # A coupled change to scheduling or sandbox policy requires its
            # own migration. Here only the admitted executable may change.
            prior,_ = self._timer_service(predecessor,previous[service_name],maintenance)
        namespace = {'maintenance':True} if maintenance else {'renewal':True}
        with PrivateDirectory(self.state) as state:
            fcntl.flock(state.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.system._unit_namespace(installed=True,**namespace)
            replace = False
            with closing(publication._Pins()) as pins:
                for name, body in compiled.items():
                    retained = _read_fixed(pins, self.directory / name, 0o644, optional=True)
                    pending = _read_fixed(pins, self.directory / ('.'+name+'.pending'), 0o644, optional=True)
                    if name == service_name and prior is not None and prior != body and retained == prior:
                        if pending is not None:
                            fail()
                        replace = True
                    elif (retained is not None and (retained != body or pending is not None)
                            or pending is not None and pending != body):
                        fail()
                verify()
                state.verify()
                pins.verify()
            for name, body in compiled.items():
                if name != service_name or not replace:
                    _new_file(self.directory / name, body, 0o644)
                    continue

                def authorize():
                    verify()
                    state.verify()
                    existing = EdgeSystem._show(service_name,('ActiveState','MainPID'))
                    if existing['ActiveState'] not in ('inactive','failed') or existing['MainPID'] != '0':
                        fail()

                authorize()
                staged = self.directory/('.'+name+'-runtime-'+digest(body))
                _new_file(staged,body,0o644)
                _replace_layout_file(staged,self.directory/name,0o644,body,prior,authorize)
            self.system.reload()
            effective = command if predecessor is not None else None
            self._observe_timer(members,command=effective)
            _command(SYSTEMCTL,'enable','--now',timer)
            self._observe_timer(members,active=True,command=effective)
            self.system._unit_namespace(installed=True,**namespace)
            with closing(publication._Pins()) as pins:
                for name, body in compiled.items():
                    if _read_fixed(pins, self.directory / name, 0o644) != body:
                        fail()
                pins.verify()
            state.verify()
            verify()

    def _observe_timer(self, members, *, active=False, command=None):
        fields = ('LoadState', 'Names', 'FragmentPath', 'DropInPaths', 'NeedDaemonReload', 'Transient')
        for name in members:
            if EdgeSystem._show(name, fields) != {
                    'LoadState': 'loaded', 'Names': name, 'FragmentPath': str(self.directory/name),
                    'DropInPaths': '', 'NeedDaemonReload': 'no', 'Transient': 'no'}:
                fail()
        if active and EdgeSystem._show(members[1],('ActiveState','UnitFileState')) != {
                'ActiveState': 'active', 'UnitFileState': 'enabled'}:
            fail()
        if command is not None:
            report = EdgeSystem._show(members[0],('ExecStart',))['ExecStart']
            if not re.fullmatch(re.escape('{ path=/usr/bin/python3 ; argv[]='+command+' ; ignore_errors=no')
                    + r'(?: ; start_time=\[[^;{}\r\n]*\] ; stop_time=\[[^;{}\r\n]*\] ; pid=[0-9]+'
                    + r' ; code=[^;{}\r\n]+ ; status=[^;{}\r\n]+)? \}',report):
                fail()

    @contextmanager
    def _held_relay(self, plan_body, binding, verify):
        plan = _canonical(plan_body)
        key = {'schema': INTENT, **binding, 'planSha256': digest(plan_body)}
        if (plan.get('schema') != units.SCHEMA or set(plan.get('boot', {})) != {'unit', 'wants'}
                or plan['boot']['wants'] != f'{units.BOOT_WANTS}/{units.BOOT}'):
            fail()
        with PrivateDirectory(self.state) as state, closing(publication._Pins()) as pins:
            fcntl.flock(state.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if _read(state, PENDING_INTENT, optional=True) is not None:
                fail()
            retained = _read(state, INTENT_FILE)
            intent = _canonical(retained)
            if (type(intent.get('stage')) is not str or not STAGE_NAME.fullmatch(intent['stage'])
                    or intent != {**key, 'stage': intent['stage']}):
                fail()
            parent = pins.directory(self.directory)
            mounted = mount_id(parent)
            with PrivateDirectory(self.directory / intent['stage']) as stage:
                if mount_id(stage.fd) != mounted:
                    fail()

                def held():
                    verify()
                    state.verify()
                    pins.verify()
                    if (_read(state, INTENT_FILE) != retained or _read(state, PENDING_INTENT, optional=True) is not None
                            or not all(self._current(parent, stage, plan, mounted).values())):
                        fail()

                held()
                yield plan, parent, stage, mounted, pins, held

    @staticmethod
    def _installed(parent, stage, wants, unit, mounted):
        return (
            _owned(_artifact(stage.fd, units.BOOT, unit, mounted), _artifact(parent, units.BOOT, unit, mounted)),
            _owned(_link_info(stage.fd, LINK_STAGE), _link_info(wants, units.BOOT)),
        )

    def _observe_boot(self, plan, *, enabled):
        self.system._unit_namespace(installed=True, boot=True)
        fields = (*IDENTITY, 'NeedDaemonReload', 'Names', 'UnitFileState', 'User', 'Group', 'Type',
                  'NoNewPrivileges', 'CapabilityBoundingSet', 'ExecStart')
        facts = EdgeSystem._show(units.BOOT, fields)
        command = units._strict_profile(plan['boot']['unit'].encode('ascii'))[1]['Service']['ExecStart']
        observed = re.fullmatch(
            re.escape('{ path=/usr/bin/python3 ; argv[]=' + command + ' ; ignore_errors=no')
            + r'(?: ; start_time=\[[^\[\];\r\n]{1,80}\] ; stop_time=\[[^\[\];\r\n]{1,80}\]'
              r' ; pid=[0-9]{1,10} ; code=[^;{}\r\n]{1,30} ; status=[0-9/]{1,20})? \}',
            facts.pop('ExecStart'))
        active = facts.pop('ActiveState')
        capabilities = facts.pop('CapabilityBoundingSet').lower()
        if (not observed or capabilities != 'cap_sys_ptrace'
                or active not in ('inactive', 'activating', 'failed') or facts != {
                'LoadState': 'loaded', 'FragmentPath': str(self.directory / units.BOOT), 'DropInPaths': '',
                'NeedDaemonReload': 'no', 'Names': units.BOOT, 'UnitFileState': 'enabled' if enabled else 'static',
                'User': 'root', 'Group': 'root', 'Type': 'oneshot', 'NoNewPrivileges': 'yes'}):
            fail()

    def _rollback_boot(self, parent, stage, wants, unit, mounted, held):
        service, link = self._installed(parent, stage, wants, unit, mounted)
        if link:
            held()
            os.unlink(units.BOOT, dir_fd=wants)
            os.fsync(wants)
        if service:
            held()
            os.unlink(units.BOOT, dir_fd=parent)
            os.fsync(parent)
        if service or link:
            self.system.reload()

    def enable(self, plan_body, binding, confirm, verify, verify_inputs):
        """Publish the boot service only after the existing relay and current policy pass."""
        with self._held_relay(plan_body, binding, verify) as (plan, parent, stage, mounted, pins, held):
            if self.system.observe(plan) != 'active':
                return _result('relay-boot-inactive', False, reason='current-relay-inactive')
            unit = plan['boot']['unit'].encode('ascii')
            stage_exists = publication._exists(stage.fd, units.BOOT_STAGE)
            if not stage_exists:
                self.system._unit_namespace(installed=False, boot=True)
            try:
                policy = confirm()
            except ERRORS:
                # An earlier enable can have committed either of its links before interruption.
                if stage_exists:
                    wants = pins.directory(self.directory / units.BOOT_WANTS)
                    if mount_id(wants) != mounted:
                        fail()
                    with _subdirectory(stage, units.BOOT_STAGE) as prepared:
                        self._rollback_boot(parent, prepared, wants, unit, mounted, held)
                return _result('relay-boot-inactive', False, reason='policy-or-companion-unverified')
            if not hash_value(policy):
                fail()
            held()
            verify_inputs()
            _make_protected_directory(self.directory / units.BOOT_WANTS, private=False)
            wants = pins.directory(self.directory / units.BOOT_WANTS)
            if mount_id(wants) != mounted:
                fail()
            with _subdirectory(stage, units.BOOT_STAGE, create=True) as prepared:
                if set(os.listdir(prepared.fd)) - {units.BOOT, LINK_STAGE, '.' + units.BOOT + '.pending'}:
                    fail()
                try:
                    service, link = self._installed(parent, prepared, wants, unit, mounted)
                    if service and publication._exists(prepared.fd, '.' + units.BOOT + '.pending'):
                        fail()
                    if not service:
                        self.system._unit_namespace(installed=False, boot=True)
                        _new_file(prepared.path / units.BOOT, unit, 0o644)
                        os.link(units.BOOT, units.BOOT, src_dir_fd=prepared.fd, dst_dir_fd=parent, follow_symlinks=False)
                        os.fsync(parent)
                    if not link:
                        # Bind the actual compiled service before publishing the boot dependency.
                        self.system.reload()
                        self._observe_boot(plan, enabled=False)
                        held()
                        verify_inputs()
                        if _link_info(prepared.fd, LINK_STAGE) is None:
                            os.symlink(LINK_TARGET, LINK_STAGE, dir_fd=prepared.fd)
                            os.fsync(prepared.fd)
                        os.link(LINK_STAGE, units.BOOT, src_dir_fd=prepared.fd, dst_dir_fd=wants, follow_symlinks=False)
                        os.fsync(wants)
                        self.system.reload()
                    self._observe_boot(plan, enabled=True)
                    if (confirm() != policy or self.system.observe(plan) != 'active'
                            or not all(self._installed(parent, prepared, wants, unit, mounted))):
                        fail()
                    held()
                    verify_inputs()
                except ERRORS:
                    self._rollback_boot(parent, prepared, wants, unit, mounted, held)
                    return _result('relay-boot-inactive', False, reason='boot-enable-rolled-back')
                return _result('relay-boot-enabled', True, planSha256=digest(plan_body), policySha256=policy,
                               edgeReceiptSha256=binding['edgeReceiptSha256'])

    def revalidate(self, plan_body, binding, confirm, verify, verify_inputs):
        """Start an already owned static socket only after current boot checks."""
        with self._held_relay(plan_body, binding, verify) as (plan, parent, stage, mounted, pins, held):
            wants = pins.directory(self.directory / units.BOOT_WANTS)
            if mount_id(wants) != mounted:
                fail()
            with _subdirectory(stage, units.BOOT_STAGE) as prepared:
                unit = plan['boot']['unit'].encode('ascii')

                def check():
                    held()
                    if not all(self._installed(parent, prepared, wants, unit, mounted)):
                        fail()
                    self._observe_boot(plan, enabled=True)
                    return self.system.observe(plan)

                check()
                try:
                    policy = confirm()
                    if not hash_value(policy):
                        fail()
                    verify_inputs()
                    if check() != 'active':
                        try:
                            self.system.start()
                        except (OSError, ValueError, subprocess.SubprocessError):
                            if check() != 'active':
                                raise
                    if check() != 'active' or confirm() != policy or check() != 'active':
                        fail()
                    verify_inputs()
                except ERRORS:
                    # Keep the approved files for bounded systemd retry. Never re-install from boot.
                    if check() == 'active':
                        try:
                            self.system.stop()
                        except (OSError, ValueError, subprocess.SubprocessError):
                            if check() != 'inactive':
                                raise
                        if check() != 'inactive':
                            fail()
                    return _result('relay-boot-inactive', True, reason='current-boot-verification-failed')
                return _result('relay-boot-active', True, planSha256=digest(plan_body), policySha256=policy,
                               edgeReceiptSha256=binding['edgeReceiptSha256'])


def run(action, *, verify_package):
    if action not in ('enable', 'revalidate'):
        fail()
    with held_policy_scope(units.INPUTS, verify_package, gated=True) as (config, edge, profile_sha, confirm, verify_inputs):
        if edge.request.get('boot') is not True:
            if action == 'enable':
                return _result('relay-boot-not-requested', False)
            fail()
        expected = units.plan(edge.package.get('relayTemplates'), edge.package['launcher'], config['relayPort'], boot=True)
        if edge.relay_plan != encoded(expected):
            fail()
        binding = {
            'installationId': config['installationId'], 'edgeReceiptSha256': config['edge']['receiptSha256'],
            'verificationSha256': profile_sha,
        }
        installer = RelayBoot()
        if action == 'enable':
            result = installer.enable(edge.relay_plan, binding, confirm, edge.verify, verify_inputs)
            if (result['phase'] == 'relay-boot-enabled' and edge.request.get('nativeCertificate')
                    and 'renewalTemplates' in edge.package):
                try:
                    installer.schedule_renewal(edge.package, edge.verify)
                except ERRORS:
                    result['renewalEnabled'] = False
                else:
                    result['renewalEnabled'] = True
            return result
        return installer.revalidate(edge.relay_plan, binding, confirm, edge.verify, verify_inputs)
