"""Apply only the approved static Sentinel Tailscale relay unit pair."""

from contextlib import closing
import fcntl
from http.client import HTTPException
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess

from . import host_source_publication as publication, recovery_sessions
from . import recovery_tailscale_units as units
from .bootstrap_source import PrivateDirectory, digest, encoded, fail, hash_value
from .recovery_https_install import SYSTEMCTL, UNIT_ROOT, EdgeSystem, _command
from .recovery_listener_install import _canonical, _make_protected_directory, _new_file
from .recovery_tailscale import held_policy_scope
from .recovery_worker_provision import _read
from .writer_journal import mount_id, seal


STATE = publication.STATE / 'recovery-tailscale-relay'
INTENT = 'orbis.sentinel-recovery-tailscale-relay-intent.v1'
RESULT = 'orbis.sentinel-recovery-tailscale-relay-result.v1'
INTENT_FILE = 'intent.json'
PENDING_INTENT = '.' + INTENT_FILE + '.pending'
STAGE_NAME = re.compile(r'\.orbis-recovery-relay-[a-f0-9]{32}\Z')
UNIT_PATH = re.compile(r'/[A-Za-z0-9_./-]+\Z')
TEST_INSTANCE = units.SERVICE.replace('@.', '@orbis-relay-verification.')
IDENTITY = ('LoadState', 'ActiveState', 'FragmentPath', 'DropInPaths')
ERRORS = (OSError, ValueError, RuntimeError, KeyError, TypeError, EOFError, HTTPException,
          subprocess.SubprocessError, KeyboardInterrupt)


def _blocked(reason):
    return {'schema': RESULT, 'phase': 'relay-inactive', 'reason': reason, 'persistent': False}


class RelaySystem:
    """Use the fixed unit names. Never enable the static socket at boot."""

    def __init__(self, directory=UNIT_ROOT):
        self.directory = directory

    def _unit_namespace(self, *, installed, boot=False, renewal=False, maintenance=False):
        raw = _command(SYSTEMCTL, 'show', '--no-pager', '--property=UnitPath', '--value').decode('ascii')
        paths = raw.split()
        if (not 0 < len(paths) <= 32 or any(not UNIT_PATH.fullmatch(path) or '..' in Path(path).parts
                                            for path in paths)
                or str(self.directory) not in paths):
            fail()
        stem = units.SERVICE.split('@')[0] + '@'
        names = (units.MAINTENANCE_UNITS if maintenance else units.RENEWAL_UNITS if renewal
                 else (units.BOOT,) if boot else units.NAMES)
        for directory in {Path(path).resolve() for path in paths}:
            try:
                children = os.scandir(directory)
            except FileNotFoundError:
                continue
            with children:
                for index, entry in enumerate(children):
                    name = entry.name
                    if index >= 8192:
                        fail()
                    if boot or renewal or maintenance:
                        selected = name in names or name.endswith('.d') and name[:-2] in names
                    else:
                        selected = (name in names or name == units.SOCKET + '.d'
                                    or name.startswith(stem) and name.endswith(('.service', '.service.d')))
                    if selected and not (installed and directory == self.directory and name in names):
                        fail()

    def check_vacant(self, plan):
        self._unit_namespace(installed=False)
        for name in (units.SOCKET, TEST_INSTANCE):
            if EdgeSystem._show(name, IDENTITY) != {
                    'LoadState': 'not-found', 'ActiveState': 'inactive', 'FragmentPath': '', 'DropInPaths': ''}:
                fail()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
            reservation.bind(('127.0.0.1', int(plan['listen'].split(':')[1])))

    def state(self):
        facts = EdgeSystem._show(units.SOCKET, ('ActiveState', 'FragmentPath', 'DropInPaths'))
        if facts['ActiveState'] not in ('inactive', 'failed', 'active'):
            fail()
        return facts

    def observe(self, plan):
        self._unit_namespace(installed=True)
        socket_fields = (*IDENTITY, 'NeedDaemonReload', 'Names', 'UnitFileState', 'Listen', 'Accept',
                         'FileDescriptorName', 'MaxConnections')
        service_fields = (*IDENTITY, 'NeedDaemonReload', 'Names', 'ExecStart', 'User', 'Group',
                          'NoNewPrivileges', 'CapabilityBoundingSet')
        listener = EdgeSystem._show(units.SOCKET, socket_fields)
        active = listener['ActiveState']
        if active not in ('inactive', 'failed', 'active') or listener != {
                'LoadState': 'loaded', 'ActiveState': active, 'FragmentPath': str(self.directory / units.SOCKET),
                'DropInPaths': '', 'NeedDaemonReload': 'no', 'Names': units.SOCKET, 'UnitFileState': 'static',
                'Listen': f'{plan["listen"]} (Stream)', 'Accept': 'yes',
                'FileDescriptorName': units.RELAY_FD_NAME, 'MaxConnections': '8'}:
            fail()
        service = EdgeSystem._show(TEST_INSTANCE, service_fields)
        command = units._strict_profile(plan['files'][units.SERVICE].encode('ascii'))[1]['Service']['ExecStart']
        recorded = re.fullmatch(
            re.escape('{ path=/usr/bin/python3 ; argv[]=' + command + ' ; ignore_errors=no')
            + r'(?: ; start_time=\[n/a\] ; stop_time=\[n/a\] ; pid=0 ; code=\(null\) ; status=0/0)? \}',
            service.pop('ExecStart'))
        capability = service.pop('CapabilityBoundingSet').lower()
        if not recorded or capability != 'cap_sys_ptrace' or service != {
                'LoadState': 'loaded', 'ActiveState': 'inactive', 'FragmentPath': str(self.directory / units.SERVICE),
                'DropInPaths': '', 'NeedDaemonReload': 'no', 'Names': TEST_INSTANCE, 'User': 'root', 'Group': 'root',
                'NoNewPrivileges': 'yes'}:
            fail()
        return active

    @staticmethod
    def reload():
        _command(SYSTEMCTL, 'daemon-reload')

    @staticmethod
    def start():
        _command(SYSTEMCTL, 'start', units.SOCKET)

    @staticmethod
    def stop():
        _command(SYSTEMCTL, 'stop', units.SOCKET)


def _artifact(parent, name, expected, mounted):
    """Compare an exact file, allowing its one controlled publication hardlink."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != recovery_sessions._OWNER_UID
                or info.st_nlink not in (1, 2) or stat.S_IMODE(info.st_mode) != 0o644
                or info.st_size != len(expected) or mount_id(fd) != mounted):
            fail()
        if (stream.read(len(expected) + 1) != expected or seal(os.fstat(fd)) != seal(info)
                or seal(os.stat(name, dir_fd=parent, follow_symlinks=False)) != seal(info)):
            fail()
        return info


class RelayInstall:
    def __init__(self, directory=UNIT_ROOT, state=STATE, system=None):
        self.directory, self.state = directory, state
        self.system = RelaySystem(directory) if system is None else system

    def _unclaimed(self, parent):
        for name in (*units.NAMES, TEST_INSTANCE):
            if publication._exists(parent, name) or publication._exists(parent, name + '.d'):
                fail()

    def _current(self, parent, stage, plan, mounted):
        current = {}
        stage.verify()
        for name in units.NAMES:
            body = plan['files'][name].encode('ascii')
            prepared = _artifact(stage.fd, name, body, mounted)
            actual = _artifact(parent, name, body, mounted)
            if actual is not None and (prepared is None or not os.path.samestat(prepared, actual)
                                       or prepared.st_nlink != 2 or actual.st_nlink != 2):
                fail()
            if actual is None and prepared is not None and prepared.st_nlink != 1:
                fail()
            current[name] = actual is not None
        return current

    def _publish(self, parent, stage, plan, mounted, verify):
        expected_names = {*units.NAMES, *('.' + name + '.pending' for name in units.NAMES)}
        if 'boot' in plan:
            expected_names.add(units.BOOT_STAGE)
        if set(os.listdir(stage.fd)) - expected_names:
            fail()
        # Put the template in place before exposing the socket unit to systemd.
        for name in (units.SERVICE, units.SOCKET):
            current = self._current(parent, stage, plan, mounted)
            if current[name]:
                if publication._exists(stage.fd, '.' + name + '.pending'):
                    fail()
                continue
            verify()
            _new_file(stage.path / name, plan['files'][name].encode('ascii'), 0o644)
            # link() fails without replacing a foreign file, even after the check.
            os.link(name, name, src_dir_fd=stage.fd, dst_dir_fd=parent, follow_symlinks=False)
            os.fsync(parent)
            if not self._current(parent, stage, plan, mounted)[name]:
                fail()

    def _rollback(self, parent, stage, plan, mounted, verify):
        current = self._current(parent, stage, plan, mounted)
        if not any(current.values()):
            return
        state = self.system.state()
        if state['ActiveState'] != 'inactive':
            if (not current[units.SOCKET] or state['FragmentPath'] != str(self.directory / units.SOCKET)
                    or state['DropInPaths'] or self.system.observe(plan) != state['ActiveState']):
                fail()
            verify()
            try:
                self.system.stop()
            except (OSError, ValueError, subprocess.SubprocessError):
                if self.system.state()['ActiveState'] != 'inactive':
                    raise
            if self.system.state()['ActiveState'] != 'inactive':
                fail()
        for name in (units.SOCKET, units.SERVICE):
            if self._current(parent, stage, plan, mounted)[name]:
                verify()
                os.unlink(name, dir_fd=parent)
                os.fsync(parent)
        self.system.reload()

    def apply(self, plan_body, binding, confirm, verify, verify_inputs):
        plan = _canonical(plan_body)
        if (plan.get('schema') != units.SCHEMA or set(binding) != {
                'installationId', 'edgeReceiptSha256', 'verificationSha256'}
                or any(not hash_value(value) for value in binding.values())):
            fail()
        key = {'schema': INTENT, **binding, 'planSha256': digest(plan_body)}
        _make_protected_directory(self.state, private=True)
        with (PrivateDirectory(self.state) as state,
              closing(publication._Pins()) as pins):
            fcntl.flock(state.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            parent = pins.directory(self.directory)
            mounted = mount_id(parent)
            stored = _read(state, INTENT_FILE, optional=True)
            pending = _read(state, PENDING_INTENT, optional=True)
            if stored is not None and pending is not None:
                fail()
            saved = stored if stored is not None else pending
            intent = (_canonical(saved) if saved is not None
                      else {**key, 'stage': '.orbis-recovery-relay-' + secrets.token_hex(16)})
            if (type(intent.get('stage')) is not str or not STAGE_NAME.fullmatch(intent['stage'])
                    or intent != {**key, 'stage': intent['stage']}):
                fail()
            if stored is None:
                self._unclaimed(parent)
                if publication._exists(parent, intent['stage']):
                    fail()
                self.system.check_vacant(plan)
                try:
                    policy = confirm()
                except ERRORS:
                    return _blocked('policy-or-companion-unverified')
                if not hash_value(policy):
                    fail()
                verify()
                verify_inputs()
                _new_file(state.path / INTENT_FILE, encoded(intent), 0o600)
            else:
                policy = None
            stage_name = intent['stage']
            if not publication._exists(parent, stage_name):
                self._unclaimed(parent)
                verify()
                os.mkdir(stage_name, 0o700, dir_fd=parent)
                os.fsync(parent)

            def held():
                verify()
                state.verify()
                pins.verify()
                if _read(state, INTENT_FILE) != encoded(intent):
                    fail()

            with PrivateDirectory(self.directory / stage_name) as stage:
                if mount_id(stage.fd) != mounted:
                    fail()
                original = self._current(parent, stage, plan, mounted)
                try:
                    policy = policy if policy is not None else confirm()
                    if not hash_value(policy):
                        fail()
                except ERRORS:
                    self._rollback(parent, stage, plan, mounted, held)
                    return _blocked('policy-or-companion-unverified')

                try:
                    held()
                    verify_inputs()
                    self._publish(parent, stage, plan, mounted, held)
                    # A prior attempt may have stopped after publishing its last link.
                    if not all(original.values()) or self.system.state()['ActiveState'] != 'active':
                        self.system.reload()
                    current = self.system.observe(plan)
                    if not all(self._current(parent, stage, plan, mounted).values()):
                        fail()
                    held()
                    verify_inputs()
                    if current != 'active':
                        try:
                            self.system.start()
                        except (OSError, ValueError, subprocess.SubprocessError):
                            # Resolve a lost reply with the same unit ownership and effective state.
                            if self.system.observe(plan) != 'active':
                                raise
                    if self.system.observe(plan) != 'active':
                        fail()
                    confirmed = confirm()
                    if confirmed != policy or self.system.observe(plan) != 'active':
                        fail()
                    if not all(self._current(parent, stage, plan, mounted).values()):
                        fail()
                    held()
                    verify_inputs()
                except ERRORS:
                    self._rollback(parent, stage, plan, mounted, held)
                    return _blocked('route-apply-rolled-back')
                return {'schema': RESULT, 'phase': 'relay-socket-active', 'persistent': False,
                        'planSha256': digest(plan_body), 'policySha256': policy,
                        'edgeReceiptSha256': binding['edgeReceiptSha256']}


def run(*, verify_package):
    with held_policy_scope(units.INPUTS, verify_package, gated=True) as (
            config, edge, profile_sha, confirm, verify_inputs):
        expected = units.plan(edge.package.get('relayTemplates'), edge.package['launcher'], config['relayPort'],
                              boot=edge.request.get('boot', False))
        if edge.relay_plan != encoded(expected):
            fail()
        binding = {
            'installationId': config['installationId'], 'edgeReceiptSha256': config['edge']['receiptSha256'],
            'verificationSha256': profile_sha,
        }
        return RelayInstall().apply(edge.relay_plan, binding, confirm, edge.verify, verify_inputs)
