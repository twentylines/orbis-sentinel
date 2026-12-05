"""Root installation for the fixed, separately approved companion daemon."""

from contextlib import closing, contextmanager
import ctypes
import fcntl
import os
from pathlib import Path
import re
import secrets
import select
import socket
import stat
import struct
import subprocess
import sys
import time

from . import host_source_publication as publication, recovery_sessions as sessions
from . import recovery_tailscale_companion_plan as companion
from .bootstrap_source import PrivateDirectory, decode
from .recovery_https_install import (
    EdgeSystem, SYSTEMCTL, UNIT_ROOT, _command, _edge_package_binding, _retain_runtime, _retained_runtime,
)
from .recovery_listener_install import _read_fixed
from .writer_journal import directory_seal, mount_id, seal

STATE = Path(companion.STATE)
RUNTIME = Path(companion.RUNTIME)
INTENT = '.orbis-sentinel-tailscale-companion-intent.json'
OBJECTS = '.orbis-sentinel-tailscale-companion-objects.json'
START = '.orbis-sentinel-tailscale-companion-start.json'
RECEIPT = 'ownership.json'
PACKAGE = '.orbis-sentinel-tailscale-companion-package.json'
RESULT = 'orbis.sentinel-tailscale-companion-install.v1'
TOKEN = re.compile(r'[a-f0-9]{32}\Z')
PROFILE_ID = re.compile(r'[a-f0-9]{4}\Z')
PROFILE_STORE_KEYS = {'favorites': b'favorites', 'service-client-prefs': b'service-client-prefs'}
NETMAP_KEYS = {b'self', b'msic', b'dns', b'derpmap', b'ssh', b'filter'}
NETMAP_ITEM = re.compile(rb'(?:peer-[A-Za-z0-9_-]{1,128}|user-(?:0|-?[1-9][0-9]{0,18}))\Z')
ENCODED_STORE_KEY = re.compile(r'(?:[a-f0-9]{2}){1,127}\Z')
UNIT_PATH = re.compile(r'/[A-Za-z0-9_./-]+\Z')
IDENTITY = ('LoadState', 'ActiveState', 'FragmentPath', 'DropInPaths', 'MainPID', 'ControlPID')
PROFILE = (*IDENTITY, 'NeedDaemonReload', 'Names', 'UnitFileState', 'ExecStart', 'Type', 'User', 'Group',
           'Environment', 'PassEnvironment', 'NoNewPrivileges', 'CapabilityBoundingSet')
UNLOADED = {'LoadState': 'not-found', 'ActiveState': 'inactive', 'FragmentPath': '',
            'DropInPaths': '', 'MainPID': '0', 'ControlPID': '0'}


def _canonical(body):
    result = decode(body)
    if companion.encoded(result) != body:
        companion.refuse()
    return result


def _move(parent, source, destination):
    """Atomic no-replace publication on Linux, for both directories and files."""
    library = ctypes.CDLL(None, use_errno=True)
    try:
        rename = library.renameat2
    except AttributeError:
        companion.refuse()
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(parent, os.fsencode(source), parent, os.fsencode(destination), 1):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    os.fsync(parent)


def _put(pins, path, body, mode):
    """Replay an exact pending write, never replace an existing path."""
    current = _read_fixed(pins, path, mode, optional=True)
    pending = path.with_name('.' + path.name + '.pending')
    prepared = _read_fixed(pins, pending, mode, optional=True)
    if current is not None:
        if current != body or prepared is not None:
            companion.refuse()
        pins.verify()
        return
    fd = pins.directory(path.parent)
    if prepared is None:
        pins.verify()
        with os.fdopen(os.open(pending.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                               | os.O_CLOEXEC, mode, dir_fd=fd), 'wb') as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        prepared = _read_fixed(pins, pending, mode)
    if prepared != body:
        companion.refuse()
    pins.verify()
    _move(fd, pending.name, path.name)
    # The new name and the ctime change invalidate the pinned staging name.
    os.close(pins.files.pop(pending)[0])
    if _read_fixed(pins, path, mode) != body:
        companion.refuse()
    pins.verify()


def _item(pins, path, *, body=None, in_service_mount=False):
    if body is not None:
        observed = _read_fixed(pins, path, 0o644, optional=True)
        if observed is None:
            return None
        if observed != body:
            companion.refuse()
        info = os.fstat(pins.files[path][0])
    else:
        if not publication._exists(pins.directory(path.parent), path.name):
            return None
        fd = pins.directory(path, 0o700)
        if not in_service_mount and mount_id(fd) != mount_id(pins.directory(path.parent)):
            companion.refuse()
        info = os.fstat(fd)
    return [info.st_dev, info.st_ino]


def _stamp(value):
    return type(value) is list and len(value) == 2 and all(type(item) is int and item >= 0 for item in value)


class CompanionSystem:
    def __init__(self, directory=UNIT_ROOT, runtime=RUNTIME):
        self.directory, self.runtime = directory, runtime

    def namespace(self, *, installed):
        raw = _command(SYSTEMCTL, 'show', '--no-pager', '--property=UnitPath', '--value').decode('ascii')
        paths = raw.split()
        if (not 0 < len(paths) <= 32 or str(self.directory) not in paths
                or any(not UNIT_PATH.fullmatch(path) or '..' in Path(path).parts for path in paths)):
            companion.refuse()
        unit = companion.UNIT
        stem = unit.removesuffix('.service')
        drop_ins = {'service.d', unit + '.d', stem + '.socket.d'}
        drop_ins.update(stem[:position + 1] + '.service.d'
                        for position, part in enumerate(stem) if part == '-')
        for directory in {Path(path).resolve() for path in paths}:
            if not directory.exists():
                continue
            with os.scandir(directory) as entries:
                for index, entry in enumerate(entries):
                    if index >= 8192:
                        companion.refuse()
                    name = entry.name
                    if installed and directory == self.directory and name == unit:
                        continue
                    if name in {unit, stem + '.socket', *drop_ins}:
                        companion.refuse()
                    if entry.is_symlink() and Path(os.readlink(entry.path)).name == unit:
                        companion.refuse()
                    if name.endswith(('.wants', '.requires', '.upholds')):
                        if any(os.path.lexists(Path(entry.path) / selected) for selected in (unit, stem + '.socket')):
                            companion.refuse()

    def vacant(self):
        self.namespace(installed=False)
        if EdgeSystem._show(companion.UNIT, IDENTITY) != UNLOADED:
            companion.refuse()

    def observe(self, plan, *, allow_reload=False):
        self.namespace(installed=True)
        if allow_reload:
            identity = EdgeSystem._show(companion.UNIT, IDENTITY)
            if identity['LoadState'] == 'not-found':
                if identity != UNLOADED:
                    companion.refuse()
                return 'unloaded', 0
        facts = EdgeSystem._show(companion.UNIT, PROFILE)
        command = next(line.removeprefix('ExecStart=') for line in plan['files'][companion.UNIT].splitlines()
                       if line.startswith('ExecStart='))
        reviewed_path = command.split(' ', 1)[0]
        pattern = re.escape(f'{{ path={reviewed_path} ; argv[]={command} ; ignore_errors=no') + r'(?: ; [^{}]*)? \}'
        if (facts['LoadState'] != 'loaded' or facts['FragmentPath'] != str(self.directory / companion.UNIT)
                or facts['Names'] != companion.UNIT or facts['DropInPaths'] or facts['NeedDaemonReload'] != 'no'
                or facts['UnitFileState'] != 'static' or facts['ControlPID'] != '0' or facts['Type'] != 'exec'
                or not re.fullmatch(pattern, facts['ExecStart']) or facts['User'] != 'root' or facts['Group'] != 'root'
                or facts['NoNewPrivileges'] != 'yes' or any(facts[field] for field in (
                    'CapabilityBoundingSet', 'Environment', 'PassEnvironment'))
                or not re.fullmatch(r'[0-9]{1,10}', facts['MainPID'])):
            companion.refuse()
        self.confirm_no_environment_files()
        state, pid = facts['ActiveState'], int(facts['MainPID'])
        if not (state == 'active' and pid > 1 or state in ('inactive', 'failed') and pid == 0):
            companion.refuse()
        return state, pid

    @staticmethod
    def confirm_no_environment_files():
        # systemctl show omits the property entirely for an empty array.
        unit = re.sub(r'[^A-Za-z0-9]', lambda match: f'_{ord(match[0]):02x}', companion.UNIT)
        if _command('/usr/bin/busctl', '--system', 'get-property', 'org.freedesktop.systemd1',
                    '/org/freedesktop/systemd1/unit/' + unit, 'org.freedesktop.systemd1.Service',
                    'EnvironmentFiles', maximum=4096) != b'a(sb) 0\n':
            companion.refuse()

    @staticmethod
    def check_start_environment():
        # The companion never inherits a vendor config, auth token, or proxy from PID 1.
        values = _command(SYSTEMCTL, 'show-environment').decode('utf8').splitlines()
        if (os.path.lexists('/etc/tailscale') or any(line.partition('=')[0].upper().startswith(
                ('TS_', 'TAILSCALE_', 'LD_', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'STATE_DIRECTORY'))
                for line in values)):
            companion.refuse()

    @staticmethod
    def reload():
        _command(SYSTEMCTL, 'daemon-reload')

    @staticmethod
    def start():
        _command(SYSTEMCTL, 'start', companion.UNIT)

    @staticmethod
    def stop():
        _command(SYSTEMCTL, 'stop', companion.UNIT)

    def prove_socket(self, pid, plan):
        approved = Path(plan['vendorBinary']['path'])
        actual = Path('/proc') / str(pid) / 'exe'
        target = self.runtime / Path(companion.SOCKET).name
        deadline = time.monotonic() + 5
        while True:
            try:
                if os.readlink(actual) == str(approved) and seal(actual.stat()) == seal(approved.stat()):
                    return self._peer(target, pid)
                if not plan.get('startupLauncher') or os.readlink(actual) != os.path.realpath('/usr/bin/python3'):
                    companion.refuse()
            except (FileNotFoundError, ConnectionRefusedError):
                if time.monotonic() >= deadline:
                    raise
            if time.monotonic() >= deadline:
                companion.refuse()
            time.sleep(0.1)

    @staticmethod
    def _peer(target, pid):
        with closing(publication._Pins()) as pins:
            runtime = pins.directory(target.parent, 0o700)
            if mount_id(runtime) != mount_id(pins.directory(target.parent.parent)):
                companion.refuse()
            info = os.stat(target.name, dir_fd=runtime, follow_symlinks=False)
            if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0 or info.st_gid != 0 or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) & 0o7111 or set(os.listdir(runtime)) != {target.name}):
                companion.refuse()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
                stream.settimeout(1)
                stream.connect(str(target))
                peer = struct.unpack('3i', stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                if peer != (pid, 0, 0) or seal(info) != seal(os.stat(target.name, dir_fd=runtime, follow_symlinks=False)):
                    companion.refuse()
                pins.verify()


class CompanionInstall:
    """Publish the reviewed unit and the separately owned state, with exact retries."""

    def __init__(self, edge, *, directory=UNIT_ROOT, state=STATE, runtime=RUNTIME, system=None):
        self.edge, self.directory, self.state, self.runtime = edge, directory, state, runtime
        self.system = system if system is not None else CompanionSystem(directory, runtime)

    @staticmethod
    def _pending(path):
        return path.with_name('.' + path.name + '.pending')

    @staticmethod
    def _journal(pins, path):
        target = _read_fixed(pins, path, 0o600, optional=True)
        pending = _read_fixed(pins, CompanionInstall._pending(path), 0o600, optional=True)
        if target is not None and pending is not None:
            companion.refuse()
        return target if target is not None else pending

    def _check_idle(self, pins):
        if publication._exists(pins.directory(self.runtime.parent), self.runtime.name):
            companion.refuse()

    def _bind_state(self, pins, path, receipt, *, started=False):
        if _read_fixed(pins, path / RECEIPT, 0o600) != receipt:
            companion.refuse()
        items = set(os.listdir(pins.directory(path, 0o700))) - {RECEIPT}
        if len(items) > 9:
            companion.refuse()
        if not started:
            if items:
                companion.refuse()
            return
        # Only the dedicated vendor state is expected. Reject foreign config, aliases,
        # mounts, and writable children before using privileged vendor code.
        budget = [4096]
        for name in items:
            if name in {'certs', 'files', 'dns-cache'}:
                if name == 'dns-cache':
                    pins.directory(path / name, 0o700)
                self._data_tree(pins, path / name, depth=0, budget=budget)
            elif name == 'profile-data':
                self._profile_data(pins, path / name, budget)
            elif (name in {'tailscaled.state', 'tailscaled.log.conf', 'derpmap.cached.json'}
                  or re.fullmatch(r'tailscaled\.log[12]\.txt', name)):
                self._data_file(pins, path, name)
            else:
                companion.refuse()

    @staticmethod
    def _data_file(pins, path, name, *, exact_mode=None):
        parent = pins.directory(path)
        with closing_fd(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                                dir_fd=parent)) as child:
            info = os.fstat(child)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != sessions._OWNER_UID
                    or info.st_mode & 0o7022 or (exact_mode is not None and stat.S_IMODE(info.st_mode) != exact_mode)
                    or info.st_nlink != 1 or mount_id(child) != mount_id(parent)
                    or seal(info) != seal(os.stat(name, dir_fd=parent, follow_symlinks=False))):
                companion.refuse()

    @staticmethod
    def _profile_entries(pins, path, budget):
        fd = pins.directory(path, 0o700)
        if mount_id(fd) != mount_id(pins.directory(path.parent)):
            companion.refuse()
        with os.scandir(fd) as entries:
            for entry in entries:
                budget[0] -= 1
                if budget[0] < 0:
                    companion.refuse()
                yield entry.name

    def _profile_data(self, pins, path, budget):
        # The native daemon stores its per-login netmap, favorites and service client preferences here.
        for profile_id in self._profile_entries(pins, path, budget):
            if not PROFILE_ID.fullmatch(profile_id):
                companion.refuse()
            profile = path / profile_id
            for name in self._profile_entries(pins, profile, budget):
                if name != 'netmap-cache' and name not in PROFILE_STORE_KEYS:
                    companion.refuse()
                store = profile / name
                for leaf in self._profile_entries(pins, store, budget):
                    if not ENCODED_STORE_KEY.fullmatch(leaf):
                        companion.refuse()
                    key = bytes.fromhex(leaf)
                    if name == 'netmap-cache':
                        if key not in NETMAP_KEYS and not NETMAP_ITEM.fullmatch(key):
                            companion.refuse()
                    elif key != PROFILE_STORE_KEYS[name]:
                        companion.refuse()
                    self._data_file(pins, store, leaf, exact_mode=0o600)

    def _data_tree(self, pins, path, *, depth, budget):
        fd = pins.directory(path)
        if depth >= 4 or mount_id(fd) != mount_id(pins.directory(path.parent)):
            companion.refuse()
        with os.scandir(fd) as entries:
            for entry in entries:
                budget[0] -= 1
                if budget[0] < 0:
                    companion.refuse()
                if entry.is_dir(follow_symlinks=False):
                    self._data_tree(pins, path / entry.name, depth=depth + 1, budget=budget)
                else:
                    self._data_file(pins, path, entry.name)

    def _prepare(self, pins, state_stage, unit_stage, unit_body, receipt):
        if _item(pins, self.state) is not None or _item(pins, self.directory / companion.UNIT, body=unit_body) is not None:
            companion.refuse()
        self._check_idle(pins)
        self.system.vacant()
        if _item(pins, state_stage) is None:
            parent = pins.directory(self.state.parent)
            pins.verify()
            os.mkdir(state_stage.name, 0o700, dir_fd=parent)
            os.fsync(parent)
        _put(pins, state_stage / RECEIPT, receipt, 0o600)
        self._bind_state(pins, state_stage, receipt)
        _put(pins, unit_stage, unit_body, 0o644)
        return {'state': _item(pins, state_stage), 'unit': _item(pins, unit_stage, body=unit_body)}

    @staticmethod
    def _check_object(pins, path, staged, identity, *, body=None):
        current, proposed = _item(pins, path, body=body), _item(pins, staged, body=body)
        if current == identity and proposed is None:
            return True
        if current is None and proposed == identity:
            return False
        companion.refuse()

    def _publish(self, pins, plan, intent, receipt):
        unit_body = plan['files'][companion.UNIT].encode('ascii')
        state_stage = self.state.with_name(intent['stage'] + '.state')
        unit_stage = self.directory / (intent['stage'] + '.unit')
        unit = self.directory / companion.UNIT
        path = self.state.parent / OBJECTS
        stored = self._journal(pins, path)
        stamp = _canonical(stored) if stored is not None else {
            'intentSha256': companion.digest(companion.encoded(intent)),
            **self._prepare(pins, state_stage, unit_stage, unit_body, receipt),
        }
        if (set(stamp) != {'intentSha256', 'state', 'unit'}
                or stamp['intentSha256'] != companion.digest(companion.encoded(intent))
                or not _stamp(stamp['state']) or not _stamp(stamp['unit'])
                or publication._exists(pins.directory(unit_stage.parent), self._pending(unit_stage).name)):
            companion.refuse()
        _put(pins, path, companion.encoded(stamp), 0o600)
        state_ready = self._check_object(pins, self.state, state_stage, stamp['state'])
        unit_ready = self._check_object(pins, unit, unit_stage, stamp['unit'], body=unit_body)
        if unit_ready and not state_ready:
            companion.refuse()
        if unit_ready:
            return stamp
        self._check_idle(pins)
        self.system.vacant()
        self._bind_state(pins, self.state if state_ready else state_stage, receipt)
        pins.verify()
        if not state_ready:
            _move(pins.directory(self.state.parent), state_stage.name, self.state.name)
            # Reopen moved paths and ensure their original inode remains the owner.
            os.close(pins.files.pop(state_stage / RECEIPT)[0])
            os.close(pins.directories.pop(state_stage)[0])
            if not self._check_object(pins, self.state, state_stage, stamp['state']):
                companion.refuse()
        self._bind_state(pins, self.state, receipt)
        pins.verify()
        _move(pins.directory(unit.parent), unit_stage.name, unit.name)
        os.close(pins.files.pop(unit_stage)[0])
        if not self._check_object(pins, unit, unit_stage, stamp['unit'], body=unit_body):
            companion.refuse()
        return stamp

    def apply(self, *, installation_id, binary_path, approved_sha256, activate=False, launcher=None):
        """The pin must come from independent vendor package authentication."""
        publication._root()
        if type(activate) is not bool or type(installation_id) is not str or not companion.HASH.fullmatch(installation_id):
            companion.refuse()
        with self.edge._held_local_predecessor(probe=False) as (predecessor, _, _):
            if predecessor.installation_id != installation_id:
                companion.refuse()
            with companion.hold_approved_binary(binary_path, approved_sha256) as (binary, verify_binary):
                return self._apply(installation_id, binary, verify_binary, activate, launcher=launcher)

    def _apply(self, installation_id, observed, verify_binary, activate, *, launcher=None):
        plan = companion.plan(observed, installation_id, launcher=launcher)
        ownership = companion.ownership_record(plan)
        receipt = companion.encoded(ownership)
        with closing(publication._Pins()) as pins:
            parent = pins.directory(self.state.parent)
            fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
            pins.directory(self.directory)
            path = self.state.parent / INTENT
            start_path = self.state.parent / START
            raw = self._journal(pins, path)
            intent = _canonical(raw) if raw is not None else {**ownership, 'stage': '.orbis-companion-' + secrets.token_hex(16)}
            stage = intent.get('stage')
            if (type(stage) is not str or not stage.startswith('.orbis-companion-')
                    or not TOKEN.fullmatch(stage.removeprefix('.orbis-companion-'))
                    or intent != {**ownership, 'stage': stage}):
                companion.refuse()
            if not publication._exists(parent, INTENT):
                self.system.vacant()
                self._check_idle(pins)
                if (publication._exists(parent, self.state.name) or publication._exists(parent, stage + '.state')
                        or self._journal(pins, self.state.parent / OBJECTS) is not None
                        or self._journal(pins, start_path) is not None
                        or any(publication._exists(pins.directory(self.directory), name)
                               for name in (companion.UNIT, stage + '.unit', '.' + stage + '.unit.pending'))):
                    companion.refuse()
            verify_binary()
            _put(pins, path, companion.encoded(intent), 0o600)
            stamp = self._publish(pins, plan, intent, receipt)
            if _item(pins, self.state) != stamp['state']:
                companion.refuse()
            start_body = companion.encoded({'intentSha256': stamp['intentSha256'], 'unit': stamp['unit']})
            started = _read_fixed(pins, start_path, 0o600, optional=True)
            if started is not None and started != start_body:
                companion.refuse()
            self._bind_state(pins, self.state, receipt, started=started is not None)
            state, pid = self.system.observe(plan, allow_reload=True)
            if state == 'unloaded':
                self._check_idle(pins)
                pins.verify()
                self.system.reload()
                state, pid = self.system.observe(plan)
            if state == 'active' and started is None:
                companion.refuse()
            if state != 'active':
                self._check_idle(pins)
            launched_pid = None
            if activate and state != 'active':
                self.system.check_start_environment()
                _put(pins, start_path, start_body, 0o600)
                pins.verify()
                verify_binary()
                self.system.start()
                state, pid = self.system.observe(plan)
                if state != 'active':
                    companion.refuse()
                launched_pid = pid
            try:
                if state == 'active':
                    self.system.prove_socket(pid, plan)
                    if self.system.observe(plan) != (state, pid):
                        companion.refuse()
                verify_binary()
                pins.verify()
            except (OSError, ValueError, subprocess.SubprocessError):
                if launched_pid is not None and self.system.observe(plan) == ('active', launched_pid):
                    # This invocation started that exact unit. Never stop a foreign or changed owner.
                    self.system.stop()
                raise
        return {'schema': RESULT, 'phase': 'companion-socket-ready' if state == 'active' else 'companion-installed',
                'installationId': installation_id, 'planSha256': ownership['planSha256'],
                'socket': companion.SOCKET, 'authentication': 'explicit-provider-consent-required'}


def _require_daemon_context():
    publication._root()
    if (sys.platform != 'linux' or os.getppid() != 1 or not re.fullmatch(r'[a-f0-9]{32}', os.environ.get('INVOCATION_ID', ''))
            or os.execve not in os.supports_fd):
        companion.refuse()


def _hold_companion_authority(pins, raw, *, require_launcher=False):
    authority = _canonical(raw)
    if (type(authority) is not dict or set(authority) != {'binding', 'planSha256', 'arguments'}
            or type(authority['planSha256']) is not str or not companion.HASH.fullmatch(authority['planSha256'])):
        companion.refuse()
    binding, arguments = authority['binding'], authority['arguments']
    if (type(binding) is not dict or set(binding) != {'version', 'packageSha256', 'sourceCommit', 'profileSha256'}
            or not all(type(value) is str for value in binding.values())
            or type(arguments) is not list or len(arguments) != 3 or arguments[0] not in companion.BINARY_PATHS
            or not all(type(value) is str and companion.HASH.fullmatch(value) for value in arguments[1:])):
        companion.refuse()
    retained = _retained_runtime(pins, binding, require_launcher=require_launcher)
    if retained is None or _edge_package_binding(retained['installation']) != binding:
        companion.refuse()
    return authority, retained['installation']


@contextmanager
def _hold_started_companion(pins, installation_id):
    saved = _read_fixed(pins, STATE.parent / PACKAGE, 0o600)
    authority, installed = _hold_companion_authority(pins, saved)
    binary, digest, owner = authority['arguments']
    if owner != installation_id:
        companion.refuse()
    launcher = str(publication.ROOT / 'releases' / installed['version'] / 'bin/orbis-sentinel')
    with companion.hold_approved_binary(binary, digest) as (observed, verify_binary):
        plan = companion.plan(observed, owner, launcher=launcher)
        ownership = companion.ownership_record(plan)
        if (authority['planSha256'] != ownership['planSha256']
                or _read_fixed(pins, STATE / RECEIPT, 0o600) != companion.encoded(ownership)):
            companion.refuse()
        intent = _read_fixed(pins, STATE.parent / INTENT, 0o600)
        objects = _canonical(_read_fixed(pins, STATE.parent / OBJECTS, 0o600))
        start = _canonical(_read_fixed(pins, STATE.parent / START, 0o600))
        unit_stamp = _item(pins, UNIT_ROOT / companion.UNIT, body=plan['files'][companion.UNIT].encode('ascii'))
        state_stamp = _item(pins, STATE)
        if (not _stamp(state_stamp) or not _stamp(unit_stamp) or objects != {'intentSha256': companion.digest(intent),
                'state': state_stamp, 'unit': unit_stamp}
                or start != {'intentSha256': objects['intentSha256'], 'unit': unit_stamp}):
            companion.refuse()

        def verify():
            verify_binary()
            pins.verify()

        verify()
        yield authority, launcher, plan, verify


@contextmanager
def hold_running_companion(installation_id):
    """Pin the exact enrolled daemon from its own retained signed installation."""
    publication._root()
    with (closing(publication._Pins()) as pins,
          _hold_started_companion(pins, installation_id) as (_, _, plan, verify_plan)):
        system = CompanionSystem()
        state, pid = system.observe(plan)
        if state != 'active' or not hasattr(os, 'pidfd_open'):
            companion.refuse()
        descriptor = os.pidfd_open(pid)
        try:
            poll = select.poll()
            poll.register(descriptor, select.POLLIN)

            def verify():
                verify_plan()
                if poll.poll(0) or system.observe(plan) != ('active', pid):
                    companion.refuse()
                system.prove_socket(pid, plan)
                if poll.poll(0):
                    companion.refuse()

            verify()
            yield pid, verify
            verify()
        finally:
            os.close(descriptor)


def resume_companion(edge, installation_id):
    """Reopen an already approved and previously started companion after boot."""
    with closing(publication._Pins()) as pins:
        with _hold_started_companion(pins, installation_id) as (authority, launcher, _, _):
            binary, digest, owner = authority['arguments']
        result = CompanionInstall(edge).apply(installation_id=owner, binary_path=binary, approved_sha256=digest,
                                              activate=True, launcher=launcher)
        if result['phase'] != 'companion-socket-ready' or result['planSha256'] != authority['planSha256']:
            companion.refuse()
        pins.verify()


def run_companion_daemon(binary_path, approved_sha256, installation_id):
    """Execute the approved open ELF descriptor from the exact installed service."""
    _require_daemon_context()
    with (closing(publication._Pins()) as pins,
          companion.hold_approved_binary(binary_path, approved_sha256) as (binary, verify_binary)):
        saved = _read_fixed(pins, STATE.parent / PACKAGE, 0o600, optional=True)
        if saved is None:
            publication._activation_lock(pins)
            installed = publication._producer(pins)['installation']
        else:
            authority, installed = _hold_companion_authority(pins, saved, require_launcher=True)
            if authority['arguments'] != [binary_path, approved_sha256, installation_id]:
                companion.refuse()
        launcher = str(publication.ROOT / 'releases' / installed['version'] / 'bin/orbis-sentinel')
        plan = companion.plan(binary, installation_id, launcher=launcher)
        ownership = companion.ownership_record(plan)
        if saved is not None and authority['planSha256'] != ownership['planSha256']:
            companion.refuse()
        receipt = _read_fixed(pins, STATE / RECEIPT, 0o600)
        intent_body = _read_fixed(pins, STATE.parent / INTENT, 0o600)
        intent = _canonical(intent_body)
        objects = _canonical(_read_fixed(pins, STATE.parent / OBJECTS, 0o600))
        activation = _canonical(_read_fixed(pins, STATE.parent / START, 0o600))
        unit = UNIT_ROOT / companion.UNIT
        unit_body = plan['files'][companion.UNIT].encode('ascii')
        stage = intent.get('stage')
        # ReadWritePaths bind-mounts the state inside the service. The publisher's
        # device and inode stamp still has to match exactly in that namespace.
        state_stamp = _item(pins, STATE, in_service_mount=True)
        if (receipt != companion.encoded(ownership) or type(stage) is not str
                or not stage.startswith('.orbis-companion-') or not TOKEN.fullmatch(stage.removeprefix('.orbis-companion-'))
                or intent != {**ownership, 'stage': stage}
                or (not _stamp(state_stamp) or not _stamp(objects.get('unit')))
                or objects != {'intentSha256': companion.digest(intent_body), 'state': state_stamp,
                               'unit': _item(pins, unit, body=unit_body)}
                or activation != {'intentSha256': objects['intentSha256'], 'unit': objects['unit']}):
            companion.refuse()
        service = CompanionSystem()
        if service.observe(plan) != ('active', os.getpid()):
            companion.refuse()
        pins.verify()
        descriptor = verify_binary()
        environment = {'PATH': os.defpath, 'LANG': 'C', 'STATE_DIRECTORY': str(STATE), 'TS_LOGS_DIR': str(STATE)}
        os.execve(descriptor, companion.daemon_command(binary_path), environment)


def run_companion_setup(binary_path, approved_sha256, installation_id):
    """Install the separate service after the caller supplies its approved vendor digest."""
    import json
    from .recovery_https_install import EdgeInstall, STATE as recovery_state

    with closing(publication._Pins()) as pins:
        publication._activation_lock(pins)
        edge = EdgeInstall(pins.verify)
        with edge._package() as (package, verify_package):
            writer = CompanionInstall(edge)
            inputs = {'installation_id': installation_id, 'binary_path': binary_path,
                      'approved_sha256': approved_sha256, 'launcher': package['launcher']}
            staged = writer.apply(**inputs)
            with PrivateDirectory(recovery_state) as custody:
                _retain_runtime(custody, package)
            authority = {'binding': package['binding'], 'planSha256': staged['planSha256'],
                         'arguments': [binary_path, approved_sha256, installation_id]}
            with closing(publication._Pins()) as state:
                verify_package()
                _put(state, STATE.parent / PACKAGE, companion.encoded(authority), 0o600)
            result = writer.apply(**inputs, activate=True)
            verify_package()
    print(json.dumps(result))
    return 0


@contextmanager
def closing_fd(fd):
    try:
        yield fd
    finally:
        os.close(fd)
