"""Linux-only entry for the separately authenticated TLS health invocation."""
from contextlib import ExitStack, contextmanager
import errno
import os
import re
import socket
import stat
import struct
import subprocess
import sys
import time

from . import recovery_secondary_health_channel as channel
from .bootstrap_source import fail, hash_value, mount_id, seal
from .recovery_https_edge import TAILSCALE_BIND
from .recovery_secondary_broker import _hold_peer
from .recovery_secondary_proof import _peer
from .recovery_secondary_tls_health import HEALTH_DESCRIPTOR as DESCRIPTOR, HEALTH_PORT, HEALTH_SERVICE, _directory
from .recovery_tailscale_units import LAUNCHER


MODE = '--run-secondary-renewal-tls-health'
CREDENTIALS = '/run/credentials/' + HEALTH_SERVICE
AUTHORITY_ROOT = '/run/orbis-sentinel-secondary-promotion'
AUTHORITY_DIRECTORY = AUTHORITY_ROOT + '/health'
AUTHORITY_NAME = 'authority.sock'
AUTHORITY_SOCKET = AUTHORITY_DIRECTORY + '/' + AUTHORITY_NAME
_ACTIVATION = {'LISTEN_PID', 'LISTEN_FDS', 'LISTEN_FDNAMES'}
_ENVIRONMENT = _ACTIVATION | {
    'CREDENTIALS_DIRECTORY', 'HOME', 'INVOCATION_ID', 'JOURNAL_STREAM', 'LANG', 'LC_ALL',
    'LOGNAME', 'PATH', 'SHELL', 'SYSTEMD_EXEC_PID', 'USER',
}
_CAPABILITIES = {b'CapInh', b'CapPrm', b'CapEff', b'CapBnd', b'CapAmb'}
_PROCESS_FIELDS = _CAPABILITIES | {b'Uid', b'Gid', b'Groups', b'NoNewPrivs', b'Seccomp'}
_ACL_XATTR = 'system.posix_acl_access'
_DIR_OPEN = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_STAGING_WAIT = 3.0
_STAGING_POLL = 0.05


def _process_status(body, uid, gid):
    values = {}
    if len(body) > 65536:
        fail()
    for line in body.splitlines():
        key, separator, value = line.partition(b':')
        if separator and key in _PROCESS_FIELDS:
            if key in values:
                fail()
            values[key] = value.split()
    if (set(values) != _PROCESS_FIELDS
            or values[b'Uid'] != [str(uid).encode()] * 4 or values[b'Gid'] != [str(gid).encode()] * 4
            or any(item != str(gid).encode() for item in values[b'Groups'])
            or any(values[key] != [b'0000000000000000'] for key in _CAPABILITIES)
            or values[b'NoNewPrivs'] != [b'1'] or values[b'Seccomp'] != [b'2']):
        fail()


def _activation_environment(mark=lambda _: None):
    uid, gid = os.geteuid(), os.getegid()
    launcher = sys.argv[0]
    if (sys.platform != 'linux' or os.getppid() != 1 or uid <= 0 or gid <= 0
            or not sys.flags.isolated or not sys.flags.dont_write_bytecode
            or len(launcher) > 256 or not LAUNCHER.fullmatch(launcher)
            or os.path.realpath(launcher) != launcher):
        fail()
    mark('activation-environment')
    expected = {
        'LISTEN_PID': str(os.getpid()), 'LISTEN_FDS': '1', 'LISTEN_FDNAMES': DESCRIPTOR,
        'CREDENTIALS_DIRECTORY': CREDENTIALS,
    }
    pid = expected['LISTEN_PID']
    if (set(os.environ) - _ENVIRONMENT or any(os.environ.get(key) != value for key, value in expected.items())
            or not re.fullmatch(r'[0-9a-f]{32}', os.environ.get('INVOCATION_ID', ''))
            or os.environ.get('SYSTEMD_EXEC_PID', pid) != pid):
        fail()
    mark('process-restrictions')
    with open('/proc/self/status', 'rb') as stream:
        _process_status(stream.read(65537), uid, gid)
    for name in _ACTIVATION:
        os.environ.pop(name)
    return gid


def _gid_acl(gid, owner, access):
    unset = 0xffffffff
    entries = ((0x01, owner, unset), (0x04, 0, unset), (0x08, access, gid),
               (0x10, access, unset), (0x20, 0, unset))
    return struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *entry) for entry in entries)


def _root_node(info, kind, mode, acl, gid, owner, access):
    if (not 0 < gid < 0xffffffff or stat.S_IFMT(info.st_mode) != kind or stat.S_IMODE(info.st_mode) != mode
            or info.st_uid != 0 or info.st_gid != 0 or acl != _gid_acl(gid, owner, access)):
        fail()


@contextmanager
def _authority_directory():
    """Wait only for ACL publication on the existing Root-owned mount."""
    deadline = time.monotonic() + _STAGING_WAIT
    with ExitStack() as held:
        parent = os.open('/run', _DIR_OPEN)
        held.callback(os.close, parent)
        anchor = os.open(AUTHORITY_DIRECTORY, _DIR_OPEN | os.O_PATH)
        held.callback(os.close, anchor)
        mounted = mount_id(anchor)
        initial = os.fstat(anchor)
        if mounted == mount_id(parent):
            fail()

        while time.monotonic() < deadline:
            info = os.fstat(anchor)
            if (os.path.realpath(AUTHORITY_DIRECTORY) != AUTHORITY_DIRECTORY
                    or not os.path.samestat(info, os.lstat(AUTHORITY_DIRECTORY))
                    or mount_id(anchor) != mounted or not os.fstatvfs(anchor).f_flag & os.ST_RDONLY
                    or not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                    or (info.st_nlink, info.st_size, info.st_mtime_ns)
                    != (initial.st_nlink, initial.st_size, initial.st_mtime_ns)):
                fail()
            mode = stat.S_IMODE(info.st_mode)
            if mode == 0o750:
                directory = os.open('.', _DIR_OPEN, dir_fd=anchor)
                held.callback(os.close, directory)
                if seal(os.fstat(directory)) != seal(info) or mount_id(directory) != mounted:
                    fail()
                yield directory
                return
            if mode != 0o700 or seal(info) != seal(initial):
                fail()
            remaining = deadline - time.monotonic()
            if remaining > 0:
                time.sleep(min(_STAGING_POLL, remaining))
        fail()


def _endpoint(directory, gid):
    owner = os.fstat(directory)
    _root_node(owner, stat.S_IFDIR, 0o750, os.getxattr(directory, _ACL_XATTR), gid, 0o7, 0o5)
    if (os.path.realpath(AUTHORITY_DIRECTORY) != AUTHORITY_DIRECTORY
            or not os.path.samestat(owner, os.stat(AUTHORITY_DIRECTORY, follow_symlinks=False))
            or not os.fstatvfs(directory).f_flag & os.ST_RDONLY):
        fail()
    listing = os.open('.', _DIR_OPEN, dir_fd=directory)
    try:
        with os.scandir(listing) as members:
            member = next(members, None)
            if member is None or member.name != AUTHORITY_NAME or next(members, None) is not None:
                fail()
    finally:
        os.close(listing)
    node = os.stat(AUTHORITY_NAME, dir_fd=directory, follow_symlinks=False)
    _root_node(node, stat.S_IFSOCK, 0o660, os.getxattr(AUTHORITY_SOCKET, _ACL_XATTR, follow_symlinks=False),
               gid, 0o6, 0o6)
    if (node.st_nlink != 1 or seal(node) != seal(os.stat(AUTHORITY_SOCKET, follow_symlinks=False))
            or seal(owner) != seal(os.fstat(directory))):
        fail()
    return seal(owner), seal(node), mount_id(directory)


def _record_listener(listener):
    info = os.fstat(listener.fileno())
    if (listener.family != socket.AF_INET or listener.type != socket.SOCK_STREAM or not stat.S_ISSOCK(info.st_mode)
            or info.st_ino <= 0 or listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1):
        fail()
    host, port = listener.getsockname()
    if host != TAILSCALE_BIND or port != HEALTH_PORT:
        fail()
    return host, port, info.st_ino


def _record_credentials(descriptor, mark=lambda _: None):
    mark('credential-inventory')
    identity = _directory(descriptor)
    mark('credential-canonical-path')
    if (os.path.realpath(CREDENTIALS) != CREDENTIALS
            or identity != seal(os.stat(CREDENTIALS, follow_symlinks=False))):
        fail()
    mark('credential-fdinfo')
    return identity, mount_id(descriptor)


def _run(stage, root_pid, gid, mark=lambda _: None):
    with ExitStack() as held:
        mark('inherited-listener')
        listener = held.enter_context(socket.socket(fileno=3))
        os.set_inheritable(listener.fileno(), False)
        listen_id = _record_listener(listener)
        mark('credential-open')
        credentials = os.open(CREDENTIALS, _DIR_OPEN)
        held.callback(os.close, credentials)
        credential_id = _record_credentials(credentials, mark)
        mark('authority-mount')
        directory = held.enter_context(_authority_directory())
        mark('authority-identity')
        endpoint_id = _endpoint(directory, gid)
        peers = []

        def verify_endpoint():
            for verify_peer in peers:
                verify_peer()
            return (_endpoint(directory, gid) == endpoint_id and _record_listener(listener) == listen_id
                    and _record_credentials(credentials) == credential_id)

        def connect():
            mark('authority-connect')
            if peers or verify_endpoint() is not True:
                fail()
            connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
            try:
                connection.settimeout(2)
                connection.connect(AUTHORITY_SOCKET)
                mark('root-peer')
                if _peer(connection) != (root_pid, 0, 0):
                    fail()
                peers.append(held.enter_context(_hold_peer(connection, root_pid)))
                if verify_endpoint() is not True:
                    fail()
            except BaseException:
                connection.close()
                raise
            mark('health-exchange')
            return connection

        channel.run_pre_cas_probe(listener, credentials, connect, root_pid, stage, verify_endpoint)


def run(arguments):
    """Return a bounded status and never print argument or environment data."""
    phase = None

    def mark(value):
        nonlocal phase
        phase = value

    try:
        if (len(arguments) != 3 or arguments[0] != MODE or not hash_value(arguments[1])
                or type(arguments[2]) is not str or not re.fullmatch(r'[1-9][0-9]{0,9}', arguments[2])):
            fail()
        root_pid = int(arguments[2])
        if not 1 < root_pid < 2**31 or root_pid == os.getpid():
            fail()
        mark('launcher')
        _run(arguments[1], root_pid, _activation_environment(mark), mark)
        return 0
    except (OSError, ValueError, RuntimeError, TypeError, subprocess.SubprocessError) as error:
        if phase is not None:
            code = errno.errorcode.get(error.errno) if isinstance(error, OSError) else None
            suffix = f' ({code})' if code is not None else ''
            try:
                print(f'Native health worker refused at {phase}{suffix}.', file=sys.stderr, flush=True)
            except (OSError, ValueError):
                pass
        return 1
