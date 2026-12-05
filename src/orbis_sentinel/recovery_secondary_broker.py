"""Native read-only proof broker for the isolated secondary HTTPS service."""

from contextlib import contextmanager
from dataclasses import asdict
import errno
import os
from pathlib import PurePosixPath
import select
import signal
import socket
import stat
import sys
import threading
import time

from . import recovery_secondary_proof as proof
from .bootstrap_source import digest, encoded, fail, hash_value
from .recovery_tailscale_units import LAUNCHER


SCHEMA = 'orbis.sentinel-recovery-secondary-proof-broker-plan.v1'
SERVICE = 'orbis-sentinel-recovery-secondary-proof.service'
SOCKET = 'orbis-sentinel-recovery-secondary-proof.socket'
DESCRIPTOR = 'recovery-secondary-proof'
DISPATCH = '--recovery-secondary-proof-broker'
UNIT_DIRECTORY = '/etc/systemd/system'
FD = 3
BACKLOG = 8
ACCEPT_TIMEOUT = 0.2


def plan(launcher, package_sha256):
    """Render the two fixed units from an independently protected launcher."""
    if (type(launcher) is not str or len(launcher) > 256 or not LAUNCHER.fullmatch(launcher)
            or str(PurePosixPath(launcher)) != launcher or not hash_value(package_sha256)):
        fail()
    argv = ['/usr/bin/python3', '-I', '-B', launcher, DISPATCH]
    # The proof holds signed package files and their parent directories across
    # nested rechecks. Give only this broker the protected writer's FD budget.
    service = (
        '[Unit]\nDescription=Orbis Sentinel secondary recovery proof broker\n'
        f'BindsTo={SOCKET}\nAfter={SOCKET}\n'
        'StartLimitIntervalSec=60\nStartLimitBurst=5\n\n'
        '[Service]\nType=exec\nUser=root\nGroup=root\n'
        f'Sockets={SOCKET}\nExecStart={" ".join(argv)}\n'
        'NonBlocking=yes\nUMask=0077\nRestart=on-failure\nRestartSec=1s\nTimeoutStopSec=5s\n'
        'StandardInput=null\nStandardOutput=null\nStandardError=null\n'
        'NoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nPrivateDevices=yes\n'
        'ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectKernelLogs=yes\n'
        'ProtectControlGroups=yes\nProtectHostname=yes\nProtectClock=yes\n'
        'RestrictAddressFamilies=AF_UNIX\nIPAddressDeny=any\n'
        'CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE\n'
        'RestrictSUIDSGID=yes\nRestrictRealtime=yes\nLockPersonality=yes\n'
        'MemoryDenyWriteExecute=yes\nMemoryMax=128M\nTasksMax=16\nLimitNOFILE=4096\n'
    )
    listener = (
        '[Unit]\nDescription=Orbis Sentinel secondary recovery proof socket\n\n'
        '[Socket]\n'
        f'ListenStream={proof.ENDPOINT}\nService={SERVICE}\nFileDescriptorName={DESCRIPTOR}\n'
        f'Accept=no\nSocketUser=root\nSocketGroup={proof.BROKER_GROUP}\nSocketMode=0660\n'
        f'DirectoryMode=0755\nBacklog={BACKLOG}\nRemoveOnStop=yes\n'
    )
    return {
        'schema': SCHEMA,
        'package': {'launcher': launcher, 'sha256': package_sha256},
        'execStart': argv,
        'socket': {**proof.broker_contract(), 'unit': SOCKET, 'descriptor': DESCRIPTOR,
                   'mode': 0o660, 'directoryMode': 0o755, 'uid': 0, 'directoryUid': 0, 'directoryGid': 0},
        'service': SERVICE,
        'files': {f'{UNIT_DIRECTORY}/{name}': {'body': body, 'sha256': digest(body.encode('ascii')), 'mode': 0o644}
                  for name, body in ((SERVICE, service), (SOCKET, listener))},
        'automaticStart': False,
    }


def _endpoint_identity():
    if str(proof.ENDPOINT) != os.path.realpath(proof.ENDPOINT):
        fail()
    directory = proof.DIRECTORY
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        owner = os.fstat(descriptor)
        if (owner.st_uid != 0 or owner.st_gid != 0 or stat.S_IMODE(owner.st_mode) != 0o755
                or not os.path.samestat(owner, directory.stat()) or os.listdir(descriptor) != [proof.ENDPOINT.name]):
            fail()
        node = os.stat(proof.ENDPOINT.name, dir_fd=descriptor, follow_symlinks=False)
        return owner.st_dev, owner.st_ino, proof._endpoint_identity(node, proof.broker_group_id())
    finally:
        os.close(descriptor)


def _activation_environment():
    if (sys.platform != 'linux' or os.getppid() != 1 or os.getuid() != 0 or os.geteuid() != 0
            or os.getgid() != 0 or os.getegid() != 0 or set(os.getgroups()) - {0}):
        fail()
    expected = {'LISTEN_PID': str(os.getpid()), 'LISTEN_FDS': '1', 'LISTEN_FDNAMES': DESCRIPTOR}
    if any(os.environ.get(name) != value for name, value in expected.items()):
        fail()
    for name in expected:
        os.environ.pop(name)


def _verify_listener(listener):
    if (listener.family != socket.AF_UNIX or listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
            or listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1
            or listener.getsockname() != str(proof.ENDPOINT) or os.get_blocking(listener.fileno())):
        fail()


@contextmanager
def _hold_peer(connection, pid):
    peer_pidfd = getattr(socket, 'SO_PEERPIDFD', None)
    if peer_pidfd is None:
        descriptor = os.pidfd_open(pid)
    else:
        try:
            descriptor = connection.getsockopt(socket.SOL_SOCKET, peer_pidfd)
        except OSError as error:
            if error.errno not in (errno.EINVAL, errno.ENOPROTOOPT):
                raise
            descriptor = os.pidfd_open(pid)
    try:
        os.set_inheritable(descriptor, False)
        poll = select.poll()
        poll.register(descriptor, select.POLLIN)

        def verify():
            if poll.poll(0):
                fail()

        verify()
        yield verify
    finally:
        os.close(descriptor)


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        fail()
    return remaining


def _serve(connection, hold_proof, verify_endpoint):
    deadline = time.monotonic() + proof.TIMEOUT
    connection.settimeout(_remaining(deadline))
    if connection.recv(1):
        fail()
    peer = proof._peer(connection)
    with _hold_peer(connection, peer[0]) as verify_peer:
        _remaining(deadline)
        with hold_proof(*peer) as current:
            if not callable(current):
                fail()
            value = proof._proof(current())
        # The authority's context must complete its final recheck before any bytes are sent.
        packet = encoded({'schema': proof.SCHEMA, **asdict(value)})
        if len(packet) > proof.MAXIMUM or proof._peer(connection) != peer:
            fail()
        verify_endpoint()
        verify_peer()
        connection.settimeout(_remaining(deadline))
        connection.sendall(packet)


def _accept_loop(listener, stop, hold_proof, verify_endpoint):
    while not stop.is_set():
        if not select.select([listener], [], [], ACCEPT_TIMEOUT)[0]:
            continue
        try:
            connection, _ = listener.accept()
        except (BlockingIOError, ConnectionAbortedError):
            continue
        with connection:
            if stop.is_set():
                return
            verify_endpoint()
            try:
                _serve(connection, hold_proof, verify_endpoint)
            except (OSError, ValueError, RuntimeError):
                continue


def run_secondary_broker(hold_proof):
    """Serve the proof after hold_proof(pid, uid, gid) verifies its entire context.

    The context authenticates the peer before entering, yields a no-argument
    proof reader, and revalidates the peer and authority on successful exit.
    """
    stop = threading.Event()
    previous = {}
    try:
        if not callable(hold_proof) or not hasattr(os, 'pidfd_open'):
            fail()
        _activation_environment()
        os.set_inheritable(FD, False)
        with socket.socket(fileno=FD) as listener:
            _verify_listener(listener)
            identity = _endpoint_identity()

            def verify_endpoint():
                if _endpoint_identity() != identity:
                    fail()

            for number in (signal.SIGINT, signal.SIGTERM):
                previous[number] = signal.signal(number, lambda *_: stop.set())
            _accept_loop(listener, stop, hold_proof, verify_endpoint)
        return 0
    except (OSError, ValueError, RuntimeError):
        return 1
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)
