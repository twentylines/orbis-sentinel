"""Read-only local transport for independently observed secondary activation."""

from contextlib import contextmanager
from dataclasses import asdict
import os
from pathlib import Path
import re
import socket
import stat
import struct
import sys
import time

from .bootstrap_source import decode, encoded, fail
from .recovery_secondary_credentials import SecondaryEdgeActivationProof, _proof
from .writer_journal import seal


BROKER_GROUP = 'orbis-sentinel-secondary-proof'
DIRECTORY = Path('/run/orbis-sentinel-secondary-proof')
ENDPOINT = DIRECTORY / 'current.sock'
SCHEMA = 'orbis.sentinel-recovery-secondary-edge-live-proof.v1'
MAXIMUM = 512
TIMEOUT = 2


def broker_contract():
    return {'path': str(ENDPOINT), 'directory': str(DIRECTORY), 'group': BROKER_GROUP}


def _static_group_id(database):
    name = BROKER_GROUP.encode('ascii')
    records = [row.split(b':') for row in database.splitlines()]
    selected = [row for row in records if row[0] == name]
    if len(selected) != 1 or len(selected[0]) != 4:
        fail()
    group = selected[0]
    value = group[2]
    if group[3] or re.fullmatch(rb'[1-9][0-9]{0,9}', value) is None:
        fail()
    gid = int(value)
    if gid >= 2**32 - 1 or 61184 <= gid <= 65519:
        fail()
    for record in records:
        if record != group and len(record) >= 3 and record[2].isdigit() and record[2].lstrip(b'0') == value:
            fail()
    return gid


def broker_group_id():
    """Read the fixed group from the local static group database."""
    with open('/etc/group', 'rb') as stream:
        database = stream.read(1048577)
    if len(database) > 1048576:
        fail()
    return _static_group_id(database)


def _peer(connection):
    if sys.platform != 'linux' or connection.family != socket.AF_UNIX:
        fail()
    values = struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    if values[0] <= 0:
        fail()
    return values


def serve_secondary_proof(connection, check_edge_peer, read_current):
    """Serve a single proof to the authorized local service without accepting input."""
    if not callable(check_edge_peer) or not callable(read_current) or os.geteuid() != 0:
        fail()
    connection.settimeout(TIMEOUT)
    peer = _peer(connection)
    if check_edge_peer(*peer) is not True or connection.recv(1):
        fail()
    proof = _proof(read_current())
    if check_edge_peer(*peer) is not True:
        fail()
    reply = encoded({'schema': SCHEMA, **asdict(proof)})
    if len(reply) > MAXIMUM:
        fail()
    connection.sendall(reply)


def _endpoint_identity(info, broker_gid):
    if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0 or info.st_gid != broker_gid
            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o660):
        fail()
    return seal(info)


def _read_current():
    endpoint = ENDPOINT
    broker_gid = broker_group_id()
    if broker_gid == os.getegid() or broker_gid not in os.getgroups():
        fail()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        if str(endpoint) != os.path.realpath(endpoint):
            fail()
        parent = DIRECTORY
        descriptor = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            def read_identity():
                owner = os.fstat(descriptor)
                if (owner.st_uid != 0 or owner.st_gid != 0 or stat.S_IMODE(owner.st_mode) != 0o755
                        or not os.fstatvfs(descriptor).f_flag & os.ST_RDONLY
                        or not os.path.samestat(owner, parent.stat()) or os.listdir(descriptor) != [endpoint.name]):
                    fail()
                node = os.stat(endpoint.name, dir_fd=descriptor, follow_symlinks=False)
                return owner.st_dev, owner.st_ino, _endpoint_identity(node, broker_gid)

            identity = read_identity()
            deadline = time.monotonic() + TIMEOUT

            def timeout():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    fail()
                connection.settimeout(remaining)

            timeout()
            connection.connect(str(endpoint))
            if _peer(connection)[1] != 0:
                fail()
            connection.shutdown(socket.SHUT_WR)
            body = bytearray()
            while len(body) <= MAXIMUM:
                timeout()
                item = connection.recv(MAXIMUM + 1 - len(body))
                if not item:
                    break
                body.extend(item)
            if (not 0 < len(body) <= MAXIMUM or read_identity() != identity
                    or broker_group_id() != broker_gid):
                fail()
        finally:
            os.close(descriptor)
    return _parse(bytes(body))


def _parse(body):
    if not 0 < len(body) <= MAXIMUM:
        fail()
    packet = decode(body)
    fields = set(SecondaryEdgeActivationProof.__dataclass_fields__)
    if type(packet) is not dict or set(packet) != fields | {'schema'} or packet['schema'] != SCHEMA or encoded(packet) != body:
        fail()
    return _proof(SecondaryEdgeActivationProof(**{name: packet[name] for name in fields}))


@contextmanager
def hold_broker_activation():
    initial = _read_current()

    def observe():
        if _read_current() != initial:
            fail()
        return initial

    yield observe
    observe()
