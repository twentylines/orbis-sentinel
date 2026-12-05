"""A local authorization channel for one TLS-only recovery health probe."""

from contextlib import closing, contextmanager
from dataclasses import asdict
import os
import time

from . import recovery_secondary_proof as proof
from .bootstrap_source import decode, encoded, fail, hash_value
from .recovery_secondary_broker import _hold_peer, _remaining
from .recovery_secondary_tls_health import SecondaryTlsHealthIdentity, serve_tls_health_once


_TIMEOUT = 5
_MAX_IDENTITY = 2048
_MAX_CHECKS = 16
_CHECK = b'v'
_FINISH = b'q'
_AUTHORIZED = b'y'


def _read(connection, count, deadline):
    result = bytearray()
    while len(result) < count:
        connection.settimeout(_remaining(deadline))
        chunk = connection.recv(count - len(result))
        if not chunk:
            fail()
        result.extend(chunk)
    return bytes(result)


def _write(connection, data, deadline):
    connection.settimeout(_remaining(deadline))
    connection.sendall(data)


def _identity(value):
    if (type(value) is not SecondaryTlsHealthIdentity
            or type(value.origin) is not str or not 1 <= len(value.origin) <= 512
            or any(ord(character) < 33 or ord(character) > 126 for character in value.origin)
            or not all(hash_value(item) for item in (value.stage_sha256, value.leaf_sha256,
                                                     value.chain_sha256, value.key_sha256))
            or type(value.listener_inode) is not int or not 0 < value.listener_inode < 2**64):
        fail()
    return value


def _packet(identity):
    return encoded(asdict(_identity(identity)))


def serve_health_authority(connection, hold_authority, verify_endpoint):
    """Serve an accepted Unix connection inside the Root transaction.

    hold_authority must authenticate the native peer and hold one exact health
    phase. Each check revalidates that authority. Channel completion grants no
    relay access and cannot substitute for an independent TLS observation.
    """
    if os.geteuid() != 0 or not callable(hold_authority) or not callable(verify_endpoint):
        fail()
    peer = proof._peer(connection)
    if peer[1] <= 0 or peer[2] <= 0:
        fail()
    deadline = time.monotonic() + _TIMEOUT
    with _hold_peer(connection, peer[0]) as verify_peer:
        def verify_connection():
            verify_peer()
            if proof._peer(connection) != peer or verify_endpoint() is not True:
                fail()

        with hold_authority(peer) as (current, verify_current):
            if not callable(verify_current):
                fail()

            def verify():
                verify_connection()
                if verify_current(current) is not True:
                    fail()
                verify_peer()

            identity = _packet(current)
            if len(identity) > _MAX_IDENTITY:
                fail()
            verify()
            _write(connection, len(identity).to_bytes(2, 'big') + identity, deadline)
            checks = 0
            while True:
                request = _read(connection, 1, deadline)
                if request == _FINISH and checks:
                    verify()
                    break
                if request != _CHECK or checks >= _MAX_CHECKS:
                    fail()
                verify()
                _write(connection, _AUTHORIZED, deadline)
                checks += 1
        # A failed final custody check must stop the completion reply.
        verify_connection()
        _write(connection, _AUTHORIZED, deadline)


@contextmanager
def hold_health_authority(connection, root_pid, stage_sha256, verify_endpoint):
    """Hold and recheck only a health identity from the expected Root process."""
    if not (type(root_pid) is int and root_pid > 0 and hash_value(stage_sha256) and callable(verify_endpoint)):
        fail()
    deadline = time.monotonic() + _TIMEOUT
    peer = root_pid, 0, 0

    def verify_root():
        if proof._peer(connection) != peer or verify_endpoint() is not True:
            fail()

    verify_root()
    size = int.from_bytes(_read(connection, 2, deadline), 'big')
    if not 0 < size <= _MAX_IDENTITY:
        fail()
    data = _read(connection, size, deadline)
    values = decode(data)
    try:
        identity = _identity(SecondaryTlsHealthIdentity(**values))
    except TypeError:
        fail()
    if identity.stage_sha256 != stage_sha256 or _packet(identity) != data:
        fail()

    def request(operation):
        verify_root()
        _write(connection, operation, deadline)
        if _read(connection, 1, deadline) != _AUTHORIZED:
            fail()
        verify_root()

    def verify_identity(expected):
        if type(expected) is not SecondaryTlsHealthIdentity or expected != identity:
            fail()
        request(_CHECK)

    verify_identity(identity)
    yield identity, verify_identity
    request(_FINISH)


def run_pre_cas_probe(listener, directory, connect_authority, root_pid, stage_sha256, verify_endpoint):
    """Run one authenticated TLS-only probe for the pending phase."""
    if not callable(connect_authority):
        fail()
    with (closing(connect_authority()) as connection,
          hold_health_authority(connection, root_pid, stage_sha256, verify_endpoint) as (current, verify)):
        serve_tls_health_once(listener, directory, current, verify)
