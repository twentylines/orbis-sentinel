"""A one-shot secondary certificate handshake with no application protocol."""

from contextlib import ExitStack
from dataclasses import dataclass
from ipaddress import IPv4Address
import os
import socket
import ssl
import stat
import sys
import time
from urllib.parse import urlsplit

from . import host_source_publication as publisher, recovery_https_edge as edge, recovery_https_install as retained
from .bootstrap_source import digest, fail, hash_value, mount_id, seal
from .recovery_secondary_credentials import _inventory, _private_access


HEALTH_SERVICE = 'orbis-sentinel-secondary-check.service'
HEALTH_DESCRIPTOR = 'recovery-secondary-tls-health'
HEALTH_PORT = 46391
_CREDENTIALS = {'secondary-edge-chain': retained.MAX_CHAIN, 'secondary-edge-key': retained.MAX_KEY}
_TIMEOUT = 2


@dataclass(frozen=True)
class SecondaryTlsHealthIdentity:
    origin: str
    stage_sha256: str
    leaf_sha256: str
    chain_sha256: str
    key_sha256: str
    listener_inode: int


def _read_only(directory):
    return bool(os.fstatvfs(directory).f_flag & os.ST_RDONLY)


def _directory(directory):
    info = os.fstat(directory)
    if (not stat.S_ISDIR(info.st_mode) or not _private_access(directory, info, 0o5)
            or not _read_only(directory) or _inventory(directory) != set(_CREDENTIALS)):
        fail()
    return seal(info)


def _socket_identity(listener):
    info = os.fstat(listener.fileno())
    return info.st_mode, info.st_ino, listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)


def _listener(listener, identity, port):
    mode, inode, listening = _socket_identity(listener)
    if (listener.family != socket.AF_INET or listener.type != socket.SOCK_STREAM
            or not stat.S_ISSOCK(mode) or inode != identity.listener_inode or listening != 1
            or listener.getsockname() != (edge.TAILSCALE_BIND, port)):
        fail()


def _timeout(connection, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        fail()
    connection.settimeout(remaining)


def health_port(origin):
    if edge.loopback_ingress(origin) != edge.TAILSCALE_INGRESS or urlsplit(origin).port == HEALTH_PORT:
        fail()
    return HEALTH_PORT


def observe_tls_health(origin):
    """Make an independent trusted hostname handshake to the fixed local listener."""
    publisher._root()
    port = health_port(origin)
    reviewed = urlsplit(origin)
    context = publisher._tls()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
        connection.settimeout(_TIMEOUT)
        connection.connect((edge.TAILSCALE_BIND, port))
        with context.wrap_socket(connection, server_hostname=reviewed.hostname) as secured:
            leaf = secured.getpeercert(binary_form=True)
            if not leaf or secured.version() not in ('TLSv1.2', 'TLSv1.3'):
                fail()
            return digest(leaf)


def serve_tls_health_once(listener, directory, identity, verify_pending):
    """Borrow a pinned listener and only its two isolated server credentials.

    The caller must hold signed pending launch authority through
    verify_pending(identity). This interface has no CLI, broker response, or admission
    effect. It accepts one connection within a shared deadline and closes
    immediately after the handshake. It never reads or writes application data.
    """
    if (type(identity) is not SecondaryTlsHealthIdentity or not callable(verify_pending)
            or type(identity.origin) is not str or edge.loopback_ingress(identity.origin) != edge.TAILSCALE_INGRESS
            or not all(hash_value(value) for value in
                       (identity.stage_sha256, identity.leaf_sha256, identity.chain_sha256, identity.key_sha256))
            or type(identity.listener_inode) is not int or identity.listener_inode <= 0):
        fail()
    origin = urlsplit(identity.origin)
    port = health_port(identity.origin)

    def verify_owner():
        if verify_pending(identity) is False:
            fail()

    verify_owner()
    _listener(listener, identity, port)
    directory_identity = _directory(directory)
    mounted = mount_id(directory)
    with ExitStack() as held:
        files = {}
        for name, limit in _CREDENTIALS.items():
            descriptor, body = edge._credential(directory, name, limit)
            held.callback(os.close, descriptor)
            info = os.fstat(descriptor)
            if (not _private_access(descriptor, info, 0o4) or info.st_dev != directory_identity[0]
                    or mount_id(descriptor) != mounted):
                fail()
            files[name] = descriptor, body, seal(info)
        chain_fd, chain, _ = files['secondary-edge-chain']
        key_fd, key, _ = files['secondary-edge-key']
        if digest(chain) != identity.chain_sha256 or digest(key) != identity.key_sha256:
            fail()
        leaf = retained._certificates(chain)[0]
        retained._leaf_scope(leaf, origin.hostname)
        retained._ssl('x509', '-noout', '-checkend', '0', value=leaf)
        if (retained._certificate_sha(leaf) != identity.leaf_sha256
                or retained._ssl('pkey', '-passin', 'pass:', '-pubout', value=key) != retained._certificate_key(leaf)):
            fail()

        def verify():
            verify_owner()
            _listener(listener, identity, port)
            if _directory(directory) != directory_identity or mount_id(directory) != mounted:
                fail()
            for name, (descriptor, _, stamp) in files.items():
                if (seal(os.fstat(descriptor)) != stamp
                        or seal(os.stat(name, dir_fd=directory, follow_symlinks=False)) != stamp
                        or mount_id(descriptor) != mounted):
                    fail()

        verify()
        prefix = '/proc/self/fd' if sys.platform == 'linux' else '/dev/fd'
        for descriptor in (chain_fd, key_fd):
            os.lseek(descriptor, 0, os.SEEK_SET)
        context = edge.server_context(f'{prefix}/{chain_fd}', f'{prefix}/{key_fd}', origin.hostname)
        context.num_tickets = 0
        context.options |= ssl.OP_NO_TICKET
        verify()
        deadline = time.monotonic() + _TIMEOUT
        previous_timeout = listener.gettimeout()
        try:
            _timeout(listener, deadline)
            connection, peer = listener.accept()
            with connection:
                if not IPv4Address(peer[0]).is_loopback:
                    fail()
                verify()
                with context.wrap_socket(connection, server_side=True, do_handshake_on_connect=False) as secured:
                    _timeout(secured, deadline)
                    secured.do_handshake()
            verify()
        finally:
            listener.settimeout(previous_timeout)
