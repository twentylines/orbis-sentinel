"""Build a scoped edge client from the exact approved secondary mTLS pair.

This module reads protected material only. It writes no credential export,
binds no socket, activates no service and has no deployed entrypoint.
"""

from contextlib import contextmanager
from dataclasses import dataclass, field
import os
import ssl
import sys

from . import host_source_publication as publisher, recovery_backend_tls as material
from .bootstrap_source import PrivateDirectory, PrivateFile, digest, fail, hash_value
from .recovery_https_edge import BackendTLS
from .recovery_secondary_backend import hold_secondary_backend
from .recovery_worker_provision import _subdirectory


@dataclass(frozen=True)
class SecondaryEdgeClient:
    """Only public binding metadata is printable; TLS/key custody stays private."""

    origin: str
    address: str
    port: int
    pair_sha256: str
    server_name: str
    server_leaf_sha256: str
    client_leaf_sha256: str
    _backend: BackendTLS = field(repr=False, compare=False)
    _verify: object = field(repr=False, compare=False)

    def verify(self):
        self._verify()

    @property
    def backend(self):
        self.verify()
        return self._backend


@contextmanager
def hold_secondary_edge_client(verify_current, generation):
    """Validate both roles and hold Root approval while using a normal BackendTLS.

    No credential bytes or expected fingerprints are supplied by the caller.
    The existing backend reader derives them from the actual protected pair and
    independently checks current external/local approval. The normal BackendTLS
    handshake, hostname verification and exact server pin remain authoritative.
    """
    publisher._root()
    if not callable(verify_current) or not hash_value(generation):
        fail()
    active = False
    with (hold_secondary_backend(verify_current, generation) as observed,
          PrivateDirectory(material.SECONDARY_LISTENER_ROOT) as listener_root,
          _subdirectory(listener_root, generation) as listener,
          PrivateFile(listener, material.MANIFEST, 16384) as manifest):
        record = material._document(manifest.body)
        if digest(manifest.body) != observed.material_sha256:
            fail()
        owner = record['binding']
        # Existing code validates both private keys, both leaves, the CA, exact
        # role extensions, serials, validity and complete role inventories.
        with (material._held_generation(owner, generation, observed.material_sha256) as pair,
              PrivateDirectory(material.SECONDARY_AUTHORITY_ROOT) as authority_root,
              _subdirectory(authority_root, generation) as authority,
              PrivateFile(authority, 'ca.pem', material.MAX_CERT) as ca,
              PrivateFile(authority, 'client.pem', material.MAX_CERT) as client,
              PrivateFile(authority, 'client-key.pem', material.MAX_KEY) as key):
            actual = pair.manifest
            transport = observed.transport
            if (actual != record or actual['binding']['schema'] != material.SECONDARY_STAGE
                    or actual['binding']['pairId'] != generation
                    or actual['binding']['origin'] != transport.admission.origin
                    or actual['binding']['listenPort'] != transport.port
                    or actual['client']['leafSha256'] != transport.client_leaf_sha256
                    or actual['server']['leafSha256'] != observed.server_leaf_sha256
                    or material._server_name(actual['binding']) != observed.server_name
                    or digest(ca.body) != actual['client']['caFileSha256']
                    or digest(client.body) != actual['client']['certificateSha256']
                    or digest(key.body) != pair.client_key_sha):
                fail()
            active = True

            def verify():
                if not active:
                    fail()
                observed.verify()
                pair.verify()
                for directory in (listener_root, listener, authority_root, authority):
                    directory.verify()
                for pinned in (manifest, ca, client, key):
                    pinned.verify()

            verify()
            backend = BackendTLS(ca.body.decode('ascii'), observed.server_leaf_sha256)
            backend._server_name = observed.server_name
            backend._tls.verify_flags |= ssl.VERIFY_X509_STRICT
            descriptors = '/proc/self/fd' if sys.platform == 'linux' else '/dev/fd'
            for pinned in (client, key):
                os.lseek(pinned.fd, 0, os.SEEK_SET)
            backend._tls.load_cert_chain(f'{descriptors}/{client.fd}', f'{descriptors}/{key.fd}')
            verify()

            # Guard only this exact instance; leave the stock class and every
            # primary/default client unchanged, and delegate TLS to its method.
            authenticate = backend.authenticate

            def authenticate_held(connection):
                verify()
                secured = authenticate(connection)
                try:
                    verify()
                    return secured
                except BaseException:
                    secured.close()
                    raise

            backend.authenticate = authenticate_held
            result = SecondaryEdgeClient(transport.admission.origin, transport.address, transport.port,
                                         observed.material_sha256, observed.server_name,
                                         observed.server_leaf_sha256, transport.client_leaf_sha256,
                                         backend, verify)
            try:
                yield result
                verify()
            finally:
                active = False
