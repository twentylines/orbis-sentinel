"""Read-only validation of separately retained secondary mTLS material.

Opening an approved listener requires independently reobserved provision and
the exact retained private material. This module does not bind a socket.
"""

from contextlib import contextmanager
from dataclasses import dataclass, field

from . import recovery_backend_tls as tls
from .bootstrap_source import PrivateDirectory, PrivateFile, digest, fail, hash_value
from .recovery_secondary_admission import (
    CurrentSecondaryProvision, SecondaryTransportAdmission, hold_active_transport,
)
from .recovery_secondary_material import pair_binding
from .recovery_worker_provision import _subdirectory


@dataclass(frozen=True)
class VerifiedSecondaryBackend:
    """A material-derived specification usable only inside its held lease."""

    transport: SecondaryTransportAdmission
    generation: str
    material_sha256: str
    server_leaf_sha256: str
    server_name: str
    _peer: tls.ListenerPeer = field(repr=False, compare=False)
    _check: object = field(repr=False, compare=False)

    def verify(self):
        self._check()

    @property
    def peer(self):
        self.verify()
        return self._peer


@contextmanager
def hold_secondary_backend(verify_current, generation):
    """Derive a matching peer from actual pinned material and a fresh Root lease.

    The caller supplies independent live source verification, never an admission
    value or certificate digest to echo. Initial generations only: renewal needs
    its own namespace/selection writer before this can follow successors.
    """
    if not callable(verify_current) or not hash_value(generation):
        fail()
    observation = {'current': None, 'observe': None, 'alive': False}

    @contextmanager
    def held_source():
        with verify_current() as observe:
            if not callable(observe):
                fail()
            observation['observe'] = observe

            def fresh():
                current = observe()
                if type(current) is not CurrentSecondaryProvision:
                    fail()
                if observation['current'] is None:
                    observation['current'] = current
                elif current != observation['current']:
                    fail()
                return current

            yield fresh

    with (hold_active_transport(held_source) as admitted,
          PrivateDirectory(tls.SECONDARY_LISTENER_ROOT) as root, _subdirectory(root, generation) as directory,
          PrivateFile(directory, tls.MANIFEST, 16384) as manifest):
        if type(admitted) is not SecondaryTransportAdmission:
            fail()
        material = digest(manifest.body)
        plan = tls._document(observation['current'].review)
        owner = pair_binding(plan['operationId'], plan['packageSha256'], plan['localPredecessor'],
                             plan['tailscaleProfile'], plan['tailscaleBinding'])
        record = tls._document(manifest.body)
        if (material != admitted.remote_pair_sha256 or record.get('binding') != owner
                or owner['pairId'] != generation or owner['origin'] != admitted.admission.origin
                or owner['installationId'] != admitted.admission.installation
                or owner['setupSha256'] != admitted.admission.setup_sha256
                or owner['primaryPairSha256'] != admitted.admission.primary_pair_sha256
                or owner['listenPort'] != admitted.port
                or admitted.address != '127.0.0.1'
                or material == admitted.admission.primary_pair_sha256):
            fail()
        with tls._open_listener_generation(owner, generation) as peer:
            if (type(peer) is not tls.ListenerPeer or peer.pair_sha256 != material
                    or peer._client != admitted.client_leaf_sha256):
                fail()
            observed_server = record['server']['leafSha256']
            observation['alive'] = True

            def verify():
                if not observation['alive']:
                    fail()
                root.verify()
                directory.verify()
                manifest.verify()
                peer.verify()
                current = observation['observe']()
                if (type(current) is not CurrentSecondaryProvision or current != observation['current']
                        or current.remote_pair_sha256 != material):
                    fail()

            verified = VerifiedSecondaryBackend(admitted, generation, material, observed_server,
                                                 peer._server_name, peer, verify)
            try:
                verify()
                yield verified
                verify()
            finally:
                observation['alive'] = False
