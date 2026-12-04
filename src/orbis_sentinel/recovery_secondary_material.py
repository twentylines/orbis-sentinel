"""Prepare inert mTLS material for an unapproved secondary recovery route."""

from dataclasses import asdict, dataclass
from urllib.parse import urlsplit

from . import host_source_publication as publisher, recovery_backend_tls as material
from .bootstrap_source import PrivateDirectory, PrivateFile, digest, encoded, fail, hash_value
from .recovery_https_edge import LOCAL_UPSTREAM_PORT, profile
from .recovery_https_install import LocalRecoveryPredecessor, _tailscale_input
from .recovery_worker_provision import _subdirectory


@dataclass(frozen=True)
class ProvisionalSecondaryPair:
    pair_id: str
    pair_sha256: str
    client_leaf_sha256: str


def pair_binding(operation, package_sha256, predecessor, public, tailscale):
    staged = {
        'schema': material.SECONDARY_STAGE, 'operationId': operation,
        'installationId': predecessor['installation_id'], 'origin': public['origin'],
        'listenPort': public['upstreamPort'], 'packageSha256': package_sha256,
        'primaryPredecessorSha256': digest(encoded(predecessor)),
        'tailscaleBindingSha256': digest(encoded(tailscale)), 'profileSha256': digest(encoded(public)),
        'setupSha256': predecessor['setup_sha256'], 'primaryPairSha256': predecessor['primary_pair_sha256'],
    }
    return {**staged, 'pairId': digest(encoded(staged))}


def prepare_provisional_pair(*, operation, package_sha256, predecessor, provisioning, listen_port,
                             verify_primary, primary_public_keys, expected_sha256=None):
    """Create only separate pair files; the final review and approval are still required."""
    publisher._root()
    if (type(predecessor) is not LocalRecoveryPredecessor or not hash_value(operation)
            or not hash_value(package_sha256) or not callable(verify_primary)
            or type(primary_public_keys) is not frozenset or len(primary_public_keys) != 3
            or not all(hash_value(value) for value in primary_public_keys)
            or type(provisioning) is not dict or type(listen_port) is not int):
        fail()
    local = asdict(predecessor)
    if not all(hash_value(value) for value in local.values()):
        fail()
    default_profile, tailscale = _tailscale_input(provisioning)
    public = profile(encoded({**default_profile, 'upstreamPort': listen_port}))
    if listen_port in (LOCAL_UPSTREAM_PORT, tailscale['relayPort'], urlsplit(public['origin']).port):
        fail()
    binding = pair_binding(operation, package_sha256, local, public, tailscale)
    pair_id = binding['pairId']

    def check():
        if verify_primary() != predecessor:
            fail()

    check()
    pair_sha = material._prepare_generation(binding, check, expected_sha=expected_sha256,
                                             forbidden_keys=primary_public_keys)
    with (PrivateDirectory(material.SECONDARY_LISTENER_ROOT) as root, _subdirectory(root, pair_id) as directory,
          PrivateFile(directory, material.MANIFEST, 16384) as manifest):
        value = material._document(manifest.body)
        client = value.get('client')
        if (digest(manifest.body) != pair_sha or value.get('binding') != binding or type(client) is not dict
                or not hash_value(client.get('leafSha256'))):
            fail()
        check()
        manifest.verify()
        directory.verify()
        root.verify()
        return ProvisionalSecondaryPair(pair_id, pair_sha, client['leafSha256'])
