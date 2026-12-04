"""Prepare an inert, separately verified HTTPS generation for the dedicated node."""

from dataclasses import asdict
import fcntl
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from . import host_source_publication as publisher, recovery_https_install as retained
from . import recovery_secondary_https_namespace as secondary, recovery_tailscale as tailscale
from .bootstrap_source import PrivateDirectory, PrivateFile, create_file, digest, encoded, fail, hash_value
from .recovery_backend_tls import _make_role_root
from .recovery_https_edge import LOCAL_UPSTREAM_PORT, profile
from .recovery_worker_provision import _subdirectory


def stage_generation(operation, package_sha256, predecessor, binding, public):
    return digest(encoded({'operationId': operation, 'packageSha256': package_sha256,
                           'predecessor': predecessor, 'tailscale': binding, 'profile': public}))


def prepare_secondary_https(*, operation, package_sha256, predecessor, provisioning, listen_port, verify_primary):
    """Check the exact node and both TLS roles without selecting a live route."""
    publisher._root()
    if (not hash_value(operation) or not hash_value(package_sha256)
            or type(predecessor) is not retained.LocalRecoveryPredecessor or not callable(verify_primary)
            or type(provisioning) is not dict or type(listen_port) is not int or listen_port == LOCAL_UPSTREAM_PORT):
        fail()
    local = asdict(predecessor)
    if not all(hash_value(value) for value in local.values()):
        fail()
    requested, binding = retained._tailscale_input(provisioning)
    public = profile(encoded({**requested, 'upstreamPort': listen_port}))
    tailscale.validate_transport_binding(binding, public)
    namespace = secondary.namespace(secondary.NAME)
    generation = stage_generation(operation, package_sha256, local, binding, public)
    if generation in (predecessor.anchor_generation, predecessor.active_generation):
        fail()

    def check_primary():
        if verify_primary() != predecessor:
            fail()

    check_primary()
    _make_role_root(namespace.state)
    with (PrivateDirectory(namespace.state) as root,
          _subdirectory(root, 'generations', create=True) as generations):
        fcntl.flock(generations.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            os.stat(generation, dir_fd=generations.fd, follow_symlinks=False)
        except FileNotFoundError:
            _stage(generations, generation, namespace, local, public, binding, check_primary)
        with (_subdirectory(generations, generation) as directory,
              PrivateFile(directory, 'stage.json', 4096) as terminal):
            stage_sha256 = digest(terminal.body)
            with secondary.hold_staged_secondary_https(secondary.NAME, generation, stage_sha256,
                    predecessor, verify_primary, verify_public=True) as observed:
                if observed.profile_sha256 != digest(encoded(public)):
                    fail()
                tailscale.verify_transport_binding(binding, public)
                observed.verify()
                terminal.verify()
                generations.verify()
                root.verify()
        return generation, stage_sha256


def _stage(generations, generation, namespace, local, public, binding, check_primary):
    chain, key = tailscale.split_certificate_pair(tailscale.request_recovery_certificate(binding, public))
    leaf = retained._certificates(chain)[0]
    hostname = urlsplit(public['origin']).hostname
    retained._leaf_scope(leaf, hostname)
    retained._ssl('x509', '-noout', '-checkend', '86400', value=leaf)
    secondary._verify_public_chain(chain, hostname)
    leaf_sha256 = retained._certificate_sha(leaf)
    if leaf_sha256 == local['certificate_sha256']:
        fail()
    facts = {'certificateSha256': leaf_sha256, 'publicKeySha256': digest(retained._certificate_key(leaf)),
             'chainSha256': digest(chain), 'trustSha256': None, 'leafExpiresAtSec': retained._certificate_expiry(leaf)}
    profile_body, facts_body = encoded(public), encoded(facts)
    stage = encoded({'schema': secondary.STAGE, 'namespace': namespace.name, 'generation': generation,
                     'installationId': local['installation_id'], 'primaryPredecessorSha256': digest(encoded(local)),
                     'profileSha256': digest(profile_body), 'factsSha256': digest(facts_body),
                     'chainSha256': digest(chain), 'keySha256': digest(key)})
    with TemporaryDirectory(prefix='.preparing-', dir=generations.path) as temporary:
        name = Path(temporary).name
        with _subdirectory(generations, name) as staged:
            for filename, body in (('profile.json', profile_body), ('chain.pem', chain),
                                   ('key.pem', key), ('facts.json', facts_body), ('stage.json', stage)):
                create_file(staged, filename, body)
            retained._validate_retained(staged, {'schema': retained.TAILSCALE_REQUEST, 'mode': 'import',
                                                'profile': public}, facts)
            staged.verify()
            generations.verify()
            tailscale.verify_transport_binding(binding, public)
            check_primary()
            os.rename(name, generation, src_dir_fd=generations.fd, dst_dir_fd=generations.fd)
            os.fsync(generations.fd)
