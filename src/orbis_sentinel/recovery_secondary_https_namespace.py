"""Observe a separately named HTTPS staging generation without selecting it.

This observer validates private retained bytes and can verify public issuer
trust. Provider approval and service activation are separate decisions.
"""

from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, field
import os
from pathlib import Path
import subprocess
import time
from urllib.parse import urlsplit

from .writer_journal import directory_entries
from . import host_source_publication as publisher, recovery_https_install as retained
from .bootstrap_source import PrivateDirectory, PrivateFile, digest, encoded, fail, hash_value
from .recovery_backend_tls import _public_authority
from .recovery_https_edge import (
    LOCAL_UPSTREAM_PORT, SECONDARY_PRINCIPAL, TAILSCALE_BIND, TAILSCALE_INGRESS, loopback_ingress, profile,
)
from .recovery_worker_provision import _subdirectory


NAME = 'tailscale-secondary'
STATE = publisher.STATE / 'recovery-secondary-https'
STAGE = 'orbis.sentinel-recovery-secondary-https-stage.v1'
FILES = {'stage.json', 'profile.json', 'chain.pem', 'key.pem', 'facts.json'}


@dataclass(frozen=True)
class SecondaryHttpsNamespace:
    name: str
    state: Path
    environment: Path
    service: str
    socket: str
    principal: str
    descriptor: str


def namespace(name):
    """The one explicit secondary name has fixed paths, never caller paths."""
    if type(name) is not str or name != NAME:
        fail()
    primary, secondary = retained.STATE, STATE
    if (not secondary.is_absolute() or primary == secondary
            or primary in secondary.parents or secondary in primary.parents):
        fail()
    return SecondaryHttpsNamespace(NAME, STATE, Path('/etc/orbis-sentinel/recovery-secondary-https.env'),
                                  'orbis-sentinel-recovery-secondary-https.service',
                                  'orbis-sentinel-recovery-secondary-https.socket',
                                  SECONDARY_PRINCIPAL, 'recovery-secondary-https')


@dataclass(frozen=True)
class StagedSecondaryHttps:
    namespace: SecondaryHttpsNamespace
    generation: str
    installation_id: str
    origin: str
    upstream_port: int
    stage_sha256: str
    profile_sha256: str
    certificate_sha256: str
    chain_sha256: str
    leaf_expires_at_sec: int
    public_trust_verified: bool = False
    activation_verified: bool = False
    _check: object = field(default=None, repr=False, compare=False)

    def verify(self):
        self._check()


def _verify_public_chain(chain, hostname):
    leaf, *intermediates = retained._certificates(chain)
    arguments = [retained.SSL_TOOL, 'verify', '-x509_strict', '-purpose', 'sslserver', '-verify_hostname', hostname]
    descriptors = ()
    with ExitStack() as resources:
        if intermediates:
            descriptor, paths = resources.enter_context(_public_authority(b''.join(intermediates)))
            arguments.extend(('-untrusted', f'{paths}/{descriptor}'))
            descriptors = (descriptor,)
        result = subprocess.run(arguments, input=leaf, capture_output=True, env=retained.CONTROL_ENV,
                                timeout=12, check=False, pass_fds=descriptors)
    if (result.returncode != 0 or len(result.stdout) > 16384 or len(result.stderr) > 8192
            or not result.stdout.rstrip().endswith(b': OK')):
        fail()


@contextmanager
def hold_staged_secondary_https(name, generation, stage_sha256, predecessor, verify_primary, *,
                                verify_public=False, selected=False):
    """Check a private staging receipt against actual bytes and local predecessor.

    The expected stage digest identifies a preparatory Root record, not a
    fabricated completed HTTPS activation receipt. Public trust may be checked
    against the system CA store before a review of provider ownership and activation.
    An already selected certificate remains eligible through its actual expiry.
    """
    publisher._root()
    scope = namespace(name)
    if (not hash_value(generation) or not hash_value(stage_sha256)
            or type(predecessor) is not retained.LocalRecoveryPredecessor
            or not callable(verify_primary) or type(verify_public) is not bool or type(selected) is not bool):
        fail()
    primary = asdict(predecessor)
    if not all(hash_value(value) for value in primary.values()):
        fail()
    active = False
    with (PrivateDirectory(scope.state) as root, _subdirectory(root, 'generations') as generations,
          _subdirectory(generations, generation) as directory,
          PrivateFile(directory, 'stage.json', 4096) as staged,
          PrivateFile(directory, 'profile.json', 2048) as profile_source,
          PrivateFile(directory, 'facts.json', 4096) as fact_source,
          PrivateFile(directory, 'chain.pem', retained.MAX_CHAIN) as chain,
          PrivateFile(directory, 'key.pem', retained.MAX_KEY) as key):
        public = profile(profile_source.body)
        facts = retained._canonical(fact_source.body)
        record = retained._canonical(staged.body)
        expected = {'schema': STAGE, 'namespace': NAME, 'generation': generation,
                    'installationId': predecessor.installation_id,
                    'primaryPredecessorSha256': digest(encoded(primary)),
                    'profileSha256': digest(profile_source.body), 'factsSha256': digest(fact_source.body),
                    'chainSha256': digest(chain.body), 'keySha256': digest(key.body)}
        if (digest(staged.body) != stage_sha256 or record != expected
                or loopback_ingress(public['origin']) != TAILSCALE_INGRESS
                or public['bind'] != TAILSCALE_BIND or public['allow'] != '127.0.0.0/8'
                or public['upstreamPort'] == LOCAL_UPSTREAM_PORT
                or generation in (predecessor.anchor_generation, predecessor.active_generation)):
            fail()
        active = True

        def verify():
            expiry = facts.get('leafExpiresAtSec')
            if (not active or verify_primary() != predecessor
                    or (verify_public and (type(expiry) is not int or time.time() >= expiry))):
                fail()
            for owner in (root, generations, directory):
                owner.verify()
            for pinned in (staged, profile_source, fact_source, chain, key):
                pinned.verify()
            if set(directory_entries(directory.fd)) != FILES:
                fail()

        try:
            verify()
            hostname = urlsplit(public['origin']).hostname
            retained._leaf_scope(retained._certificates(chain.body)[0], hostname)
            retained._ssl('x509', '-noout', '-checkend', '0' if selected else '86400', value=chain.body)
            # This existing reader checks canonical profile/facts, exact leaf,
            # chain, key correspondence, expiry metadata and TLS context loading.
            # It creates no derived certificate files and changes no selector.
            request = {'schema': retained.TAILSCALE_REQUEST, 'mode': 'import', 'profile': public}
            retained._validate_retained(directory, request, facts)
            if facts['certificateSha256'] == predecessor.certificate_sha256:
                fail()
            if verify_public:
                _verify_public_chain(chain.body, hostname)
            verify()
            result = StagedSecondaryHttps(scope, generation, predecessor.installation_id,
                                         public['origin'], public['upstreamPort'], stage_sha256,
                                         digest(profile_source.body), facts['certificateSha256'],
                                         facts['chainSha256'], facts['leafExpiresAtSec'],
                                         public_trust_verified=verify_public, _check=verify)
            yield result
            verify()
        finally:
            active = False
