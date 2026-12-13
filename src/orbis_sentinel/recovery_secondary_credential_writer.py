"""Write separately approved, immutable secondary Edge credentials."""

from dataclasses import asdict, dataclass
import fcntl
import os

from .writer_journal import directory_entries
from . import host_source_publication as publisher, recovery_backend_tls as tls
from . import recovery_https_install as retained, recovery_secondary_credentials as credentials
from .bootstrap_source import PrivateDirectory, PrivateFile, digest, encoded, fail, hash_value
from .recovery_secondary_admission import hold_secondary_launch_approval
from .recovery_secondary_backend import hold_secondary_backend
from .recovery_secondary_https_namespace import NAME, StagedSecondaryHttps, namespace
from .recovery_secondary_material import pair_binding
from .recovery_worker_provision import _subdirectory


LAUNCH = 'orbis.sentinel-recovery-secondary-launch.v1'


@dataclass(frozen=True)
class SecondaryCredentialAuthority:
    """Independently retained Root approval to prepare a matched service envelope."""

    approval_sha256: str
    admission_sha256: str
    activation_receipt_sha256: str
    public_trust_receipt_sha256: str
    public_stage_sha256: str


def prepare_secondary_edge_credentials(staged, backend_generation, verify_current, hold_authority):
    """Retain exact files without installing a unit or exposing a relay."""
    publisher._root()
    if (type(staged) is not StagedSecondaryHttps or staged.namespace != namespace(NAME)
            or staged.public_trust_verified is not True or not callable(hold_authority)):
        fail()
    with (hold_authority() as observe, hold_secondary_backend(verify_current, backend_generation) as observed):
        if not callable(observe):
            fail()
        approved = observe()
        transport = observed.transport
        if (type(approved) is not SecondaryCredentialAuthority
                or not all(hash_value(value) for value in asdict(approved).values())
                or approved.approval_sha256 != transport.approval_sha256
                or approved.admission_sha256 != transport.admission.receipt_sha256
                or approved.public_stage_sha256 != staged.stage_sha256
                or (staged.generation, staged.profile_sha256, staged.certificate_sha256, staged.upstream_port,
                    staged.origin, staged.installation_id)
                != (transport.public_generation, transport.public_profile_sha256, transport.public_certificate_sha256,
                    transport.port, transport.admission.origin, transport.admission.installation)):
            fail()

        def check():
            staged.verify()
            observed.verify()
            if observe() != approved:
                fail()

        check()
        fields = {'activationReceiptSha256': approved.activation_receipt_sha256,
                  'approvalSha256': approved.approval_sha256, 'publicTrustReceiptSha256': approved.public_trust_receipt_sha256}
        files = _material(staged, observed.generation, observed.material_sha256, transport.relay_port, fields, check)
        return _retain_bundle(staged, files, fields, check)


def prepare_secondary_launch_credentials(staged, operation, approval_sha256, verify_current):
    """Prepare a local HTTPS launch from held approval before exposing remote recovery."""
    publisher._root()
    if (type(staged) is not StagedSecondaryHttps or staged.namespace != namespace(NAME)
            or staged.public_trust_verified is not True or staged.activation_verified is not False):
        fail()
    with hold_secondary_launch_approval(operation, approval_sha256, verify_current) as (approved, verify_approval):
        review = retained._canonical(approved.review)
        remote = review['remoteObservation']
        if (remote['generation'], remote['receiptSha256'], remote['profileSha256'], remote['certificateSha256'],
                review['localPredecessor']['installation_id'], review['tailscaleProfile']['origin'],
                review['backendEndpoint']['port']) != (
                staged.generation, staged.stage_sha256, staged.profile_sha256, staged.certificate_sha256,
                staged.installation_id, staged.origin, staged.upstream_port):
            fail()
        binding = pair_binding(operation, review['packageSha256'], review['localPredecessor'],
                               review['tailscaleProfile'], review['tailscaleBinding'])
        generation, pair_sha256 = binding['pairId'], approved.remote_pair_sha256
        launch = encoded({'schema': LAUNCH, 'operationId': operation, 'packageSha256': review['packageSha256'],
                          'approvalSha256': approval_sha256, 'reviewSha256': digest(approved.review),
                          'publicGeneration': staged.generation, 'publicStageSha256': staged.stage_sha256,
                          'publicCertificateSha256': staged.certificate_sha256,
                          'backendGeneration': generation, 'backendPairSha256': pair_sha256})
        fields = {'activationReceiptSha256': digest(launch), 'approvalSha256': approval_sha256,
                  'publicTrustReceiptSha256': staged.stage_sha256}

        def check():
            verify_approval()
            staged.verify()

        with tls._held_generation(binding, generation, pair_sha256) as backend:
            if backend.manifest['client']['leafSha256'] != review['backendEndpoint']['clientLeafSha256']:
                fail()
            check()
            files = _material(staged, generation, pair_sha256, review['tailscaleBinding']['relayPort'], fields, check)
            with (PrivateDirectory(staged.namespace.state) as root,
                  _subdirectory(root, 'launch-authorizations', create=True) as authorizations):
                fcntl.flock(authorizations.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                name = f'{operation}.json'
                retained._exact_component(authorizations, name, launch)
                with PrivateFile(authorizations, name, 4096) as record:
                    def check_launch():
                        check()
                        backend.verify()
                        root.verify()
                        authorizations.verify()
                        record.verify()
                        if record.body != launch:
                            fail()

                    return _retain_bundle(staged, files, fields, check_launch)


def _retain_bundle(staged, files, fields, check):
    envelope_sha256 = digest(files['secondary-backend-envelope'])
    with (PrivateDirectory(staged.namespace.state) as root,
          _subdirectory(root, 'credential-bundles', create=True) as bundles):
        fcntl.flock(bundles.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with _subdirectory(bundles, envelope_sha256, create=True) as directory:
            names = set(files)
            if set(directory_entries(directory.fd)) - names - {'.' + name + '.pending' for name in names}:
                fail()
            for name, body in files.items():
                check()
                retained._exact_component(directory, name, body)
            if set(directory_entries(directory.fd)) != set(credentials.CREDENTIALS):
                fail()
            directory.verify()
            bundles.verify()
            root.verify()
    check()
    return credentials.SecondaryEdgeActivationProof(envelope_sha256, fields['activationReceiptSha256'],
                                                    fields['approvalSha256'], fields['publicTrustReceiptSha256'])


def _material(staged, generation, pair_sha256, relay_port, fields, check):
    with (PrivateDirectory(staged.namespace.state) as root, _subdirectory(root, 'generations') as generations,
          _subdirectory(generations, staged.generation) as public,
          PrivateFile(public, 'profile.json', 2048) as profile,
          PrivateFile(public, 'chain.pem', retained.MAX_CHAIN) as chain,
          PrivateFile(public, 'key.pem', retained.MAX_KEY) as key,
          PrivateDirectory(tls.SECONDARY_LISTENER_ROOT) as listener_root,
          _subdirectory(listener_root, generation) as listener,
          PrivateFile(listener, tls.MANIFEST, 16384) as record,
          PrivateFile(listener, 'server.pem', tls.MAX_CERT) as server,
          PrivateDirectory(tls.SECONDARY_AUTHORITY_ROOT) as authority_root,
          _subdirectory(authority_root, generation) as authority,
          PrivateFile(authority, 'ca.pem', tls.MAX_CERT) as ca,
          PrivateFile(authority, 'client.pem', tls.MAX_CERT) as client,
          PrivateFile(authority, 'client-key.pem', tls.MAX_KEY) as client_key):
        manifest = tls._document(record.body)
        if (digest(record.body) != pair_sha256 or digest(profile.body) != staged.profile_sha256
                or digest(chain.body) != staged.chain_sha256):
            fail()
        with tls._held_generation(manifest['binding'], generation, pair_sha256) as private:
            leaf = retained._certificates(chain.body)[0]
            public_key = retained._ssl('pkey', '-passin', 'pass:', '-pubout', value=key.body)
            public_der = retained._ssl('pkey', '-pubin', '-outform', 'DER', value=public_key)
            if (retained._certificate_sha(leaf) != staged.certificate_sha256
                    or retained._certificate_key(leaf) != public_key or digest(public_der) in private.public_keys
                    or private.manifest != manifest or digest(client_key.body) != private.client_key_sha
                    or digest(server.body) != manifest['server']['certificateSha256']
                    or digest(client.body) != manifest['client']['certificateSha256']
                    or digest(ca.body) != manifest['client']['caFileSha256']):
                fail()
            public_dates = tls._validity(leaf)
            before = max(public_dates[0], manifest['caNotBeforeSec'], manifest['server']['notBeforeSec'],
                         manifest['client']['notBeforeSec'])
            after = min(public_dates[1], manifest['caNotAfterSec'], manifest['server']['notAfterSec'],
                        manifest['client']['notAfterSec'])
            tls._current(before, after)
            envelope = {
                'schema': credentials.SCHEMA, 'role': 'secondary', 'phase': 'active', 'origin': staged.origin,
                **fields, 'publicGeneration': staged.generation,
                'profileSha256': staged.profile_sha256, 'publicChainSha256': staged.chain_sha256,
                'publicLeafSha256': staged.certificate_sha256, 'publicKeySha256': digest(public_key),
                'backendAddress': '127.0.0.1', 'backendPort': staged.upstream_port, 'relayPort': relay_port,
                'backendGeneration': generation, 'backendPairSha256': pair_sha256,
                'backendServerName': tls._server_name(manifest['binding']),
                'backendServerLeafSha256': manifest['server']['leafSha256'],
                'backendCaFileSha256': digest(ca.body), 'backendClientLeafSha256': manifest['client']['leafSha256'],
                'backendClientFileSha256': digest(client.body), 'backendClientKeySha256': digest(client_key.body),
                'notBeforeSec': before, 'notAfterSec': after,
            }
            files = {'secondary-edge-profile': profile.body, 'secondary-edge-chain': chain.body,
                     'secondary-edge-key': key.body, 'secondary-backend-envelope': encoded(envelope),
                     'secondary-backend-pair': record.body, 'secondary-backend-ca': ca.body,
                     'secondary-backend-server': server.body, 'secondary-backend-client': client.body,
                     'secondary-backend-client-key': client_key.body}
            if (set(envelope) != credentials.ENVELOPE_FIELDS
                    or any(not 0 < len(body) <= credentials.CREDENTIALS[name] for name, body in files.items())):
                fail()
            private.verify()
            for pinned in (profile, chain, key, record, server, ca, client, client_key):
                pinned.verify()
            check()
            return files
