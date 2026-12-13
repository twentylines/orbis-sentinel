"""Root-only, inert renewal custody for the approved secondary HTTPS identity."""

from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass
import fcntl
import os
import time
from urllib.parse import urlsplit

from .writer_journal import directory_entries
from . import host_source_publication as publisher, recovery_backend_tls as tls
from . import recovery_https_install as retained, recovery_secondary_admission as admission
from . import recovery_secondary_https_namespace as secondary, recovery_secondary_startup as startup
from . import recovery_tailscale as tailscale
from .bootstrap_source import PrivateDirectory, PrivateFile, digest, encoded, fail, hash_value
from .recovery_secondary_https_activation import SecondaryHttpsWitness
from .recovery_secondary_https_stage import stage_generation
from .recovery_secondary_policy import SecondaryPolicyObservation
from .recovery_tailscale_companion_install import hold_running_companion
from .recovery_worker_provision import _subdirectory


DIRECTORY = 'renewal-preflight'
SCHEMA = 'orbis.sentinel-recovery-secondary-renewal-preflight.v1'
RECEIPT = 'preflight.json'
RECORD_FILES = secondary.FILES | {RECEIPT}
LIMITS = {'profile.json': 2048, 'facts.json': 4096, 'stage.json': 4096, RECEIPT: 8192,
          'chain.pem': retained.MAX_CHAIN, 'key.pem': retained.MAX_KEY}


@dataclass(frozen=True)
class RenewalPreflight:
    predecessor_slot: str
    receipt_sha256: str
    generation: str
    stage_sha256: str
    certificate_sha256: str


def _policy(observation, review, transport):
    if type(observation) is not SecondaryPolicyObservation:
        fail()
    configuration, _, _ = tailscale._check_configuration(observation._configuration)
    remote = review['remoteObservation']
    expected_bind = dict(review['tailscaleBinding'])
    if (configuration['schema'] != tailscale.GATED_SCHEMA or encoded(configuration) != observation._configuration
            or configuration['installationId'] != transport.admission.installation
            or configuration['edge'] != {field: remote[field] for field in admission.EDGE_FIELDS}
            or {field: configuration[field] for field in expected_bind} != expected_bind
            or remote['nodeBindingSha256'] != digest(encoded(expected_bind))
            or observation.configuration_sha256 != digest(observation._configuration)
            or (observation.configuration_sha256, observation.node_sha256, observation.policy_sha256) != (
                review['policyConfigurationSha256'], remote['nodeSha256'], remote['policySha256'])):
        fail()
    # The old edge receipt is checked above. Excluding it here allows a future
    # installer to prove the new edge used the same approved administrator scope.
    return digest(encoded({key: value for key, value in configuration.items() if key != 'edge'}))


@contextmanager
def _active(*, inspect_primary, inspect_package, hold_active_edge, hold_current_policy):
    from .recovery_secondary_pair_origin import hold_selected_pair

    publisher._root()
    namespace = secondary.namespace(secondary.NAME)
    with (admission._hold_selected() as (transport, selected_review, verify_admission),
          startup._held_startup_selection() as (selection, launch, review, review_bytes, verify_launch),
          hold_active_edge() as edge, hold_current_policy() as observe_policy,
          PrivateDirectory(namespace.state) as root,
          _subdirectory(root, 'generations') as generations,
          _subdirectory(generations, transport.public_generation) as generation,
          ExitStack() as pins):
        historical = retained.LocalRecoveryPredecessor(**review['localPredecessor'])
        current = inspect_primary()
        startup._require_local_owner(historical, lambda: current)
        package = selection['packageBinding']
        if (review_bytes != selected_review or launch['backendPairSha256'] != transport.remote_pair_sha256
                or launch['publicGeneration'] != transport.public_generation
                or launch['publicCertificateSha256'] != transport.public_certificate_sha256
                or launch['publicStageSha256'] != review['remoteObservation']['receiptSha256']
                or selection['approvalSha256'] != transport.approval_sha256
                or package['packageSha256'] != review['packageSha256'] or inspect_package() != package
                or type(edge) is not SecondaryHttpsWitness
                or (edge.generation, edge.profile_sha256, edge.certificate_sha256, edge.unit_plan_sha256) != (
                    transport.public_generation, transport.public_profile_sha256, transport.public_certificate_sha256,
                    selection['unitPlanSha256'])):
            fail()
        old = {name: pins.enter_context(PrivateFile(generation, name, LIMITS[name])) for name in secondary.FILES}
        profile = review['tailscaleProfile']
        binding = review['tailscaleBinding']
        tailscale.validate_transport_binding(binding, profile)
        primary_sha = digest(encoded(asdict(historical)))
        old_stage = retained._canonical(old['stage.json'].body)
        expected = {
            'schema': secondary.STAGE, 'namespace': secondary.NAME, 'generation': transport.public_generation,
            'installationId': historical.installation_id, 'primaryPredecessorSha256': primary_sha,
            'profileSha256': digest(old['profile.json'].body), 'factsSha256': digest(old['facts.json'].body),
            'chainSha256': digest(old['chain.pem'].body), 'keySha256': digest(old['key.pem'].body),
        }
        facts = retained._canonical(old['facts.json'].body)
        leaf = retained._certificates(old['chain.pem'].body)[0]
        retained._leaf_scope(leaf, urlsplit(profile['origin']).hostname)
        if (old_stage != expected or digest(old['stage.json'].body) != launch['publicStageSha256']
                or old['profile.json'].body != encoded(profile) or expected['profileSha256'] != edge.profile_sha256
                or profile['origin'] != transport.admission.origin
                or retained._certificate_sha(leaf) != edge.certificate_sha256
                or facts.get('certificateSha256') != edge.certificate_sha256):
            fail()
        request = {'schema': retained.TAILSCALE_REQUEST, 'mode': 'import', 'profile': profile}
        retained._validate_retained(generation, request, facts)
        owner, verify_origin = pins.enter_context(hold_selected_pair(review_bytes, transport.remote_pair_sha256))
        if (owner['pairId'] != launch['backendGeneration'] or owner['listenPort'] != transport.port
                or owner['primaryPairSha256'] != transport.admission.primary_pair_sha256):
            fail()
        backend = pins.enter_context(tls._held_generation(owner, launch['backendGeneration'], transport.remote_pair_sha256))
        if backend.manifest['client']['leafSha256'] != transport.client_leaf_sha256:
            fail()
        policy_scope = _policy(observe_policy(), review, transport)
        anchor = {
            'previousOperationId': selection['operationId'], 'previousLaunchSha256': selection['launchSha256'],
            'previousEdgeGeneration': transport.public_generation, 'previousStageSha256': launch['publicStageSha256'],
            'previousCertificateSha256': transport.public_certificate_sha256,
            'previousCertificateExpiry': facts['leafExpiresAtSec'],
            'admissionSha256': transport.admission.receipt_sha256, 'approvalSha256': transport.approval_sha256,
            'primaryPredecessorSha256': primary_sha, 'backendGeneration': owner['pairId'],
            'backendPairSha256': transport.remote_pair_sha256, 'reviewSha256': digest(review_bytes),
            'packageBindingSha256': digest(encoded(package)), 'policyScopeSha256': policy_scope,
            'policyConfigurationSha256': review['policyConfigurationSha256'],
            'nodeSha256': review['remoteObservation']['nodeSha256'],
            'policySha256': review['remoteObservation']['policySha256'],
        }

        def verify():
            verify_admission()
            verify_launch()
            verify_origin()
            edge.verify()
            backend.verify()
            if (inspect_primary() != current or inspect_package() != package
                    or _policy(observe_policy(), review, transport) != policy_scope
                    or time.time() >= anchor['previousCertificateExpiry']
                    or set(directory_entries(generation.fd)) != secondary.FILES):
                fail()
            for source in old.values():
                source.verify()
            verify_admission()
            verify_launch()
            edge.verify()

        verify()
        yield root, anchor, historical, current, request, binding, package, backend.public_keys, verify
        verify()


def _predecessor_slot(anchor):
    return digest(encoded({'schema': SCHEMA, 'admissionSha256': anchor['admissionSha256'],
                           'previousLaunchSha256': anchor['previousLaunchSha256']}))


def _candidate(anchor, historical, current, request, binding, package, backend_keys, chain, key):
    if (type(chain) is not bytes or not 0 < len(chain) <= LIMITS['chain.pem']
            or type(key) is not bytes or not 0 < len(key) <= LIMITS['key.pem']):
        fail()
    if tailscale.split_certificate_pair(key + chain) != (chain, key):
        fail()
    leaf = retained._certificates(chain)[0]
    hostname = urlsplit(request['profile']['origin']).hostname
    retained._leaf_scope(leaf, hostname)
    retained._ssl('x509', '-noout', '-checkend', '86400', value=leaf)
    public = retained._certificate_key(leaf)
    if (retained._ssl('pkey', '-passin', 'pass:', '-pubout', value=key) != public
            or digest(retained._ssl('pkey', '-pubin', '-outform', 'DER', value=public)) in backend_keys):
        fail()
    certificate_sha = retained._certificate_sha(leaf)
    expiry = retained._certificate_expiry(leaf)
    if (certificate_sha in (anchor['previousCertificateSha256'], historical.certificate_sha256,
                            current.certificate_sha256) or expiry <= anchor['previousCertificateExpiry']):
        fail()
    secondary._verify_public_chain(chain, hostname)
    profile = encoded(request['profile'])
    facts = encoded({'certificateSha256': certificate_sha, 'publicKeySha256': digest(public),
                     'chainSha256': digest(chain), 'trustSha256': None, 'leafExpiresAtSec': expiry})
    source = {'profileSha256': digest(profile), 'factsSha256': digest(facts),
              'chainSha256': digest(chain), 'keySha256': digest(key)}
    slot = _predecessor_slot(anchor)
    operation = digest(encoded({'predecessorSlot': slot, 'source': source}))
    generation = stage_generation(operation, package['packageSha256'], asdict(historical), binding, request['profile'])
    if generation in (historical.anchor_generation, historical.active_generation, current.active_generation,
                       anchor['previousEdgeGeneration']):
        fail()
    stage = encoded({'schema': secondary.STAGE, 'namespace': secondary.NAME, 'generation': generation,
                     'installationId': historical.installation_id,
                     'primaryPredecessorSha256': anchor['primaryPredecessorSha256'], **source})
    stage_sha = digest(stage)
    receipt = encoded({'schema': SCHEMA, 'phase': 'prepared', 'predecessorSlot': slot, 'operationId': operation,
                       'previous': anchor, 'successor': {**source, 'stageSha256': stage_sha, 'generation': generation,
                           'certificateSha256': certificate_sha, 'leafExpiresAtSec': expiry}})
    result = RenewalPreflight(slot, digest(receipt), generation, stage_sha, certificate_sha)
    return result, {RECEIPT: receipt, 'profile.json': profile, 'facts.json': facts, 'stage.json': stage,
                    'chain.pem': chain, 'key.pem': key}


def _compare(folder, expected, request, verify):
    if set(directory_entries(folder.fd)) != RECORD_FILES:
        fail()
    with ExitStack() as pins:
        observed = {name: pins.enter_context(PrivateFile(folder, name, LIMITS[name])) for name in RECORD_FILES}
        if any(source.body != expected[name] for name, source in observed.items()):
            fail()
        retained._validate_retained(folder, request, retained._canonical(observed['facts.json'].body))
        verify()
        for source in observed.values():
            source.verify()


def _reserve(journal, result, expected, request, verify):
    slot, pending = result.predecessor_slot, f'.{result.predecessor_slot}.preparing'
    entries = set(directory_entries(journal.fd))
    if slot in entries:
        if pending in entries:
            fail()
    else:
        with _subdirectory(journal, pending, create=True) as scratch:
            if set(directory_entries(scratch.fd)) - (RECORD_FILES | {'.' + name + '.pending' for name in RECORD_FILES}):
                fail()
            # Pin the exact candidate before copying any certificate or key.
            for name, body in expected.items():
                retained._exact_component(scratch, name, body)
            _compare(scratch, expected, request, verify)
            scratch.verify()
            journal.verify()
            os.rename(pending, slot, src_dir_fd=journal.fd, dst_dir_fd=journal.fd)
            os.fsync(journal.fd)
    with _subdirectory(journal, slot) as saved:
        _compare(saved, expected, request, verify)
    journal.verify()


def prepare_secondary_renewal(chain, key, **authority):
    """Validate and durably reserve one inert successor for the current admission."""
    with _active(**authority) as (root, anchor, historical, current, request, binding, package, backend_keys, verify):
        result, expected = _candidate(anchor, historical, current, request, binding, package, backend_keys, chain, key)
        with _subdirectory(root, DIRECTORY, create=True) as journal:
            fcntl.flock(journal.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            _reserve(journal, result, expected, request, verify)
        return result


def prepare_requested_secondary_renewal(**authority):
    """Stage the due companion's validated successor without selecting it."""
    with _active(**authority) as (root, anchor, historical, current, request, binding, package, backend_keys, verify):
        expiry = anchor['previousCertificateExpiry']
        remaining = expiry - time.time()
        if remaining > retained.RENEWAL_WINDOW_SECONDS:
            return {'phase': 'secondary-public-renewal-not-due', 'leafExpiresAtSec': expiry}
        if remaining <= 0:
            fail()
        with _subdirectory(root, DIRECTORY, create=True) as journal, ExitStack() as sources:
            fcntl.flock(journal.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            slot = _predecessor_slot(anchor)
            if publisher._exists(journal.fd, slot):
                if publisher._exists(journal.fd, '.' + slot + '.preparing'):
                    fail()
                saved = sources.enter_context(_subdirectory(journal, slot))
                chain = sources.enter_context(PrivateFile(saved, 'chain.pem', LIMITS['chain.pem']))
                key = sources.enter_context(PrivateFile(saved, 'key.pem', LIMITS['key.pem']))
                result, expected = _candidate(anchor, historical, current, request, binding, package,
                                              backend_keys, chain.body, key.body)
                _compare(saved, expected, request, verify)
                chain.verify()
                key.verify()
                return {'phase': 'secondary-public-renewal-candidate-staged', 'leafExpiresAtSec': expiry,
                        'predecessorSlot': result.predecessor_slot, 'receiptSha256': result.receipt_sha256}
            pid, verify_daemon = sources.enter_context(hold_running_companion(historical.installation_id))

            def check():
                verify()
                verify_daemon()

            check()
            chain, key = tailscale.split_certificate_pair(tailscale.request_recovery_certificate(
                binding, request['profile'], expected_node_sha256=anchor['nodeSha256'], expected_peer_pid=pid))
            check()
            leaf = retained._certificates(chain)[0]
            if retained._certificate_sha(leaf) == anchor['previousCertificateSha256']:
                if (retained._certificate_expiry(leaf) != expiry
                        or retained._ssl('pkey', '-passin', 'pass:', '-pubout', value=key)
                        != retained._certificate_key(leaf)):
                    fail()
                return {'phase': 'secondary-public-renewal-waiting-for-provider', 'leafExpiresAtSec': expiry}
            result, expected = _candidate(anchor, historical, current, request, binding, package,
                                          backend_keys, chain, key)
            _reserve(journal, result, expected, request, check)
            return {'phase': 'secondary-public-renewal-candidate-staged', 'leafExpiresAtSec': expiry,
                    'predecessorSlot': result.predecessor_slot, 'receiptSha256': result.receipt_sha256}


@contextmanager
def hold_secondary_renewal(predecessor_slot, receipt_sha256, **authority):
    """Revalidate a finished journal against live authority for a later installer."""
    if not hash_value(predecessor_slot) or not hash_value(receipt_sha256):
        fail()
    with (_active(**authority) as (
            root, anchor, historical, current, request, binding, package, backend_keys, verify_authority),
          _subdirectory(root, DIRECTORY) as journal):
        fcntl.flock(journal.fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        if f'.{predecessor_slot}.preparing' in directory_entries(journal.fd):
            fail()
        with (_subdirectory(journal, predecessor_slot) as saved,
              PrivateFile(saved, 'chain.pem', LIMITS['chain.pem']) as chain,
              PrivateFile(saved, 'key.pem', LIMITS['key.pem']) as key):
            result, expected = _candidate(anchor, historical, current, request, binding, package, backend_keys,
                                          chain.body, key.body)
            if (result.predecessor_slot, result.receipt_sha256) != (predecessor_slot, receipt_sha256):
                fail()
            live = True

            def verify():
                if not live:
                    fail()
                chain.verify()
                key.verify()
                _compare(saved, expected, request, verify_authority)
                journal.verify()

            try:
                verify()
                yield result, verify
                verify()
            finally:
                live = False
