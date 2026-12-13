"""Retain the exact inert inputs for a secondary recovery review."""

from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
import fcntl
from functools import partial
import json
import os
import subprocess
import sys
from urllib.parse import urlsplit

from .writer_journal import directory_entries
from . import host_source_publication as publisher, recovery_backend_tls as tls
from . import recovery_https_install as retained, recovery_tailscale as tailscale
from .bootstrap_source import PrivateDirectory, PrivateFile, digest, encoded, fail, hash_value
from .recovery_https_edge import LOCAL_ORIGIN, LOCAL_UPSTREAM_PORT, profile
from .recovery_secondary_https_namespace import NAME, hold_staged_secondary_https
from .recovery_secondary_https_stage import prepare_secondary_https, stage_generation
from .recovery_secondary_material import ProvisionalSecondaryPair, pair_binding, prepare_provisional_pair
from .recovery_secondary_preflight import hold_secondary_preflight_review


STORE = publisher.STATE / 'recovery-secondary-provision'
INTENT = 'intent.json'
RECEIPT = 'receipt.json'
INTENT_SCHEMA = 'orbis.sentinel-recovery-secondary-provision-intent.v1'
RECEIPT_SCHEMA = 'orbis.sentinel-recovery-secondary-provision-receipt.v1'
PENDING_INTENT = '.' + INTENT + '.pending'
PENDING_RECEIPT = '.' + RECEIPT + '.pending'
DEFAULT_BACKEND_PORT = 19444


@dataclass(frozen=True)
class PreparedSecondaryProvision:
    receipt_sha256: str
    generation: str
    stage_sha256: str
    profile_sha256: str
    certificate_sha256: str
    backend: ProvisionalSecondaryPair

    @property
    def edge_reference(self):
        return {'generation': self.generation, 'receiptSha256': self.stage_sha256,
                'profileSha256': self.profile_sha256, 'certificateSha256': self.certificate_sha256}


@contextmanager
def _hold_request(inputs, operation, package_sha256, predecessor, listen_port,
                  verify_primary, hold_primary_keys, verify_package):
    publisher._root()
    if (not all(hash_value(value) for value in (operation, package_sha256))
            or type(predecessor) is not retained.LocalRecoveryPredecessor
            or not all(callable(check) for check in (verify_primary, hold_primary_keys, verify_package))):
        fail()
    local = asdict(predecessor)
    if not all(hash_value(value) for value in local.values()):
        fail()

    with (PrivateDirectory(inputs) as directory, PrivateFile(directory, 'provisioning.json', 4096) as source,
          PrivateDirectory(tailscale.SOCKET_DIR) as daemon, hold_primary_keys() as primary):
        provisioning = retained._canonical(source.body)
        requested, binding = retained._tailscale_input(provisioning)
        public = profile(encoded({**requested, 'upstreamPort': listen_port}))
        tailscale.validate_transport_binding(binding, public)
        primary_ports = (urlsplit(LOCAL_ORIGIN).port, LOCAL_UPSTREAM_PORT)
        if listen_port in primary_ports or binding['relayPort'] in primary_ports:
            fail()
        if (type(primary) is not tls.PreparedPair or digest(encoded(primary.manifest)) != predecessor.primary_pair_sha256
                or type(primary.public_keys) is not frozenset or len(primary.public_keys) != 3
                or not all(hash_value(key) for key in primary.public_keys)):
            fail()

        origin = urlsplit(public['origin'])
        daemon_config = {**binding, 'schema': tailscale.GATED_SCHEMA}

        def check_primary():
            verify_package()
            source.verify()
            daemon.verify()
            primary.verify()
            if verify_primary() != predecessor:
                fail()
            return predecessor

        check_primary()
        initial_node = tailscale._observe_node(daemon, daemon_config, origin.hostname, origin.port)
        _, addresses, node_key = initial_node

        def check():
            check_primary()
            if tailscale._observe_node(daemon, daemon_config, origin.hostname, origin.port) != initial_node:
                fail()
            check_primary()

        body = {
            'schema': INTENT_SCHEMA, 'operationId': operation, 'packageSha256': package_sha256,
            'primaryPredecessorSha256': digest(encoded(local)), 'provisioningSha256': digest(source.body),
            'nodeSha256': digest(encoded({'nodeId': binding['nodeId'], 'addresses': sorted(map(str, addresses)),
                                          'key': node_key})),
            'httpsPort': origin.port, 'relayPort': binding['relayPort'], 'backendPort': listen_port,
        }
        generation = stage_generation(operation, package_sha256, local, binding, public)
        pair = pair_binding(operation, package_sha256, local, public, binding)
        arguments = {'operation': operation, 'package_sha256': package_sha256, 'predecessor': predecessor,
                     'provisioning': provisioning, 'verify_primary': check_primary}
        yield body, arguments, generation, pair, primary.public_keys, check
        check()


def _inventory(root):
    names = set(directory_entries(root.fd))
    if (names - {INTENT, RECEIPT, PENDING_INTENT, PENDING_RECEIPT}
            or {INTENT, PENDING_INTENT} <= names or {RECEIPT, PENDING_RECEIPT} <= names
            or (names & {RECEIPT, PENDING_RECEIPT} and INTENT not in names)):
        fail()
    root.verify()
    return names


@contextmanager
def _hold_material(intent, arguments, generation, owner, keys, stage_sha256, backend):
    predecessor = arguments['predecessor']
    verify_primary = arguments['verify_primary']
    if (not all(hash_value(value) for value in (stage_sha256, *asdict(backend).values()))
            or backend.pair_id != owner['pairId']
            or backend.pair_sha256 == predecessor.primary_pair_sha256):
        fail()
    with (hold_staged_secondary_https(NAME, generation, stage_sha256, predecessor, verify_primary,
                                     verify_public=True) as stage,
          tls._held_generation(owner, backend.pair_id, backend.pair_sha256) as material):
        if (stage.profile_sha256 != owner['profileSha256']
                or stage.upstream_port != intent['backendPort']
                or material.manifest['client']['leafSha256'] != backend.client_leaf_sha256
                or not material.public_keys.isdisjoint(keys)):
            fail()
        reference = {'generation': generation, 'receiptSha256': stage_sha256,
                     'profileSha256': stage.profile_sha256, 'certificateSha256': stage.certificate_sha256}
        receipt = encoded({**intent, 'schema': RECEIPT_SCHEMA, 'edge': reference, 'backend': asdict(backend)})
        result = PreparedSecondaryProvision(digest(receipt), generation, stage_sha256, stage.profile_sha256,
                                            stage.certificate_sha256, backend)
        yield receipt, result


def _receipt_material(body, intent, generation):
    record = retained._canonical(body)
    edge, backend = record.get('edge'), record.get('backend')
    if (type(edge) is not dict or set(edge) != {'generation', 'receiptSha256', 'profileSha256', 'certificateSha256'}
            or edge['generation'] != generation or type(backend) is not dict
            or set(backend) != set(ProvisionalSecondaryPair.__dataclass_fields__)
            or record != {**intent, 'schema': RECEIPT_SCHEMA, 'edge': edge, 'backend': backend}):
        fail()
    return edge['receiptSha256'], ProvisionalSecondaryPair(**backend)


def prepare_secondary_provision(*, operation, package_sha256, predecessor, inputs, listen_port,
                                verify_primary, hold_primary_keys, verify_package):
    """Prepare an already enrolled node and pin a single, inactive Root receipt."""
    with _hold_request(inputs, operation, package_sha256, predecessor, listen_port,
                       verify_primary, hold_primary_keys, verify_package) as held:
        intent, arguments, generation, owner, keys, check = held
        tls._make_role_root(STORE)
        with PrivateDirectory(STORE) as root:
            fcntl.flock(root.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            names = _inventory(root)
            check()
            retained._exact_component(root, INTENT, encoded(intent))
            with PrivateFile(root, INTENT, 4096) as request:
                existing = RECEIPT if RECEIPT in names else PENDING_RECEIPT if PENDING_RECEIPT in names else None
                if existing is None:
                    prepared_generation, stage_sha = prepare_secondary_https(**arguments, listen_port=listen_port)
                    if prepared_generation != generation:
                        fail()
                    backend = prepare_provisional_pair(**arguments, listen_port=listen_port, primary_public_keys=keys)
                else:
                    with PrivateFile(root, existing, 4096) as previous:
                        stage_sha, backend = _receipt_material(previous.body, intent, generation)
                        previous.verify()
                with _hold_material(intent, arguments, generation, owner, keys, stage_sha, backend) as (receipt, result):
                    check()
                    request.verify()
                    if _inventory(root) != ({INTENT, existing} if existing else {INTENT}):
                        fail()
                    retained._exact_component(root, RECEIPT, receipt)
                    return result


@contextmanager
def hold_prepared_secondary_review(*, operation, package_sha256, predecessor, inputs, listen_port,
                                   verify_primary, hold_primary_keys, verify_package, receipt_sha256, policy_inputs):
    """Derive a preflight review from a pinned receipt and exact current materials."""
    if not hash_value(receipt_sha256):
        fail()
    with (_hold_request(inputs, operation, package_sha256, predecessor, listen_port,
                        verify_primary, hold_primary_keys, verify_package) as held,
          PrivateDirectory(STORE) as root):
        fcntl.flock(root.fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        intent, arguments, generation, owner, keys, check = held
        if _inventory(root) != {INTENT, RECEIPT}:
            fail()
        with (PrivateFile(root, INTENT, 4096) as request, PrivateFile(root, RECEIPT, 4096) as terminal):
            if request.body != encoded(intent) or digest(terminal.body) != receipt_sha256:
                fail()
            stage_sha, backend = _receipt_material(terminal.body, intent, generation)
            with (_hold_material(intent, arguments, generation, owner, keys, stage_sha, backend) as material,
                  hold_secondary_preflight_review(**arguments, generation=generation, stage_sha256=stage_sha,
                      backend=backend, policy_inputs=policy_inputs, verify_package=verify_package) as observe):
                if material[0] != terminal.body:
                    fail()
                active = True

                def verify():
                    if not active or _inventory(root) != {INTENT, RECEIPT}:
                        fail()
                    request.verify()
                    terminal.verify()
                    check()

                def review():
                    verify()
                    current = observe()
                    verify()
                    return current

                try:
                    verify()
                    yield review
                    verify()
                finally:
                    active = False


def run_secondary_setup(action, receipt_sha256=None, review_sha256=None, remote_pair_sha256=None):
    """Use only the installed package and fixed protected optional setup inputs."""
    from .recovery_secondary_admission import approve_secondary_review, stage_secondary_review
    from .recovery_secondary_relay import INPUTS
    from .recovery_secondary_startup import retain_secondary_startup
    from .recovery_tailscale_companion_login import _read_administrators

    try:
        with closing(publisher._Pins()) as pins:
            publisher._activation_lock(pins)
            local = retained.EdgeInstall(pins.verify)
            with (local._package() as (package, verify_package),
                  PrivateDirectory(INPUTS) as directory,
                  PrivateFile(directory, 'provisioning.json', 4096) as source):
                primary = local.inspect_local_predecessor()
                package_sha256 = package['binding']['packageSha256']
                operation = digest(encoded(['orbis.sentinel-secondary-recovery-enrollment.v1', asdict(primary),
                                             digest(source.body), package_sha256, DEFAULT_BACKEND_PORT]))

                def verify_source():
                    verify_package()
                    source.verify()
                    directory.verify()

                arguments = {'operation': operation, 'package_sha256': package_sha256, 'predecessor': primary,
                             'inputs': INPUTS, 'listen_port': DEFAULT_BACKEND_PORT,
                             'verify_primary': local.inspect_local_startup_owner, 'verify_package': verify_source,
                             'hold_primary_keys': local.hold_local_setup_pair}
                if action == 'prepare':
                    if any(value is not None for value in (receipt_sha256, review_sha256, remote_pair_sha256)):
                        fail()
                    prepared = prepare_secondary_provision(**arguments)
                    if os.path.lexists(INPUTS / 'administrators.json'):
                        with PrivateFile(directory, 'administrators.json', 16384) as administrators:
                            policy, _, _ = _read_administrators(administrators.body)
                            names = ('administrators', 'administratorIds', 'denied')
                            provisioning = retained._canonical(source.body)
                            binding = {key: provisioning[key] for key in ('tailnet', 'nodeId', 'tag', 'relayPort')}
                            verification = encoded({'schema': tailscale.GATED_SCHEMA, **binding,
                                                   **{key: policy[key] for key in names},
                                                   'installationId': primary.installation_id,
                                                   'edge': prepared.edge_reference})
                            tailscale._check_configuration(verification)
                            verify_source()
                            administrators.verify()
                            retained._exact_component(directory, 'verification.json', verification)
                    result = {'phase': 'tailscale-recovery-prepared', 'operationId': operation,
                              'receiptSha256': prepared.receipt_sha256, 'edge': prepared.edge_reference}
                elif action == 'review':
                    if not hash_value(receipt_sha256) or any(value is not None for value in (review_sha256, remote_pair_sha256)):
                        fail()
                    current = partial(hold_prepared_secondary_review, **arguments, receipt_sha256=receipt_sha256,
                                      policy_inputs=INPUTS)
                    with current() as observe:
                        candidate = observe()
                    review_sha, pair_sha = stage_secondary_review(operation, candidate, current)
                    result = {'phase': 'tailscale-recovery-awaiting-approval', 'operationId': operation,
                              'reviewSha256': review_sha, 'pairSha256': pair_sha, 'receiptSha256': receipt_sha256}
                elif action == 'approve':
                    if not all(hash_value(value) for value in (receipt_sha256, review_sha256, remote_pair_sha256)):
                        fail()
                    prepared = prepare_secondary_provision(**arguments)
                    if (prepared.receipt_sha256, prepared.backend.pair_sha256) != (receipt_sha256, remote_pair_sha256):
                        fail()
                    current = partial(hold_prepared_secondary_review, **arguments, receipt_sha256=receipt_sha256,
                                      policy_inputs=INPUTS)
                    approval_id = digest(encoded(['orbis.sentinel-secondary-recovery-approval.v1',
                                                  operation, receipt_sha256, review_sha256, remote_pair_sha256]))
                    approval = approve_secondary_review(operation, review_sha256, remote_pair_sha256, approval_id, current)
                    with hold_staged_secondary_https(NAME, prepared.generation, prepared.stage_sha256, primary,
                                                     local.inspect_local_startup_owner, verify_public=True) as staged:
                        retain_secondary_startup(staged, operation, approval, current, package, verify_source)
                    result = {'phase': 'tailscale-recovery-approved', 'operationId': operation,
                              'approvalSha256': approval}
                else:
                    fail()
                verify_source()
        print(json.dumps(result))
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, subprocess.SubprocessError):
        print('Check the protected Tailscale setup, recovery certificate and administrator policy, then retry.',
              file=sys.stderr)
        return 1
