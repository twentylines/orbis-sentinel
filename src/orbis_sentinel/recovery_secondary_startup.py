"""Bind an independently approved secondary launch to one local service plan."""

from contextlib import closing, contextmanager, nullcontext
import fcntl
import json
from pathlib import Path
import subprocess
import sys
import time
from urllib.parse import urlsplit

from . import host_source_publication as publisher, recovery_https_install as retained
from . import recovery_secondary_units as units
from .bootstrap_source import PrivateDirectory, PrivateFile, digest, encoded, fail, hash_value
from .recovery_secondary_admission import (
    CurrentSecondaryProvision, hold_active_transport, hold_retained_secondary_launch_approval,
    hold_secondary_launch_approval, publish_initial,
)
from .recovery_secondary_credential_writer import LAUNCH, prepare_secondary_launch_credentials
from .recovery_secondary_credentials import SecondaryEdgeActivationProof
from .recovery_secondary_https_activation import hold_secondary_https_activation, hold_secondary_https_process
from .recovery_secondary_https_namespace import NAME, _verify_public_chain, hold_staged_secondary_https, namespace
from .recovery_secondary_material import pair_binding
from .recovery_secondary_policy import hold_secondary_policy
from .recovery_worker_provision import _subdirectory


SELECTION = 'orbis.sentinel-recovery-secondary-startup-selection.v1'
SELECTION_FILE = 'selected.json'
LOCAL_CUSTODY = ('installation_id', 'attachment_sha256', 'setup_sha256', 'primary_pair_sha256',
                 'anchor_generation', 'anchor_receipt_sha256', 'ca_sha256')


def _package_identity(package):
    if type(package) is not dict or type(package.get('binding')) is not dict:
        fail()
    identity = package['binding'].get('packageSha256')
    if not hash_value(identity):
        fail()
    return identity


def _plan(package, launch, selected, profile):
    package_sha256 = _package_identity(package)
    if launch['packageSha256'] != package_sha256 or selected['packageBinding'] != package['binding']:
        fail()
    return units.plan(package['units'], namespace(NAME), package['launcher'], package_sha256, encoded(profile),
                      launch['publicGeneration'], launch['backendGeneration'], selected['envelopeSha256'],
                      proof_broker=True)


def _launch_record(record, selected, approval, *, retained_backend_generation=None):
    launch = retained._canonical(record)
    review = retained._canonical(approval.review)
    remote = review['remoteObservation']
    compare = {'schema': LAUNCH, 'operationId': approval.operation, 'approvalSha256': approval.approval_sha256,
               'reviewSha256': digest(approval.review), 'publicGeneration': remote['generation'],
               'publicStageSha256': remote['receiptSha256'], 'publicCertificateSha256': remote['certificateSha256'],
               'backendPairSha256': approval.remote_pair_sha256, 'packageSha256': review['packageSha256']}
    if (digest(record) != selected['launchSha256'] or launch != {
            **compare, 'backendGeneration': launch.get('backendGeneration')}
            or not hash_value(launch['backendGeneration'])):
        fail()
    if retained_backend_generation is None:
        binding = pair_binding(approval.operation, review['packageSha256'], review['localPredecessor'],
                               review['tailscaleProfile'], review['tailscaleBinding'])
        retained_backend_generation = binding['pairId']
    if launch['backendGeneration'] != retained_backend_generation:
        fail()
    return launch, review


def retain_secondary_startup(staged, operation, approval_sha256, verify_current, package, verify_package):
    """Select only an exact locally startable service plan, without touching units."""
    publisher._root()
    verify_package()
    proof = prepare_secondary_launch_credentials(staged, operation, approval_sha256, verify_current)
    with (hold_secondary_launch_approval(operation, approval_sha256, verify_current) as (approval, check_approval),
          PrivateDirectory(staged.namespace.state) as root,
          _subdirectory(root, 'launch-authorizations') as owner):
        fcntl.flock(owner.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with PrivateFile(owner, f'{operation}.json', 4096) as record:
            selected = {'schema': SELECTION, 'operationId': operation, 'approvalSha256': approval_sha256,
                        'launchSha256': proof.activation_receipt_sha256, 'envelopeSha256': proof.envelope_sha256,
                        'packageBinding': package['binding']}
            launch, review = _launch_record(record.body, selected, approval)
            plan = _plan(package, launch, selected, review['tailscaleProfile'])
            selected['unitPlanSha256'] = digest(encoded(plan))
            check_approval()
            staged.verify()
            verify_package()
            record.verify()
            owner.verify()
            if 'producer' in package:
                with PrivateDirectory(retained.STATE) as custody:
                    retained._retain_runtime(custody, package)
            retained._exact_component(owner, SELECTION_FILE, encoded(selected))
            return plan


@contextmanager
def _held_launch_files():
    publisher._root()
    selected_namespace = namespace(NAME)
    with (PrivateDirectory(selected_namespace.state) as root,
          _subdirectory(root, 'launch-authorizations') as owner,
          PrivateFile(owner, SELECTION_FILE, 4096) as pointer):
        selected = retained._canonical(pointer.body)
        identifiers = {'operationId', 'approvalSha256', 'launchSha256', 'envelopeSha256', 'unitPlanSha256'}
        binding = selected.get('packageBinding')
        if (set(selected) != identifiers | {'schema', 'packageBinding'} or selected['schema'] != SELECTION
                or not all(hash_value(selected[name]) for name in identifiers)
                or type(binding) is not dict or set(binding) != {'version', 'packageSha256', 'sourceCommit', 'profileSha256'}
                or not publisher._matches(binding['version'], publisher._VERSION)
                or not publisher._matches(binding['sourceCommit'], publisher._COMMIT)
                or not all(hash_value(binding[key]) for key in ('packageSha256', 'profileSha256'))):
            fail()
        operation = selected['operationId']
        with PrivateFile(owner, f'{operation}.json', 4096) as record:
            if digest(record.body) != selected['launchSha256']:
                fail()

            def verify():
                for pinned in (root, owner, pointer, record):
                    pinned.verify()

            verify()
            yield selected, record.body, verify
            verify()


@contextmanager
def _held_startup_selection():
    from .recovery_secondary_pair_origin import hold_selected_pair

    with _held_launch_files() as (selection, record, files):
        with hold_retained_secondary_launch_approval(
                selection['operationId'], selection['approvalSha256']) as (approval, custody):
            with hold_selected_pair(approval.review, approval.remote_pair_sha256) as (pair, verify_pair):
                launch, review = _launch_record(record, selection, approval, retained_backend_generation=pair['pairId'])

                def verify():
                    files()
                    custody()
                    verify_pair()

                yield selection, launch, review, approval.review, verify
                verify()


@contextmanager
def hold_secondary_worker_provision(setup):
    """Match the published Root launch to the independent paired local worker."""
    from .recovery_https_edge import LOCAL_ORIGIN
    from .recovery_listener_install import SetupBinding

    if type(setup) is not SetupBinding or setup.origin != LOCAL_ORIGIN or setup.backend is None:
        fail()
    with _held_startup_selection() as (_, launch, review, review_bytes, verify):
        primary = review['localPredecessor']
        if (setup.installation, setup.sha256, setup.backend.pair_sha256) != (
                primary['installation_id'], primary['setup_sha256'], primary['primary_pair_sha256']):
            fail()

        def observe():
            verify()
            setup.verify()
            return CurrentSecondaryProvision(review_bytes, launch['backendPairSha256'])

        yield observe


@contextmanager
def hold_secondary_startup_proof(peer, *, package, verify_package, inspect_primary, system=None):
    """Derive proof for one authenticated edge process without probing its TLS listener."""
    with _held_startup_selection() as (selected, launch, review, _, verify):
        historical = retained.LocalRecoveryPredecessor(**review['localPredecessor'])

        def verify_local_owner():
            return _require_local_owner(historical, inspect_primary)

        def verify_source():
            verify_package()
            verify()

        verify_local_owner()
        with hold_staged_secondary_https(NAME, launch['publicGeneration'], launch['publicStageSha256'],
                                         historical, lambda: historical, verify_public=True, selected=True) as staged:
            if staged.certificate_sha256 != launch['publicCertificateSha256']:
                fail()
            plan = _plan(package, launch, selected, review['tailscaleProfile'])
            with hold_secondary_https_process(staged, plan, selected['unitPlanSha256'], verify_source,
                                               system=system) as process:
                identity = process.identity
                if peer != (identity.main_pid, identity.uid, identity.gid):
                    fail()
                proof = SecondaryEdgeActivationProof(selected['envelopeSha256'], selected['launchSha256'],
                                                     selected['approvalSha256'], staged.stage_sha256)

                def confirm():
                    process.verify()
                    verify_local_owner()
                    verify_source()
                    return proof

                yield confirm


def _require_local_owner(historical, inspect_primary):
    current = inspect_primary()
    if (type(current) is not retained.LocalRecoveryPredecessor
            or any(getattr(current, name) != getattr(historical, name) for name in LOCAL_CUSTODY)):
        fail()
    return historical


def reviewed_host_scope(package, review, inspect_scope):
    from .recovery_tailscale_units import secondary_host_scope_required

    if not secondary_host_scope_required(package['relayTemplates']):
        return None
    if not callable(inspect_scope):
        fail()
    owner, scope = inspect_scope()
    _require_local_owner(retained.LocalRecoveryPredecessor(**review['localPredecessor']), lambda: owner)
    if not hash_value(scope):
        fail()
    return scope


@contextmanager
def _hold_secondary_startup(*, package, verify_package, inspect_primary, policy_inputs, system=None):
    """Hold the selected launch, live HTTPS proof and current policy verifier."""
    from .recovery_secondary_pair_origin import hold_selected_pair

    with _held_launch_files() as (selected, record, verify_files):
        # Release the retained admission read lock before publish_initial can
        # acquire its exclusive lease. Keep the immutable launch files pinned.
        with hold_retained_secondary_launch_approval(
                selected['operationId'], selected['approvalSha256']) as (approval, custody):
            review_bytes = approval.review
            with hold_selected_pair(review_bytes, approval.remote_pair_sha256) as (pair, verify_pair):
                launch, review = _launch_record(record, selected, approval, retained_backend_generation=pair['pairId'])
                custody()
                verify_pair()
        primary = retained.LocalRecoveryPredecessor(**review['localPredecessor'])
        plan = _plan(package, launch, selected, review['tailscaleProfile'])
        expected = review['remoteObservation']

        def verify_source():
            verify_package()
            verify_files()
            with hold_selected_pair(review_bytes, launch['backendPairSha256']) as (current, verify_pair):
                if current != pair:
                    fail()
                verify_pair()

        with (hold_staged_secondary_https(NAME, launch['publicGeneration'], launch['publicStageSha256'],
                                         primary, lambda: _require_local_owner(primary, inspect_primary),
                                         verify_public=True, selected=True) as staged,
              hold_secondary_https_activation(staged, plan, selected['unitPlanSha256'],
                                              verify_source, system=system) as witness,
              hold_secondary_policy(policy_inputs, staged, witness, launch['publicStageSha256'],
                                    verify_source, review=(review_bytes, launch['backendPairSha256'])) as confirm_policy):
            @contextmanager
            def verify_current():
                def observe():
                    policy = confirm_policy()
                    if (policy.configuration_sha256, policy.node_sha256, policy.policy_sha256) != (
                            review['policyConfigurationSha256'], expected['nodeSha256'], expected['policySha256']):
                        fail()
                    return CurrentSecondaryProvision(review_bytes, launch['backendPairSha256'])

                yield observe

            yield selected, review, staged, witness, confirm_policy, verify_current


def publish_secondary_startup(*, package, verify_package, inspect_primary, policy_inputs, system=None, resume=False):
    """Publish or revalidate browser admission against the live service and tailnet policy."""
    with _hold_secondary_startup(package=package, verify_package=verify_package, inspect_primary=inspect_primary,
                                 policy_inputs=policy_inputs, system=system) as (selected, _, _, _, _, verify_current):
        if resume:
            # The boot caller already holds a shared lock on this reviewed admission.
            with hold_active_transport(verify_current) as transport:
                if transport.approval_sha256 != selected['approvalSha256']:
                    fail()
                return transport.admission
        return publish_initial(selected['operationId'], selected['approvalSha256'], verify_current)


def request_secondary_public_renewal(*, package, verify_package, inspect_primary, policy_inputs, system=None):
    """Request and validate a later certificate for the existing private route."""
    from . import recovery_tailscale as tailscale

    with (_hold_secondary_startup(package=package, verify_package=verify_package, inspect_primary=inspect_primary,
                                  policy_inputs=policy_inputs, system=system) as (
                selected, review, staged, _, _, verify_current),
          hold_active_transport(verify_current) as transport):
        if transport.approval_sha256 != selected['approvalSha256']:
            fail()
        current_expiry = staged.leaf_expires_at_sec
        result = {'phase': 'secondary-public-renewal-not-due', 'leafExpiresAtSec': current_expiry}
        if current_expiry - time.time() > retained.RENEWAL_WINDOW_SECONDS:
            return result
        public = review['tailscaleProfile']
        chain, key = tailscale.split_certificate_pair(tailscale.request_recovery_certificate(
            review['tailscaleBinding'], public, expected_node_sha256=review['remoteObservation']['nodeSha256']))
        leaf = retained._certificates(chain)[0]
        hostname = urlsplit(staged.origin).hostname
        retained._leaf_scope(leaf, hostname)
        retained._ssl('x509', '-noout', '-checkend', '86400', value=leaf)
        if retained._ssl('pkey', '-passin', 'pass:', '-pubout', value=key) != retained._certificate_key(leaf):
            fail()
        _verify_public_chain(chain, hostname)
        expiry = retained._certificate_expiry(leaf)
        if expiry <= current_expiry:
            return {**result, 'phase': 'secondary-public-renewal-waiting-for-provider'}
        return {**result, 'phase': 'secondary-public-renewal-candidate-verified', 'candidateExpiresAtSec': expiry}


def stage_secondary_public_renewal(*, package, verify_package, inspect_primary, policy_inputs, system=None):
    """Join the installed service and policy to the existing preflight journal."""
    from .recovery_secondary_renewal import prepare_requested_secondary_renewal

    with _hold_secondary_startup(package=package, verify_package=verify_package, inspect_primary=inspect_primary,
                                 policy_inputs=policy_inputs, system=system) as (_, _, _, witness, policy, _):
        def inspect_package():
            verify_package()
            return package['binding']

        return prepare_requested_secondary_renewal(inspect_primary=inspect_primary, inspect_package=inspect_package,
                                                   hold_active_edge=lambda: nullcontext(witness),
                                                   hold_current_policy=lambda: nullcontext(policy))


def run_secondary_public_renewal(*, stage=False):
    """Use the installed signed writer and the already approved retained package."""
    from .recovery_secondary_relay import INPUTS

    try:
        with closing(publisher._Pins()) as pins:
            publisher._activation_lock(pins)
            publisher._producer(pins)
            with hold_configured_secondary_package(require_launcher=False) as (local, package, verify):
                action = stage_secondary_public_renewal if stage else request_secondary_public_renewal
                result = action(package=package, verify_package=verify, inspect_primary=local.inspect_local_startup_owner,
                                policy_inputs=INPUTS)
                pins.verify()
        print(json.dumps(result))
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, subprocess.SubprocessError):
        print('Check the approved Tailscale recovery node and its public certificate.', file=sys.stderr)
        return 1


def run_startup_proof_broker():
    """Subscribe to the fixed Root socket with short signed package leases."""
    from .recovery_secondary_broker import run_secondary_broker

    @contextmanager
    def authenticated_peer(pid, uid, gid):
        with (hold_configured_secondary_package() as (local, package, verify_package),
              hold_secondary_startup_proof((pid, uid, gid), package=package, verify_package=verify_package,
                                           inspect_primary=local.inspect_local_startup_owner) as proof):
            yield proof

    return run_secondary_broker(authenticated_peer)


@contextmanager
def hold_configured_secondary_package(*, require_launcher=True):
    """Hold the saved signed runtime while another package generation is adopted."""
    from .recovery_secondary_runtime_adoption import hold_adopted_runtime

    with (_held_launch_files() as (selection, raw, verify_files), closing(publisher._Pins()) as source):
        binding = selection['packageBinding']

        def verify():
            verify_files()
            source.verify()

        local = retained.EdgeInstall(verify)
        with (local._package(recovery_binding=binding) as (package, verify_package),
              hold_adopted_runtime(local, package, selection, raw) as (effective, verify_adopted)):
            if require_launcher:
                if effective is not package:
                    publisher._running_from(Path(effective['launcher']).parent.parent)
                elif retained._retained_runtime(source, binding, require_launcher=True) is None:
                    publisher._producer(source)

            def verify_runtime():
                verify_package()
                verify_adopted()

            verify_runtime()
            yield local, effective, verify_runtime
            verify_runtime()
