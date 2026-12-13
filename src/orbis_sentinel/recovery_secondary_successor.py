"""Retain one reviewed certificate-only successor while both live selectors stay held."""

from contextlib import ExitStack, closing, contextmanager, nullcontext
import fcntl
import json
import os
import subprocess
import sys

from .writer_journal import directory_entries
from . import host_source_publication as publisher, recovery_https_install as retained
from . import recovery_secondary_admission as admission, recovery_secondary_credential_writer as credentials
from . import recovery_secondary_https_namespace as secondary, recovery_secondary_install as native
from . import recovery_secondary_renewal as renewal, recovery_secondary_startup as startup
from .bootstrap_source import PrivateDirectory, PrivateFile, digest, encoded, fail, hash_value
from .recovery_secondary_promotion import Deployment, PromotionReview, SCHEMA as PROMOTION_SCHEMA, _validate_review
from .recovery_secondary_review import prepare_review
from .recovery_worker_provision import _subdirectory


APPROVAL = 'orbis.sentinel-secondary-renewal-native-approval.v1'
MAX_APPROVED = 32768


@contextmanager
def _hold_approved_record(operation, expected_review_sha256):
    publisher._root()
    if not hash_value(operation) or (expected_review_sha256 is not None and not hash_value(expected_review_sha256)):
        fail()
    with (PrivateDirectory(secondary.namespace(secondary.NAME).state) as state,
          _subdirectory(state, 'launch-authorizations') as launches,
          PrivateFile(launches, operation + '.renewal-approved.json', MAX_APPROVED) as approved,
          PrivateFile(launches, operation + '.json', 4096) as launch):
        record = retained._canonical(approved.body)
        required = {'schema', 'review', 'selection', 'secondaryReview', 'secondaryApproval', 'expectedCompleteSha256'}
        if set(record) != required or record['schema'] != APPROVAL or encoded(record) != approved.body:
            fail()
        candidate = record['review']
        if type(candidate) is not dict or candidate.get('schema') != PROMOTION_SCHEMA:
            fail()
        fields = {key: value for key, value in candidate.items() if key != 'schema'}
        fields['previous'] = Deployment(**fields['previous'])
        fields['successor'] = Deployment(**fields['successor'])
        review = PromotionReview(**fields)
        if expected_review_sha256 is None:
            expected_review_sha256 = digest(review.body())
        _validate_review(review, expected_review_sha256)
        if review.body() != encoded(candidate) or review.successor.operation != operation:
            fail()
        selected = record['selection']
        selected_fields = {'operationId', 'approvalSha256', 'launchSha256', 'unitPlanSha256', 'envelopeSha256'}
        if (type(selected) is not dict or set(selected) != selected_fields | {'schema', 'packageBinding'}
                or not all(hash_value(selected[name]) for name in selected_fields)):
            fail()
        ordinary = encoded(record['secondaryReview'])
        approval = encoded(record['secondaryApproval'])
        approved_sha = digest(approval)
        _, binding = admission._approval_parts(operation, ordinary, approval, approved_sha)
        terminal = encoded({'schema': admission.COMPLETE, **binding, 'approvalSha256': approved_sha, 'phase': 'complete'})
        declaration = retained._canonical(launch.body)
        if (selected.get('schema') != startup.SELECTION or selected.get('operationId') != operation
                or selected.get('approvalSha256') != approved_sha
                or selected.get('launchSha256') != digest(launch.body)
                or review.successor.launch_sha256 != digest(launch.body)
                or review.successor.admission_sha256 != digest(terminal)
                or record['expectedCompleteSha256'] != digest(terminal)
                or (declaration.get('publicGeneration'), declaration.get('publicStageSha256'),
                    declaration.get('publicCertificateSha256'), declaration.get('reviewSha256')) != (
                    review.successor.generation, review.successor.stage_sha256,
                    review.successor.certificate_sha256, digest(ordinary))):
            fail()
        selection_bytes = encoded(selected)

        def verify():
            state.verify()
            launches.verify()
            approved.verify()
            launch.verify()
            if encoded(selected) != selection_bytes:
                fail()

        verify()
        yield review, selected, ordinary, approval, terminal, declaration, verify
        verify()


@contextmanager
def hold_approved_successor(operation, expected_review_sha256, *, package, verify_package, inspect_primary_scope):
    """Read exact inert authority for the existing exclusive promotion owner."""
    if not hash_value(expected_review_sha256):
        fail()
    with _hold_approved_record(operation, expected_review_sha256) as record:
        review, selected, ordinary, approval, terminal, declaration, verify_record = record
        parsed = retained._canonical(ordinary)
        scope = startup.reviewed_host_scope(package, parsed, inspect_primary_scope)
        plan = native._native_plan(package, selected, declaration, parsed, host_scope=scope)
        if selected['packageBinding'] != package['binding'] or digest(encoded(plan)) != review.successor.native_sha256:
            fail()

        def verify():
            verify_package()
            verify_record()
            if startup.reviewed_host_scope(package, parsed, inspect_primary_scope) != scope:
                fail()

        verify()
        yield review, selected, ordinary, approval, terminal, verify
        verify()


def _retain_public_stage(state, journal, candidate, verify):
    """Copy the verified preflight files into the existing inert generations path."""
    with _subdirectory(state, 'generations') as generations:
        fcntl.flock(generations.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with _subdirectory(generations, candidate.generation, create=True) as directory, ExitStack() as pins:
            allowed = secondary.FILES | {f'.{name}.pending' for name in secondary.FILES}
            if set(directory_entries(directory.fd)) - allowed:
                fail()
            sources = {name: pins.enter_context(PrivateFile(journal, name, renewal.LIMITS[name]))
                       for name in secondary.FILES}
            verify()
            for name, source in sources.items():
                retained._exact_component(directory, name, source.body)
                source.verify()
            if set(directory_entries(directory.fd)) != secondary.FILES:
                fail()
            directory.verify()
            generations.verify()
            verify()


def _successor_review(prior, policy, staged, operation):
    config = retained._canonical(policy._configuration)
    remote = prior['remoteObservation']
    edge = {'generation': staged.generation, 'receiptSha256': staged.stage_sha256,
            'profileSha256': staged.profile_sha256, 'certificateSha256': staged.certificate_sha256}
    current_edge = {name: remote[name] for name in admission.EDGE_FIELDS}
    if (config['edge'] != current_edge or digest(policy._configuration) != prior['policyConfigurationSha256']
            or (policy.node_sha256, policy.policy_sha256) != (remote['nodeSha256'], remote['policySha256'])):
        fail()
    next_config = {**config, 'edge': edge}
    predecessor = retained.LocalRecoveryPredecessor(**prior['localPredecessor'])
    provisioning = {'schema': retained.TAILSCALE_INPUT, 'origin': staged.origin, **prior['tailscaleBinding']}
    return prepare_review(operation=operation, package_sha256=prior['packageSha256'], predecessor=predecessor,
                          provisioning=provisioning, backend=prior['backendEndpoint'], verification=next_config,
                          observation={**remote, **edge, 'policyConfigurationSha256': digest(encoded(next_config))})


def _retain_approval(state, operation, staged, launch, selected, review, approval,
                     native_review, expected_terminal, material, fields, check):
    with _subdirectory(state, 'launch-authorizations') as launches:
        fcntl.flock(launches.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        check()
        if operation == native_review.previous.operation:
            fail()
        credentials._retain_bundle(staged, material, fields, check)
        retained._exact_component(launches, operation + '.json', launch)
        check()
        retained._exact_component(launches, operation + '.renewal-approved.json', encoded({
            'schema': APPROVAL, 'review': retained._canonical(native_review.body()), 'selection': selected,
            'secondaryReview': retained._canonical(review), 'secondaryApproval': retained._canonical(approval),
            'expectedCompleteSha256': expected_terminal,
        }))
        launches.verify()
        check()


def prepare_successor(slot, preflight_sha256, *, package, verify_package, inspect_primary, inspect_primary_scope,
                      policy_inputs, approved_sha256=None, system=None):
    """Review fixed staged bytes and optionally retain their explicit Root approval."""
    publisher._root()
    if not all(hash_value(value) for value in (slot, preflight_sha256)):
        fail()
    if approved_sha256 is not None and not hash_value(approved_sha256):
        fail()
    with startup._hold_secondary_startup(package=package, verify_package=verify_package, inspect_primary=inspect_primary,
                                        policy_inputs=policy_inputs, system=system) as (
            old_selection, prior, incumbent, witness, confirm_policy, _):
        def inspect_package():
            verify_package()
            return package['binding']

        authority = {'inspect_primary': inspect_primary, 'inspect_package': inspect_package,
                     'hold_active_edge': lambda: nullcontext(witness),
                     'hold_current_policy': lambda: nullcontext(confirm_policy)}
        with (renewal.hold_secondary_renewal(slot, preflight_sha256, **authority) as (candidate, verify_candidate),
              admission._hold_selected() as (transport, prior_bytes, verify_admission),
              PrivateDirectory(incumbent.namespace.state) as state,
              _subdirectory(state, renewal.DIRECTORY) as journal, _subdirectory(journal, slot) as reserved,
              PrivateFile(reserved, renewal.RECEIPT, renewal.LIMITS[renewal.RECEIPT]) as preflight,
              startup._held_launch_files() as (selected, launch, verify_launch)):
            if selected != old_selection or prior_bytes != encoded(prior) or digest(preflight.body) != preflight_sha256:
                fail()
            record = retained._canonical(preflight.body)
            previous = record['previous']
            operation = record['operationId']
            if not hash_value(operation) or operation == selected['operationId']:
                fail()
            old_launch = retained._canonical(launch)

            def check():
                verify_candidate()
                verify_admission()
                verify_launch()
                verify_package()
                preflight.verify()
                state.verify()

            check()
            # The incumbent must still serve the exact trusted signed-out route through its paired worker.
            native._signed_out_secondary(incumbent, prior['tailscaleProfile'])
            _retain_public_stage(state, reserved, candidate, check)
            local = retained.LocalRecoveryPredecessor(**prior['localPredecessor'])
            with secondary.hold_staged_secondary_https(secondary.NAME, candidate.generation, candidate.stage_sha256,
                    local, lambda: startup._require_local_owner(local, inspect_primary), verify_public=True) as staged:
                policy = confirm_policy()
                review = _successor_review(prior, policy, staged, operation)
                parsed, binding = admission._approval_binding(operation, review, transport.remote_pair_sha256)
                approval = encoded({'schema': admission.APPROVAL, **binding, 'approvalId': digest(encoded({
                    'schema': APPROVAL, 'preflightSha256': preflight_sha256, 'reviewSha256': digest(review),
                }))})
                approval_sha = digest(approval)
                terminal_sha = digest(encoded({'schema': admission.COMPLETE, **binding,
                                                'approvalSha256': approval_sha, 'phase': 'complete'}))
                next_launch = encoded({**old_launch, 'operationId': operation, 'approvalSha256': approval_sha,
                                       'reviewSha256': digest(review), 'publicGeneration': staged.generation,
                                       'publicStageSha256': staged.stage_sha256,
                                       'publicCertificateSha256': staged.certificate_sha256})
                fields = {'activationReceiptSha256': digest(next_launch), 'approvalSha256': approval_sha,
                          'publicTrustReceiptSha256': staged.stage_sha256}
                material = credentials._material(staged, old_launch['backendGeneration'], transport.remote_pair_sha256,
                                                 transport.relay_port, fields, check)
                next_selection = {**selected, 'operationId': operation, 'approvalSha256': approval_sha,
                                  'launchSha256': digest(next_launch),
                                  'envelopeSha256': digest(material['secondary-backend-envelope'])}
                next_plan = startup._plan(package, retained._canonical(next_launch), next_selection, parsed['tailscaleProfile'])
                next_selection['unitPlanSha256'] = digest(encoded(next_plan))
                scope = startup.reviewed_host_scope(package, prior, inspect_primary_scope)
                old_plan = native._native_plan(package, selected, old_launch, prior, host_scope=scope)
                plan = native._native_plan(package, next_selection, retained._canonical(next_launch), parsed, host_scope=scope)
                old_boot, _ = native._boot_plan(package, selected, host_scope=scope)
                next_boot, _ = native._boot_plan(package, next_selection, host_scope=scope)
                if (old_plan['units'] != plan['units'] or set(old_plan['files']) != set(plan['files'])
                        or old_boot != next_boot
                        or any(item != plan['files'][filename] for filename, item in old_plan['files'].items()
                               if filename != str(retained.UNIT_ROOT / incumbent.namespace.service))):
                    fail()
                before = Deployment(selected['operationId'], transport.admission.receipt_sha256, incumbent.generation,
                                    incumbent.stage_sha256, incumbent.certificate_sha256, selected['launchSha256'],
                                    digest(encoded(old_plan)))
                after = Deployment(operation, terminal_sha, staged.generation, staged.stage_sha256, staged.certificate_sha256,
                                   digest(next_launch), digest(encoded(plan)))
                native_review = PromotionReview(staged.origin, slot, preflight_sha256, previous['policyScopeSha256'],
                                                before, after)
                expected = digest(native_review.body())
                phase = 'secondary-certificate-successor-reviewed'
                if approved_sha256 is not None:
                    if approved_sha256 != expected:
                        fail()
                    native._signed_out_secondary(incumbent, prior['tailscaleProfile'])
                    _retain_approval(state, operation, staged, next_launch, next_selection, review, approval,
                                     native_review, terminal_sha, material, fields, check)
                    phase = 'secondary-certificate-successor-approved'
                check()
                return {'phase': phase, 'reviewSha256': expected, 'operationId': operation}


def run_successor(slot, preflight_sha256, approved_sha256=None):
    """Run the fixed preparation against the installed and retained signed authorities."""
    from .recovery_secondary_relay import INPUTS

    try:
        with closing(publisher._Pins()) as pins:
            publisher._activation_lock(pins)
            publisher._producer(pins)
            with startup.hold_configured_secondary_package(require_launcher=False) as (local, package, verify):
                result = prepare_successor(slot, preflight_sha256, package=package, verify_package=verify,
                                           inspect_primary=local.inspect_local_startup_owner,
                                           inspect_primary_scope=local.inspect_local_startup_scope,
                                           policy_inputs=INPUTS, approved_sha256=approved_sha256)
                pins.verify()
        print(json.dumps(result))
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, subprocess.SubprocessError):
        print('Check the protected secondary certificate successor and retained approval.', file=sys.stderr)
        return 1
