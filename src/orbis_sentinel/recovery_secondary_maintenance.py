"""Apply an exact approved certificate through the native secondary promotion owner."""

from contextlib import ExitStack, closing, contextmanager
import fcntl
import json
import os
import subprocess
import sys
import time

from . import host_source_publication as publisher, recovery_https_install as retained
from . import recovery_secondary_admission as admission, recovery_secondary_install as native
from . import recovery_secondary_policy as policy, recovery_secondary_promotion as promotion
from . import recovery_secondary_relay as relay, recovery_secondary_startup as startup
from .bootstrap_source import PrivateDirectory, PrivateFile, digest, encoded, fail, hash_value
from .recovery_secondary_https_namespace import NAME, hold_staged_secondary_https, namespace
from .recovery_secondary_native_actuator import remove_reviewed_stage
from .recovery_secondary_renewal import DIRECTORY as PREFLIGHT, LIMITS, RECEIPT
from .recovery_secondary_runtime_adoption import CAPABILITIES, hold_adopted_runtime
from .recovery_secondary_successor import _hold_approved_record, prepare_successor
from .recovery_tailscale_units import LAUNCHER
from .recovery_worker_provision import _subdirectory


UNIT = 'orbis-sentinel-secondary-certificate-maintenance.service'
COMMAND = '--maintain-secondary-recovery-certificate'
TEMPLATE = 'secondaryMaintenanceTemplate'


def _unit(package):
    if not LAUNCHER.fullmatch(package['launcher']):
        fail()
    placeholder = b'\nExecStart=/usr/bin/false\n'
    template = package[TEMPLATE]
    if template.count(placeholder) != 1:
        fail()
    start = f'\nExecStart=/usr/bin/python3 -I -B {package["launcher"]} {COMMAND}\n'
    return template.replace(placeholder, start.encode('ascii'))


def _unit_plan():
    path = retained.UNIT_ROOT / UNIT
    return path, {'units': [UNIT], 'files': {str(path): None}}


def _loaded(system, path, *, idle=False):
    status = system.state(UNIT)
    if (status['LoadState'] != 'loaded' or status['DropInPaths']
            or status['NeedDaemonReload'] != 'no' or status['FragmentPath'] != str(path)
            or idle and status['ActiveState'] not in ('inactive', 'failed')):
        fail()


def schedule_owner(package, verify, *, predecessor=None, system=None):
    """Install one fixed, signed writer used by the existing maintenance timer."""
    if TEMPLATE not in package:
        return
    publisher._root()
    path, plan = _unit_plan()
    body = _unit(package)
    old = (_unit(predecessor) if predecessor and predecessor.get(TEMPLATE) == package[TEMPLATE] else None)
    system = native.SecondaryNativeSystem() if system is None else system
    system.locate_units(plan)
    staged = path.with_name('.' + UNIT + '-runtime-' + digest(body))
    with closing(publisher._Pins()) as pins:
        current = retained._read_fixed(pins, path, 0o644, optional=True)
        temporary = retained._read_fixed(pins, staged, 0o644, optional=True)
        if temporary not in (None, body) or current not in (None, old, body):
            fail()
        pins.verify()
        verify()
    if current is None:
        if temporary is not None:
            fail()
        retained._new_file(path, body, 0o644)
    elif current != body:
        def authorize():
            verify()
            system.locate_units(plan)
            _loaded(system, path, idle=True)
        authorize()
        retained._new_file(staged, body, 0o644)
        retained._replace_layout_file(staged, path, 0o644, body, current, authorize)
    elif temporary is not None:
        remove_reviewed_stage(staged, 0o644, body, verify)
    system.reload()
    _verify_owner(package, verify, system)


def _verify_owner(package, verify, system):
    path, plan = _unit_plan()
    with closing(publisher._Pins()) as pins:
        system.locate_units(plan)
        if retained._read_fixed(pins, path, 0o644) != _unit(package):
            fail()
        _loaded(system, path)
        verify()
        pins.verify()


def request_maintenance(package, verify, *, system=None):
    if TEMPLATE not in package or not os.path.lexists(admission.STORE / 'active'):
        return False
    system = native.SecondaryNativeSystem() if system is None else system
    _verify_owner(package, verify, system)
    retained._command(retained.SYSTEMCTL, 'start', '--no-block', UNIT)
    return True


@contextmanager
def _hold_runtime():
    with closing(publisher._Pins()) as pins, ExitStack() as source:
        publisher._activation_lock(pins)
        publisher._producer(pins)
        local = retained.EdgeInstall(pins.verify)
        with startup._held_launch_files() as (selected, launch, _):
            original, verify = source.enter_context(local._package(recovery_binding=selected['packageBinding']))
            package, verify_runtime = source.enter_context(hold_adopted_runtime(local, original, selected, launch))

        def verify_source():
            verify()
            verify_runtime()

        verify_source()
        yield local, package, verify_source
        verify_source()


def _capable(package):
    original = publisher.ROOT / 'releases' / package['binding']['version'] / 'bin/orbis-sentinel'
    # The adopted alternative was checked against its own retained capability manifest.
    return package['launcher'] != str(original) or CAPABILITIES <= package['producer']['installation']['files'].keys()


def _prove_ordinary(local, package, verify_source, selected_operation):
    # The normal broker and backend obtain their shared leases only after CAS
    # or rollback releases the exclusive authorizing lease.
    with startup._held_startup_selection() as (selected, _, review, _, verify_launch):
        if selected['operationId'] != selected_operation:
            fail()
        scope = startup.reviewed_host_scope(package, review, local.inspect_local_startup_scope)
        verify_launch()
        native.install_secondary_native(package, verify_source, resume=True, host_scope=scope)
        verify_launch()
    deadline = time.monotonic() + 8
    while True:
        try:
            with startup._hold_secondary_startup(
                    package=package, verify_package=verify_source,
                    inspect_primary=local.inspect_local_startup_owner, policy_inputs=relay.INPUTS) as (
                        selected, review, staged, _, _, _):
                if selected['operationId'] != selected_operation:
                    fail()
                native._signed_out_secondary(staged, review['tailscaleProfile'])
                return
        except (OSError, ValueError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.1)


def promote_approved(operation, review_sha256):
    publisher._root()
    with (_hold_approved_record(operation, review_sha256) as approved,
          _hold_runtime() as (local, package, verify_source),
          PrivateDirectory(relay.INPUTS) as inputs, PrivateFile(inputs, 'verification.json', 16384) as configuration,
          PrivateDirectory(admission.STORE) as store, _subdirectory(store, 'operations') as operations,
          ExitStack() as records):
        selection, _, successor_body, _, _, declaration, verify_approval = approved
        previous, transport, verify_previous = promotion._published_records(records, operations, selection.previous)
        successor = retained._canonical(successor_body)
        generation, pair = declaration['backendGeneration'], transport.remote_pair_sha256
        historical = retained.LocalRecoveryPredecessor(**previous['localPredecessor'])
        if declaration['backendPairSha256'] != pair:
            fail()

        def verify():
            verify_source()
            verify_approval()
            verify_previous()
            configuration.verify()

        def verify_local():
            return startup._require_local_owner(historical, local.inspect_local_startup_owner)

        def verify_forward():
            with (hold_staged_secondary_https(NAME, selection.successor.generation, selection.successor.stage_sha256,
                                              historical, verify_local, verify_public=True) as staged,
                  policy._hold_policy(relay.INPUTS, staged, staged.stage_sha256, verify, staged.verify,
                                      review=(successor_body, pair), retained_generation=generation) as confirm):
                observed = confirm()
                return (observed.configuration_sha256, observed.node_sha256, observed.policy_sha256) == (
                    successor['policyConfigurationSha256'], successor['remoteObservation']['nodeSha256'],
                    successor['remoteObservation']['policySha256'])

        def verify_incumbent(deployment):
            # The exact service files have already been read back by the
            # actuator. Starting the ordinary broker while exclusive would
            # conflict with its own mandatory shared admission lease.
            with hold_staged_secondary_https(NAME, deployment.generation, deployment.stage_sha256,
                                             historical, verify_local, verify_public=True, selected=True) as staged:
                verify()
                return staged.certificate_sha256 == deployment.certificate_sha256

        with policy.hold_reviewed_configuration(configuration.body, encoded(previous), pair,
                                                retained_generation=generation) as (current, _, _, verify_policy):
            def verify_custody():
                verify()
                verify_policy()
            result = promotion.prepare_proved_secondary_promotion(
                operation, review_sha256, package=package, verify_package=verify_custody,
                inspect_primary_scope=local.inspect_local_startup_scope, policy_bytes=encoded(current),
                verify_forward=verify_forward, promote=True, healthy_incumbent=verify_incumbent)
        if result.phase != 'rolled-back-unavailable':
            _prove_ordinary(local, package, verify, result.active_operation)
        return {'phase': result.phase, 'reviewSha256': result.review_sha256}


def run_promotion(operation, review_sha256):
    try:
        result = promote_approved(operation, review_sha256)
        print(json.dumps(result))
        return int(result['phase'] != 'committed')
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, subprocess.SubprocessError):
        print('Check the protected secondary certificate promotion before retrying.', file=sys.stderr)
        return 1


def _interrupted_promotion():
    state_path = namespace(NAME).state
    if not os.path.lexists(state_path / promotion.DIRECTORY):
        return None
    with (PrivateDirectory(admission.STORE) as store, PrivateDirectory(state_path) as state,
          _subdirectory(state, promotion.DIRECTORY) as journal,
          _subdirectory(state, PREFLIGHT) as preflight):
        fcntl.flock(store.fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        slots = os.listdir(journal.fd)
        pending = None
        if len(slots) > 256 or not all(hash_value(slot) for slot in slots):
            fail()
        for slot in slots:
            with _subdirectory(journal, slot) as folder:
                intent = promotion._marker(folder, 'intent.json')
                result = promotion._marker(folder, 'result.json')
                if intent is None:
                    if os.listdir(folder.fd):
                        fail()
                    continue
                approved_sha = intent.get('reviewSha256')
                if not hash_value(approved_sha) or intent.get('schema') != promotion.SCHEMA:
                    fail()
                if result is not None:
                    if (result.get('reviewSha256') != approved_sha or result.get('schema') != promotion.SCHEMA
                            or result.get('phase') not in ('committed', *promotion.ROLLBACK_RESULTS)):
                        fail()
                    if publisher._exists(folder.fd, 'result.json'):
                        continue
                if pending is not None:
                    fail()
                with (_subdirectory(preflight, slot) as prepared,
                      PrivateFile(prepared, RECEIPT, LIMITS[RECEIPT]) as receipt):
                    operation = retained._canonical(receipt.body).get('operationId')
                    with _hold_approved_record(operation, approved_sha) as approved:
                        review = approved[0]
                        previous = intent.get('previous')
                        active = promotion._link(store, 'active')
                        if (review.predecessor_slot != slot or review.preflight_sha256 != digest(receipt.body)
                                or type(previous) is not list or len(previous) != 4
                                or previous[0] != review.previous.operation or active is None
                                or active[0] not in (review.previous.operation, operation)):
                            fail()
                        pending = operation, approved_sha
                        receipt.verify()
        journal.verify()
        store.verify()
        return pending


def maintain_approved():
    if not os.path.lexists(admission.STORE / 'active'):
        return {'phase': 'secondary-public-renewal-inactive'}
    with _hold_runtime() as (local, package, verify):
        # The timer's authority is the exact selected renewal-capable release.
        with local._package() as (controller, verify_controller):
            _verify_owner(controller, verify_controller, native.SecondaryNativeSystem())
            if not _capable(package):
                return {'phase': 'secondary-public-renewal-runtime-upgrade-required'}
        pending = _interrupted_promotion()
        if pending is None:
            authority = {'package': package, 'verify_package': verify, 'policy_inputs': relay.INPUTS,
                         'inspect_primary': local.inspect_local_startup_owner}
            staged = startup.stage_secondary_public_renewal(**authority)
            if staged['phase'] != 'secondary-public-renewal-candidate-staged':
                return staged
            inputs = (staged['predecessorSlot'], staged['receiptSha256'])
            authority['inspect_primary_scope'] = local.inspect_local_startup_scope
            review = prepare_successor(*inputs, **authority)
            approved = prepare_successor(*inputs, **authority, approved_sha256=review['reviewSha256'])
            if approved != {**review, 'phase': 'secondary-certificate-successor-approved'}:
                fail()
            pending = approved['operationId'], approved['reviewSha256']
    return promote_approved(*pending)


def run_maintenance():
    try:
        result = maintain_approved()
        print(json.dumps(result))
        return int(result['phase'] in (*promotion.ROLLBACK_RESULTS, 'secondary-public-renewal-runtime-upgrade-required'))
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, subprocess.SubprocessError):
        print('Secondary certificate maintenance needs attention. Preserve its protected renewal record.', file=sys.stderr)
        return 1
