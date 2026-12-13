"""Bind a secondary launch to a compatible, signed renewal-capable runtime."""

from contextlib import closing, contextmanager
import os
from pathlib import Path
import subprocess

from .writer_journal import directory_entries
from . import host_source_publication as publisher, recovery_https_install as retained, recovery_secondary_admission as admission
from . import recovery_secondary_broker as broker, recovery_secondary_install as native, recovery_secondary_startup as startup
from . import recovery_secondary_relay as relay
from .bootstrap_source import PrivateDirectory, PrivateFile, digest, encoded, fail, hash_value
from .credential_floor import _version_order
from .recovery_secondary_https_namespace import NAME, hold_staged_secondary_https, namespace
from .recovery_secondary_native_actuator import remove_reviewed_stage
from .recovery_secondary_policy import _hold_policy
from .recovery_secondary_promotion import _hold_promotion_store, _link
from .recovery_tailscale_units import LAUNCHER
from .recovery_worker_provision import _subdirectory


ADOPTION = 'secondary-runtime-adoption.json'
SCHEMA = 'orbis.sentinel-secondary-runtime-adoption.v1'
CAPABILITIES = {
    'src/orbis_sentinel/runtime.py',
    'packaging/systemd/orbis-sentinel-secondary-certificate-maintenance.service',
    *(f'src/orbis_sentinel/recovery_secondary_{part}.py' for part in (
        'health_channel', 'health_entry', 'health_native', 'health_owner', 'health_units', 'maintenance', 'native_actuator',
        'pair_origin', 'pre_cas_broker', 'promotion', 'renewal', 'runtime_adoption',
        'successor', 'tls_health')),
}


def _signed_member_scope(package):
    members = package['producer']['installation']['files']
    scope = {name: members[name] for name in CAPABILITIES if name in members}
    if (set(scope) != CAPABILITIES or any(type(entry) is not dict or set(entry) != {'bytes', 'sha256'}
            or not hash_value(entry['sha256']) or type(entry['bytes']) is not int or not 0 < entry['bytes'] <= 262144
            for entry in scope.values())):
        fail()
    return digest(encoded(scope))


def _runtime_package(previous, selected, binding):
    if (binding != selected['binding'] or binding == previous['binding']
            or _version_order(binding['version']) <= _version_order(previous['binding']['version'])
            or previous['units'] != selected['units'] or previous['relayTemplates'] != selected['relayTemplates']
            or any(not LAUNCHER.fullmatch(package['launcher'])
                   or package['launcher'] != str(publisher.ROOT / 'releases' / package['binding']['version']
                                                  / 'bin/orbis-sentinel') for package in (previous, selected))):
        fail()
    capabilities = _signed_member_scope(selected)
    # Keep the original package identity used by the approved transport and pair.
    return {**previous, 'launcher': selected['launcher']}, capabilities


def _launcher_replacement(body, previous, selected):
    old = b'ExecStart=/usr/bin/python3 -I -B ' + previous.encode('ascii') + b' '
    new = b'ExecStart=/usr/bin/python3 -I -B ' + selected.encode('ascii') + b' '
    if body.count(old) > 1:
        fail()
    return body.replace(old, new)


def compile_adoption(previous, selected, source_release, selection, launch, review, host_scope):
    """Compare both exact signed native plans and emit only necessary launcher effects."""
    if (selection['packageBinding'] != previous['binding'] or selection['operationId'] != launch['operationId']
            or selection['launchSha256'] != digest(encoded(launch))):
        fail()
    candidate, capability_sha256 = _runtime_package(previous, selected, source_release)
    base = native._native_plan(previous, selection, launch, review, host_scope=host_scope)
    effective_selection = {**selection, 'unitPlanSha256':
        digest(encoded(startup._plan(candidate, launch, selection, review['tailscaleProfile'])))}
    effect = native._native_plan(candidate, effective_selection, launch, review, host_scope=host_scope)
    if base['units'] != effect['units'] or base['files'].keys() != effect['files'].keys():
        fail()
    boot_before, boot_anchor = native._boot_plan(previous, selection, host_scope=host_scope)
    boot_after, boot_effect = native._boot_plan(candidate, effective_selection, host_scope=host_scope)
    owned = []
    stable = []
    documents = (
        *((Path(name), base['files'][name]['body'].encode('ascii'), effect['files'][name]['body'].encode('ascii'))
          for name in base['files']),
        (retained.UNIT_ROOT / native.BOOT, boot_before, boot_after),
    )
    for path, old, new in documents:
        if new != _launcher_replacement(old, previous['launcher'], candidate['launcher']):
            fail()
        (owned if old != new else stable).append((path, 0o644, old, new))
    if (len(owned) != 4 or {path.name for path, _, _, _ in owned} != {
            namespace(NAME).service, native.BOOT, broker.SERVICE, relay.SERVICE}):
        fail()

    install = namespace(NAME).state / 'native-install'
    identity = {'schema': native.SCHEMA, 'operationId': launch['operationId']}
    owned.extend((
        (install / native.INTENT, 0o600, encoded({**identity, 'planSha256': digest(encoded(base))}),
         encoded({**identity, 'planSha256': digest(encoded(effect))})),
        (install / native.BOOT_INTENT, 0o600, boot_anchor, boot_effect),
        (namespace(NAME).state / 'launch-authorizations' / startup.SELECTION_FILE, 0o600,
         encoded(selection), encoded(effective_selection)),
    ))
    record = {
        'schema': SCHEMA, 'operationId': launch['operationId'], 'launchSha256': selection['launchSha256'],
        'packageBinding': previous['binding'], 'runtimeBinding': source_release, 'capabilitySha256': capability_sha256,
        'initialUnitPlanSha256': selection['unitPlanSha256'], 'adoptedUnitPlanSha256': effective_selection['unitPlanSha256'],
        'backendGeneration': launch['backendGeneration'], 'backendPairSha256': launch['backendPairSha256'],
    }
    return record, owned, stable


def review_installed_runtime(previous, candidate, selection, launch, review, host_scope, verify_source):
    """Require the exact release selected by the existing signed activation authority."""
    publisher._root()
    with closing(publisher._Pins()) as pins:
        publisher._activation_lock(pins)
        if verify_source() is False:
            fail()
        active = publisher._producer(pins)
        binding = retained._edge_package_binding(active['installation'])
        if active['installation'] != candidate['producer']['installation']:
            fail()
        result = compile_adoption(previous, candidate, binding, selection, launch, review, host_scope)
        pins.verify()
        if verify_source() is False:
            fail()
        return result


@contextmanager
def hold_adopted_runtime(local, previous, selection, launch_bytes):
    """Reopen the adopted signed payload while retaining the original pair authority."""
    root = namespace(NAME).state
    path = root / 'native-install' / ADOPTION
    if not os.path.lexists(path):
        yield previous, lambda: None
        if os.path.lexists(path):
            fail()
        return
    with (PrivateDirectory(root) as state, _subdirectory(state, 'native-install') as install,
          PrivateFile(install, ADOPTION, 8192) as source):
        launch = retained._canonical(launch_bytes)
        record = retained._canonical(source.body)
        binding, runtime = record.get('packageBinding'), record.get('runtimeBinding')
        if (set(record) != {'schema', 'operationId', 'launchSha256', 'packageBinding', 'runtimeBinding',
                           'capabilitySha256', 'initialUnitPlanSha256', 'adoptedUnitPlanSha256',
                           'backendGeneration', 'backendPairSha256'}
                or record['schema'] != SCHEMA or binding != selection['packageBinding']
                or binding != previous['binding'] or type(runtime) is not dict
                or not all(hash_value(record[name]) for name in set(record) - {'schema', 'packageBinding', 'runtimeBinding'})
                or any(record[name] != launch[name] for name in ('backendGeneration', 'backendPairSha256'))
                or record['initialUnitPlanSha256'] == record['adoptedUnitPlanSha256']):
            fail()
        if selection['operationId'] == record['operationId']:
            if (selection['launchSha256'] != record['launchSha256'] or selection['unitPlanSha256'] not in
                    (record['initialUnitPlanSha256'], record['adoptedUnitPlanSha256'])):
                fail()
            if selection['unitPlanSha256'] == record['initialUnitPlanSha256']:
                yield previous, source.verify
                source.verify()
                return

        with local._package(recovery_binding=runtime) as (installed, verify_package):
            effective, capabilities = _runtime_package(previous, installed, runtime)
            if capabilities != record['capabilitySha256']:
                fail()

            def verify():
                source.verify()
                verify_package()

            verify()
            yield effective, verify
            verify()


def adopt_secondary_runtime(previous, candidate, selection, launch, review, host_scope, verify_source,
                            verify_ordinary, *, system=None, verify_before=None, verify_after=None):
    """Apply and verify only the compatible launcher transition, or restore its exact predecessor."""
    publisher._root()
    if not callable(verify_ordinary):
        fail()
    with closing(publisher._Pins()) as signed:
        publisher._activation_lock(signed)
        if publisher._producer(signed)['installation'] != candidate['producer']['installation']:
            fail()

        def verify_selected():
            signed.verify()
            if verify_source() is False:
                fail()

        return _apply_adoption(previous, candidate, selection, launch, review, host_scope,
                               verify_selected, verify_ordinary, system=system,
                               verify_before=verify_before or verify_ordinary, verify_after=verify_after or verify_ordinary)


def _apply_adoption(previous, candidate, selection, launch, review, host_scope, verify_source,
                    verify_ordinary, *, system, verify_before, verify_after):
    record, mutable, stable = review_installed_runtime(previous, candidate, selection, launch, review,
                                                       host_scope, verify_source)
    system = native.SecondaryNativeSystem() if system is None else system
    ns = namespace(NAME)
    source_operation = selection['operationId']
    expected_active = None

    def change(*, adopting):
        nonlocal expected_active
        desired = {path: after if adopting else before for path, _, before, after in mutable}
        with (_hold_promotion_store(wait_for_readers=not adopting) as (_, store, verify_store),
              PrivateDirectory(ns.state) as protected,
              _subdirectory(protected, 'native-install') as install, _subdirectory(store, 'operations') as operations,
              _subdirectory(operations, source_operation) as published,
              PrivateFile(published, 'review.json', 16384) as approved_review,
              PrivateFile(published, 'approval.json', 4096) as approval,
              PrivateFile(published, 'complete.json', 4096) as terminal,
              _subdirectory(protected, 'launch-authorizations') as launches,
              PrivateFile(launches, source_operation + '.json', 4096) as approved_launch):
            active = _link(store, 'active')
            transport = admission._check_receipt(source_operation, approved_review.body, approval.body, terminal.body)
            if (active is None or active[0] != source_operation or expected_active not in (None, active)
                    or approved_review.body != encoded(review) or approved_launch.body != encoded(launch)
                    or transport.approval_sha256 != selection['approvalSha256']
                    or transport.remote_pair_sha256 != record['backendPairSha256']):
                fail()
            expected_active = active

            def permit():
                verify_store()
                if (_link(store, 'active') != active or verify_source() is False
                        or set(directory_entries(published.fd)) != admission.PUBLIC_FILES):
                    fail()
                for item in (approved_review, approval, terminal, approved_launch):
                    item.verify()

            def files():
                permit()
                with closing(publisher._Pins()) as pins:
                    for path, mode, before, _ in stable:
                        if retained._read_fixed(pins, path, mode) != before:
                            fail()
                    native._check_boot_dependency(pins, retained.UNIT_ROOT / native.BOOT)
                    observed = {}
                    staged = {}
                    for path, mode, before, after in mutable:
                        body = retained._read_fixed(pins, path, mode)
                        if body not in (before, after):
                            fail()
                        observed[path] = body
                        temporary = path.with_name('.' + path.name + '.runtime-adoption')
                        pending = temporary.with_name('.' + temporary.name + '.pending')
                        ready = retained._read_fixed(pins, temporary, mode, optional=True)
                        incomplete = retained._read_fixed(pins, pending, mode, optional=True)
                        if (ready not in (None, before, after) or incomplete not in (None, before, after)
                                or ready is not None and incomplete is not None):
                            fail()
                        if ready is not None or incomplete is not None:
                            staged[path] = (temporary, ready) if ready is not None else (pending, incomplete)
                    pins.verify()
                return observed, staged

            observed, staged = files()
            intent = install.path / ADOPTION
            if os.path.lexists(intent):
                with PrivateFile(install, ADOPTION, 8192) as stamped:
                    if stamped.body != encoded(record):
                        fail()
                    stamped.verify()
            elif not adopting or staged or any(observed[path] != before for path, _, before, _ in mutable):
                fail()
            else:
                permit()
                with PrivateDirectory(retained.STATE) as custody:
                    retained._retain_runtime(custody, candidate)
                retained._exact_component(install, ADOPTION, encoded(record))

            names = [path.name for path, mode, _, _ in mutable if mode == 0o644]
            system.locate_units({'units': names, 'files': {str(retained.UNIT_ROOT / name): None for name in names}})
            if not staged and observed == desired:
                if any(system.state(name)['NeedDaemonReload'] != 'no' for name in (ns.service, broker.SERVICE, native.BOOT)):
                    permit()
                    system.reload()
                return
            for name in (ns.service, broker.SERVICE):
                state = system.state(name)
                if (state['LoadState'] != 'loaded' or state['FragmentPath'] != str(retained.UNIT_ROOT / name)
                        or state['DropInPaths']):
                    fail()
                if state['ActiveState'] != 'inactive' and not (name == ns.service and state['ActiveState'] == 'failed'):
                    permit()
                    system.stop(name)
                    if system.state(name)['ActiveState'] != 'inactive':
                        fail()
            # The launch selector is always last.
            for path, mode, _, _ in mutable:
                observed, staged = files()
                current = observed[path]
                wanted = desired[path]
                prepared = staged.get(path)
                if prepared is not None and (current == wanted or prepared[1] != wanted):
                    remove_reviewed_stage(prepared[0], mode, prepared[1], permit)
                if current != wanted:
                    temporary = path.with_name('.' + path.name + '.runtime-adoption')
                    permit()
                    retained._new_file(temporary, wanted, mode)
                    retained._replace_layout_file(temporary, path, mode, wanted, current, permit)
            permit()
            system.reload()
            applied, staged = files()
            if staged or applied != desired:
                fail()

    marker = ns.state / 'native-install' / ADOPTION
    if not os.path.lexists(marker) and verify_before() is not True:
        fail()
    try:
        change(adopting=True)
        if verify_after() is not True:
            fail()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        if expected_active is None or not os.path.lexists(marker):
            raise
        change(adopting=False)
        if verify_ordinary() is not True:
            fail()
        return 'runtime-restored'
    return 'runtime-adopted'


def _verify_after_adoption(verify_ordinary, hold_repair_authority, verify_selected, expected_launcher, system):
    if verify_ordinary(report_unreachable=True):
        return True
    with hold_repair_authority() as (plan, verify):
        if plan['package']['launcher'] != expected_launcher:
            fail()
        opened = native.reopen_secondary_https_socket(plan, verify, system=system)
    try:
        return verify_ordinary(probe=native._wait_signed_out_secondary)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        if opened:
            native.stop_reopened_secondary_https_socket(plan, verify_selected, system=system)
        raise


def adopt_installed_secondary_runtime(local):
    """Use the existing signed-runtime adoption command for an eligible secondary."""
    if not os.path.lexists(admission.STORE / 'active'):
        return None
    with startup._held_startup_selection() as (selection, launch, review, _, verify_launch):
        verify_launch()
    binding = selection['packageBinding']
    predecessor = retained.LocalRecoveryPredecessor(**review['localPredecessor'])
    system = native.SecondaryNativeSystem()

    @contextmanager
    def hold_repair_authority():
        from .recovery_listener_install import _observe_root_listener

        with (startup.hold_configured_secondary_package(require_launcher=False) as (_, package, verify_package),
              startup._held_startup_selection() as (observed, current, approved, review_bytes, verify_selection),
              local._held_local_predecessor(probe=True) as (owner, plan, intent)):
            if observed['operationId'] != selection['operationId'] or current != launch or approved != review:
                fail()
            startup._require_local_owner(predecessor, lambda: owner)
            worker, _ = _observe_root_listener(plan, intent, local.system)
            if worker['executableIdentity'] == intent['recovery']['process']['executableIdentity']:
                fail()

            def verify():
                verify_package()
                verify_selection()
                if _observe_root_listener(plan, intent, local.system)[0] != worker:
                    fail()
                return True

            with (hold_staged_secondary_https(NAME, launch['publicGeneration'], launch['publicStageSha256'], predecessor,
                      lambda: predecessor, verify_public=True, selected=True) as staged,
                  _hold_policy(relay.INPUTS, staged, launch['publicStageSha256'], verify,
                               verify, review=(review_bytes, launch['backendPairSha256'])) as confirm):
                policy = confirm()
                remote = review['remoteObservation']
                if (policy.configuration_sha256, policy.node_sha256, policy.policy_sha256) != (
                        review['policyConfigurationSha256'], remote['nodeSha256'], remote['policySha256']):
                    fail()
                yield startup._plan(package, launch, observed, review['tailscaleProfile']), verify

    def verify_ordinary(*, report_unreachable=False, probe=native._signed_out_secondary):
        with (startup.hold_configured_secondary_package(require_launcher=False) as (runtime, package, verify_package),
              startup._held_startup_selection() as (observed, current, policy, _, verify),
              hold_staged_secondary_https(NAME, launch['publicGeneration'], launch['publicStageSha256'], predecessor,
                  lambda: startup._require_local_owner(predecessor, runtime.inspect_local_startup_owner),
                  verify_public=True, selected=True) as staged):
            if observed['operationId'] != selection['operationId'] or current != launch or policy != review:
                fail()
            startup._require_local_owner(predecessor, runtime.inspect_local_predecessor)
            try:
                probe(staged, review['tailscaleProfile'])
            except native.STARTUP_TRANSPORT_ERRORS:
                if report_unreachable:
                    return False
                raise
            verify()
            with startup._hold_secondary_startup(package=package, verify_package=verify_package,
                    inspect_primary=runtime.inspect_local_startup_owner, policy_inputs=relay.INPUTS) as (
                    _, _, _, _, confirm, _):
                observed_policy = confirm()
                remote = review['remoteObservation']
                if (observed_policy.configuration_sha256, observed_policy.node_sha256, observed_policy.policy_sha256) != (
                        review['policyConfigurationSha256'], remote['nodeSha256'], remote['policySha256']):
                    fail()
            return True

    def verify_selected():
        verify_previous()
        verify_candidate()
        return True

    def verify_before():
        plan = startup._plan(previous, launch, selection, review['tailscaleProfile'])
        if not native.secondary_https_start_limit_hit(plan, verify_selected, system=system):
            return verify_ordinary()
        with hold_repair_authority() as (installed, check):
            if installed != plan or not native.secondary_https_start_limit_hit(installed, check, system=system):
                fail()
        return True

    def verify_after(expected_launcher):
        return _verify_after_adoption(verify_ordinary, hold_repair_authority, verify_selected, expected_launcher, system)

    with (local._package(recovery_binding=binding) as (previous, verify_previous),
          local._package() as (candidate, verify_candidate)):
        if candidate['binding'] == binding or CAPABILITIES <= previous['producer']['installation']['files'].keys():
            return 'runtime-current'
        if not CAPABILITIES <= candidate['producer']['installation']['files'].keys():
            return 'runtime-current'
        with hold_adopted_runtime(local, previous, selection, encoded(launch)) as (effective, verify_effective):
            if effective['launcher'] != previous['launcher']:
                verify_effective()
                if not verify_after(effective['launcher']):
                    fail()
                return 'runtime-current'

        scope = startup.reviewed_host_scope(previous, review, local.inspect_local_startup_scope)
        return adopt_secondary_runtime(previous, candidate, selection, launch, review, scope,
                                       verify_selected, verify_ordinary, system=system, verify_before=verify_before,
                                       verify_after=lambda: verify_after(candidate['launcher']))
