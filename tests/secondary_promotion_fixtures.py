"""Compare exact plans and exercise the renewal journal with controlled fixtures."""

from contextlib import ExitStack, closing
import os
from pathlib import Path
import stat

from orbis_sentinel import host_source_publication as publisher, recovery_https_install as retained
from orbis_sentinel import recovery_secondary_admission as admission, recovery_secondary_install as native
from orbis_sentinel import recovery_secondary_startup as startup
from orbis_sentinel.bootstrap_source import PrivateDirectory, PrivateFile, digest, encoded, fail, hash_value, mount_id
from orbis_sentinel.recovery_secondary_credentials import CREDENTIALS
from orbis_sentinel.recovery_secondary_https_activation import SecondaryHttpsSystem, _hold_native_secondary_process
from orbis_sentinel.recovery_secondary_https_namespace import NAME, namespace
from orbis_sentinel.recovery_secondary_promotion import (
    DIRECTORY, _Transaction, _hold_promotion_store, _published_records, _read_preflight, _same_route, _validate_review,
)
from orbis_sentinel.recovery_worker_provision import _subdirectory
from orbis_sentinel.writer_journal import seal


def _loaded_credentials(root, expected):
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if set(os.listdir(fd)) != set(expected) or not os.fstatvfs(fd).f_flag & os.ST_RDONLY:
            fail()
        for name, source_hash in expected.items():
            item = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
            with os.fdopen(item, 'rb') as stream:
                info = os.fstat(stream.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                        or not 0 < info.st_size <= CREDENTIALS[name]
                        or digest(stream.read(CREDENTIALS[name] + 1)) != source_hash
                        or seal(info) != seal(os.stat(name, dir_fd=fd, follow_symlinks=False))):
                    fail()
        if not os.path.samestat(os.fstat(fd), root.lstat()):
            fail()
    finally:
        os.close(fd)


def observe_native_promotion(review, expected_review_sha256, *, package, verify_package, verify_authority,
                             inspect_primary_scope, policy_bytes, system=None, observation_system=None):
    """Match the exact installed side without counting ownership as TLS health."""
    from orbis_sentinel.recovery_secondary_pair_origin import hold_original_pair

    publisher._root()
    _validate_review(review, expected_review_sha256)
    manager = native.SecondaryNativeSystem() if system is None else system
    edge_system = SecondaryHttpsSystem() if observation_system is None else observation_system
    ns = namespace(NAME)
    with (PrivateDirectory(admission.STORE.parent) as parent, _subdirectory(parent, admission.STORE.name) as store,
          _subdirectory(store, 'operations') as operations, startup._held_launch_files() as (selection, raw, verify_launch),
          PrivateDirectory(ns.state) as state, _subdirectory(state, 'native-install') as installed, ExitStack() as pins):
        def check():
            if verify_authority() is False:
                fail()
            verify_package()
            verify_launch()
            parent.verify()
            operations.verify()

        check()
        previous, old_transport, verify_old = _published_records(pins, operations, review.previous)
        successor, new_transport, verify_new = _published_records(pins, operations, review.successor)
        _same_route(review, previous, successor, old_transport, new_transport, policy_bytes)
        old_pair, verify_origin = pins.enter_context(hold_original_pair(previous,
            retained._canonical(raw)['backendGeneration'], old_transport.remote_pair_sha256))
        choices = ((review.previous, previous, old_transport), (review.successor, successor, new_transport))
        deployment, expected_review, transport = next(
            (option for option in choices if option[0].operation == selection['operationId']), (None, None, None))
        if (deployment is None or selection['launchSha256'] != deployment.launch_sha256
                or selection['approvalSha256'] != transport.approval_sha256):
            fail()
        approved = pins.enter_context(_subdirectory(operations, deployment.operation))
        approval = pins.enter_context(PrivateFile(approved, 'approval.json', 4096))
        approval, _ = admission._approval_parts(deployment.operation, encoded(expected_review), approval.body,
                                                selection['approvalSha256'])
        launch, parsed = startup._launch_record(raw, selection, approval, retained_backend_generation=old_pair['pairId'])
        scope = startup.reviewed_host_scope(package, parsed, inspect_primary_scope)
        edge = startup._plan(package, launch, selection, parsed['tailscaleProfile'])
        plan = native._native_plan(package, selection, launch, parsed, host_scope=scope)
        if digest(encoded(plan)) != deployment.native_sha256:
            fail()
        manager.locate_units(plan)
        files = pins.enter_context(closing(publisher._Pins()))
        for filename, item in plan['files'].items():
            if retained._read_fixed(files, Path(filename), 0o644) != item['body'].encode('ascii'):
                fail()
        receipt = pins.enter_context(PrivateFile(installed, native.INTENT, 4096))
        boot_receipt = pins.enter_context(PrivateFile(installed, native.BOOT_INTENT, 4096))
        boot_file = retained.UNIT_ROOT / native.BOOT
        boot, expected_boot = native._boot_plan(package, selection, host_scope=scope)
        if (receipt.body != encoded({'schema': native.SCHEMA, 'operationId': deployment.operation,
                                    'planSha256': deployment.native_sha256})
                or boot_receipt.body != expected_boot or retained._read_fixed(files, boot_file, 0o644) != boot):
            fail()
        native._check_boot_dependency(files, boot_file)
        native._check_boot_service(manager, boot_file)
        state_fields = ('ActiveState', 'MainPID', *edge['expectedService'])
        socket_fields = ('ActiveState', *edge['expectedSocket'])
        service = edge_system.show(ns.service, state_fields)
        socket = edge_system.show(ns.socket, socket_fields)
        if (any(service[field] != value for field, value in edge['expectedService'].items()
                if field != 'RestrictAddressFamilies')
                or sorted(service['RestrictAddressFamilies'].split()) != sorted(
                    edge['expectedService']['RestrictAddressFamilies'].split())
                or socket['ActiveState'] not in ('active', 'inactive')
                or any(socket[field] != value for field, value in edge['expectedSocket'].items())):
            fail()
        if service['ActiveState'] == 'active':
            expected = {name: digest(retained._read_fixed(files, Path(filename), 0o600, maximum=CREDENTIALS[name]))
                        for name, filename in edge['credentialSources'].items()}
            if expected['secondary-backend-envelope'] != selection['envelopeSha256']:
                fail()
            with _hold_native_secondary_process(edge, selection['unitPlanSha256'], verify_package,
                                                verify_launch, system=edge_system) as process:
                if str(process.identity.main_pid) != service['MainPID']:
                    fail()
                _loaded_credentials(Path('/proc') / str(process.identity.main_pid) / 'root'
                                    / edge['credentialDirectory'].lstrip('/'), expected)
        elif service['ActiveState'] not in ('inactive', 'failed') or service['MainPID'] != '0':
            fail()
        if service != edge_system.show(ns.service, state_fields) or socket != edge_system.show(ns.socket, socket_fields):
            fail()
        receipt.verify()
        boot_receipt.verify()
        files.verify()
        verify_old()
        verify_new()
        verify_origin()
        check()
        if startup.reviewed_host_scope(package, parsed, inspect_primary_scope) != scope:
            fail()
        return deployment


def apply_secondary_promotion(expected_review_sha256, *, hold_reviewed, owner):
    """Exercise the production transaction with two fixture-owned admissions."""
    publisher._root()
    if not hash_value(expected_review_sha256):
        fail()
    state_path = namespace(NAME).state
    with _hold_promotion_store() as (_, store, verify_store), ExitStack() as pins:
        review, previous_policy, verify_owner, verify_forward = pins.enter_context(hold_reviewed())
        _validate_review(review, expected_review_sha256)
        if verify_owner() is False:
            fail()
        state = pins.enter_context(PrivateDirectory(state_path))
        if mount_id(state.fd) != mount_id(store.fd) or os.fstat(state.fd).st_dev != os.fstat(store.fd).st_dev:
            fail()
        operations = pins.enter_context(_subdirectory(store, 'operations'))
        launches = pins.enter_context(_subdirectory(state, 'launch-authorizations'))
        if publisher._exists(launches.fd, review.successor.operation + '.renewal-approved.json'):
            fail()
        before, previous, verify_old = _published_records(pins, operations, review.previous)
        after, successor, verify_new = _published_records(pins, operations, review.successor)
        _same_route(review, before, after, previous, successor, previous_policy)
        verify_stage, verify_stage_forward, previous_expiry = _read_preflight(pins, state, review, before, after, previous)

        def verify():
            if verify_owner() is False:
                fail()
            verify_store()
            operations.verify()
            verify_old()
            verify_new()
            verify_stage()

        def fresh():
            verify()
            if verify_forward() is False:
                fail()
            verify_stage_forward()

        verify()
        with (_subdirectory(state, DIRECTORY, create=True) as journal,
              _subdirectory(journal, review.predecessor_slot, create=True) as folder):
            return _Transaction(store, folder, review, expected_review_sha256, owner, verify, fresh, previous_expiry).run()
