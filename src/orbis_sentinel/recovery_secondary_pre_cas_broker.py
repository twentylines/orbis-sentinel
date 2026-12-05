"""Authenticate the health-only successor while the incumbent remains selected."""

from contextlib import ExitStack, closing, contextmanager
import os
import re

from . import host_source_publication as publisher, recovery_backend_tls as tls
from . import recovery_secondary_admission as admission, recovery_secondary_startup as startup
from . import recovery_secondary_health_channel as channel
from .bootstrap_source import PrivateDirectory, PrivateFile, digest, encoded, fail, hash_value
from .recovery_secondary_health_entry import MODE
from .recovery_secondary_edge_client import verify_renewal_pair_tls
from .recovery_secondary_https_activation import (
    INVOCATION, PID, SecondaryHttpsProcessIdentity, SecondaryHttpsProcessWitness, _observe_process,
)
from .recovery_secondary_https_namespace import NAME, namespace
from .recovery_secondary_promotion import (
    DIRECTORY, NATIVE_EFFECT, SCHEMA, _link, _native_effect_record, _published_records, _read_preflight, _same_route,
)
from .recovery_secondary_successor import hold_approved_successor
from .recovery_secondary_tls_health import HEALTH_SERVICE, SecondaryTlsHealthIdentity, health_port
from .recovery_https_edge import TAILSCALE_BIND
from .recovery_https_install import EdgeSystem, boot_identity
from .recovery_tailscale_units import LAUNCHER
from .recovery_worker_provision import _subdirectory


HEALTH_PRINCIPAL = HEALTH_SERVICE.removesuffix('.service')
HEALTH_PROFILE = {'LoadState': 'loaded', 'ActiveState': 'active', 'SubState': 'running', 'ControlPID': '0',
                  'NeedDaemonReload': 'no', 'User': HEALTH_PRINCIPAL, 'Group': HEALTH_PRINCIPAL,
                  'DynamicUser': 'yes', 'NoNewPrivileges': 'yes', 'CapabilityBoundingSet': '',
                  'ProtectSystem': 'strict', 'ProtectHome': 'yes', 'SupplementaryGroups': '',
                  'RestrictAddressFamilies': 'AF_INET AF_UNIX'}


def _process_matches(expected, observed, port):
    if (type(expected) is not SecondaryHttpsProcessIdentity
            or type(observed) is not SecondaryHttpsProcessIdentity or expected != observed
            or not all(type(part) is int and part > 0 for part in (expected.main_pid, expected.uid, expected.gid))
            or expected.uid != expected.gid
            or not isinstance(expected.invocation_id, str) or INVOCATION.fullmatch(expected.invocation_id) is None
            or expected.invocation_id == '0' * 32 or not hash_value(expected.boot_sha256)
            or type(expected.start_time_ticks) is not int or expected.start_time_ticks <= 0
            or type(expected.listener_inode) is not int or expected.listener_inode <= 0
            or any(gid != expected.gid for gid in expected.supplementary_gids)
            or not isinstance(expected.control_group, str) or not expected.control_group.endswith('/' + HEALTH_SERVICE)
            or (expected.listener_fd, expected.listener_address, expected.listener_port) != (3, TAILSCALE_BIND, port)):
        fail()


@contextmanager
def hold_supervised_health_process(origin, stage_sha256, *, package, verify_package, verify_unit, show=None):
    """Read the fixed health worker through systemd and its inherited Linux listener."""
    publisher._root()
    launch = package['launcher']
    port = health_port(origin)
    if (type(launch) is not str or LAUNCHER.fullmatch(launch) is None or not hash_value(stage_sha256)
            or type(port) is not int or not 1024 <= port <= 65535):
        fail()
    show = EdgeSystem._show if show is None else show
    argv = ['/usr/bin/python3', '-I', '-B', launch, MODE, stage_sha256, str(os.getpid())]
    keys = (*HEALTH_PROFILE, 'MainPID', 'InvocationID', 'ControlGroup')

    def observe():
        verify_package()
        if verify_unit() is not True:
            fail()
        boot = boot_identity()
        facts = show(HEALTH_SERVICE, keys)
        facts['RestrictAddressFamilies'] = ' '.join(sorted(facts['RestrictAddressFamilies'].split()))
        pid, invocation, group = (facts[name] for name in ('MainPID', 'InvocationID', 'ControlGroup'))
        if (any(facts[name] != value for name, value in HEALTH_PROFILE.items())
                or PID.fullmatch(pid) is None or INVOCATION.fullmatch(invocation) is None
                or not re.fullmatch(r'(?:/[A-Za-z0-9_.@-]+)*/' + re.escape(HEALTH_SERVICE), group)):
            fail()
        fields, listener = _observe_process(pid, argv, HEALTH_PRINCIPAL, group, TAILSCALE_BIND, port)
        current = show(HEALTH_SERVICE, keys)
        current['RestrictAddressFamilies'] = ' '.join(sorted(current['RestrictAddressFamilies'].split()))
        if facts != current or boot != boot_identity() or verify_unit() is not True:
            fail()
        start, uid, gid, groups = fields
        identity = SecondaryHttpsProcessIdentity(int(pid), invocation, boot, start, uid, gid, groups, group,
                                                  listener['inode'], listener['fd'], listener['address'], listener['port'])
        _process_matches(identity, identity, port)
        return identity

    original = observe()
    live = True

    def verify():
        if not live or observe() != original:
            fail()

    try:
        yield SecondaryHttpsProcessWitness(original, verify)
        verify()
    finally:
        live = False


@contextmanager
def _hold_cas_broker(parent, store, operation, expected_review_sha256, *, package, verify_package,
                        inspect_primary_scope, policy_bytes, verify_exclusive_owner, verify_phase, hold_process,
                        verify_endpoint, after_cas):
    """Allow one exact TLS health exchange for a protected promotion phase."""
    from .recovery_secondary_pair_origin import hold_original_pair

    publisher._root()
    if parent.path != admission.STORE.parent or store.path != admission.STORE:
        fail()
    if not all(callable(check) for check in (verify_exclusive_owner, verify_phase, hold_process, verify_endpoint)):
        fail()
    if verify_exclusive_owner() is not True or verify_phase() is not True:
        fail()
    with (hold_approved_successor(operation, expected_review_sha256, package=package, verify_package=verify_package,
                                 inspect_primary_scope=inspect_primary_scope) as approved,
          PrivateDirectory(namespace(NAME).state) as state, _subdirectory(store, 'operations') as operations,
          startup._held_launch_files() as (incumbent, launch, verify_launch), ExitStack() as pins):
        review, selected, candidate_bytes, approval_bytes, complete, verify_approved = approved
        previous, transport, verify_previous = _published_records(pins, operations, review.previous)
        successor = admission._check_receipt(operation, candidate_bytes, approval_bytes, complete)
        candidate = admission._canonical(candidate_bytes)
        _same_route(review, previous, candidate, transport, successor, policy_bytes)
        active = _link(store, 'active')
        if active is None or selected['packageBinding'] != incumbent['packageBinding']:
            fail()
        journal = pins.enter_context(_subdirectory(state, DIRECTORY))
        slot = pins.enter_context(_subdirectory(journal, review.predecessor_slot))
        intent = pins.enter_context(PrivateFile(slot, 'intent.json', 8192))
        base = {'schema': SCHEMA, 'reviewSha256': expected_review_sha256}
        phase_files = ()
        if after_cas:
            published, published_transport, verify_successor = _published_records(pins, operations, review.successor)
            ready = pins.enter_context(PrivateFile(slot, 'ready.json', 8192))
            promoted = pins.enter_context(PrivateFile(slot, 'promote-selector.json', 8192))
            phase_files = (ready, promoted)
            effect = _native_effect_record(slot, review)
            if effect is not None:
                marker = pins.enter_context(PrivateFile(slot, NATIVE_EFFECT, 8192))
                if marker.body != encoded(effect):
                    fail()
                phase_files += (marker,)
            original = admission._canonical(intent.body).get('previous')
            if (published != candidate or published_transport != successor or incumbent != selected
                    or active[0] != operation or type(original) is not list or len(original) != 4
                    or original[0] != review.previous.operation
                    or any(type(value) is not int or value < 0 for value in original[1:])
                    or original[1] != active[1] or original[2] == active[2] or original[3] != active[3]
                    or ready.body != encoded(base) or promoted.body != encoded({**base, 'link': active})):
                fail()
        else:
            original = active
            if (active[0] != review.previous.operation
                    or (incumbent['operationId'], incumbent['launchSha256'], incumbent['approvalSha256'])
                    != (active[0], review.previous.launch_sha256, transport.approval_sha256)
                    or digest(launch) != review.previous.launch_sha256):
                fail()

            def verify_successor():
                return None

        exact = {**base, 'previous': original}
        if intent.body != encoded(exact):
            fail()
        verify_preflight, verify_trust, _ = _read_preflight(pins, state, review, previous, candidate, transport)
        owner, verify_origin = pins.enter_context(hold_original_pair(previous,
            admission._canonical(launch)['backendGeneration'], transport.remote_pair_sha256))
        pair = pins.enter_context(tls._held_generation(owner, owner['pairId'], transport.remote_pair_sha256))
        if pair.manifest['client']['leafSha256'] != successor.client_leaf_sha256:
            fail()
        generations = pins.enter_context(_subdirectory(state, 'generations'))
        generation = pins.enter_context(_subdirectory(generations, review.successor.generation))
        public_stage = pins.enter_context(PrivateFile(generation, 'stage.json', 4096))
        hashes = admission._canonical(public_stage.body)
        if (digest(public_stage.body) != review.successor.stage_sha256
                or not all(hash_value(hashes[name]) for name in ('chainSha256', 'keySha256'))):
            fail()

        live = True
        attempted = False
        issued = None
        completed = False
        checked_backend = False
        expected_files = {'intent.json', *(item.name for item in phase_files)}

        def verify_checkpoint():
            if (not live or verify_exclusive_owner() is not True or verify_phase() is not True
                    or _link(store, 'active') != active or set(os.listdir(slot.fd)) != expected_files):
                fail()
            parent.verify()
            store.verify()
            operations.verify()
            intent.verify()
            verify_approved()
            verify_previous()
            verify_successor()
            for source in phase_files:
                source.verify()
            verify_launch()
            verify_preflight()
            verify_origin()
            public_stage.verify()
            pair.verify()

        verify_checkpoint()
        verify_trust()

        @contextmanager
        def hold_authority(peer):
            nonlocal issued
            peer_port = health_port(review.origin)
            with hold_process(review.origin, review.successor.stage_sha256) as observed:
                if type(observed) is not SecondaryHttpsProcessWitness:
                    fail()
                expected = observed.identity
                _process_matches(expected, expected, peer_port)
                if peer != (expected.main_pid, expected.uid, expected.gid):
                    fail()
                identity = SecondaryTlsHealthIdentity(review.origin, review.successor.stage_sha256,
                    review.successor.certificate_sha256, hashes['chainSha256'], hashes['keySha256'],
                    expected.listener_inode)
                issued = identity

                def verify(value):
                    if value != identity:
                        fail()
                    verify_checkpoint()
                    observed.verify()
                    return True

                verify(identity)
                yield identity, verify
                verify(identity)

        def serve(connection):
            nonlocal attempted, completed
            with closing(connection):
                if attempted:
                    fail()
                verify_checkpoint()
                attempted = True
                channel.serve_health_authority(connection, hold_authority, verify_endpoint)
                verify_checkpoint()
                completed = True

        def verify_completed(observed_leaf_sha256):
            nonlocal checked_backend
            verify_checkpoint()
            if (not completed or issued is None or not hash_value(observed_leaf_sha256)
                    or observed_leaf_sha256 != issued.leaf_sha256):
                fail()
            if after_cas and not checked_backend:
                def verify_selected():
                    verify_checkpoint()
                    return True

                if verify_renewal_pair_tls(successor, owner, pair, verify_selected) is not True:
                    fail()
                checked_backend = True
            return issued

        try:
            yield serve, verify_completed
            verify_checkpoint()
        finally:
            live = False


def hold_pre_cas_broker(parent, store, operation, expected_review_sha256, **checks):
    return _hold_cas_broker(parent, store, operation, expected_review_sha256, after_cas=False, **checks)


def hold_post_cas_broker(parent, store, operation, expected_review_sha256, **checks):
    return _hold_cas_broker(parent, store, operation, expected_review_sha256, after_cas=True, **checks)
