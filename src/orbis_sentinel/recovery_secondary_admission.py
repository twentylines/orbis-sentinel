"""Publish and hold an independently verified secondary recovery admission."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
import fcntl
import os
from typing import Callable, ContextManager, Iterator

from . import host_source_publication as publisher
from .bootstrap_source import PrivateDirectory, PrivateFile, create_file, digest, encoded, fail, hash_value
from .recovery_backend_tls import _make_role_root
from .recovery_https_edge import TAILSCALE_INGRESS, loopback_ingress
from .recovery_https_install import STATE, _exact_component, _prior_link, _select
from .recovery_listener_install import _canonical
from .recovery_secondary_review import REVIEW, require_backend_binding
from .recovery_sessions import SecondaryRecoveryAdmission
from .recovery_worker_provision import _subdirectory
from .writer_journal import directory_entries, seal


STORE = STATE / 'secondary-admission'
APPROVAL = 'orbis.sentinel-recovery-secondary-approval.v1'
COMPLETE = 'orbis.sentinel-recovery-secondary-complete.v1'
RETIRED = 'orbis.sentinel-recovery-secondary-retired.v1'
PUBLIC_FILES = {'review.json', 'approval.json', 'complete.json'}
EDGE_FIELDS = ('generation', 'receiptSha256', 'profileSha256', 'certificateSha256')
PENDING = '.active.pending'


@dataclass(frozen=True)
class CurrentSecondaryProvision:
    """Fresh review bytes and the observed remote mTLS pair receipt digest."""

    review: bytes
    remote_pair_sha256: str


@dataclass(frozen=True)
class SecondaryLaunchApproval:
    """An explicit Root approval held before publishing remote admission."""

    operation: str
    review: bytes = field(repr=False)
    approval_sha256: str
    remote_pair_sha256: str


@dataclass(frozen=True)
class SecondaryTransportAdmission:
    """The authenticated route and the exact distinct private backend binding."""

    admission: SecondaryRecoveryAdmission
    address: str
    port: int
    client_leaf_sha256: str
    remote_pair_sha256: str
    approval_sha256: str
    public_generation: str
    public_profile_sha256: str
    public_certificate_sha256: str
    relay_port: int


def _selected(root):
    if set(directory_entries(root.fd)) != {'active', 'operations'}:
        fail()
    identity = seal(os.stat('active', dir_fd=root.fd, follow_symlinks=False))
    operation = _prior_link(root, directory='operations')
    if not hash_value(operation) or seal(os.stat('active', dir_fd=root.fd, follow_symlinks=False)) != identity:
        fail()
    return operation, identity


def _approval_binding(operation, review, remote_pair):
    plan = _canonical(review)
    if (set(plan) != {'schema', 'operationId', 'packageSha256', 'localPredecessor', 'tailscaleProfile',
                      'tailscaleBinding', 'backendEndpoint', 'policyConfigurationSha256', 'remoteObservation'}
            or plan['schema'] != REVIEW or plan['operationId'] != operation):
        fail()
    primary = plan['localPredecessor']
    profile = plan['tailscaleProfile']
    remote = plan['remoteObservation']
    backend = plan['backendEndpoint']
    tailscale = plan['tailscaleBinding']
    if (any(type(value) is not dict for value in (primary, profile, remote, tailscale))
            or set(tailscale) != {'tailnet', 'nodeId', 'tag', 'relayPort'}
            or type(tailscale['relayPort']) is not int or not 1024 <= tailscale['relayPort'] <= 65535
            or type(profile.get('origin')) is not str or loopback_ingress(profile['origin']) != TAILSCALE_INGRESS
            or 'upstreamPort' not in profile or 'backendBindingSha256' not in remote
            or not all(name in remote for name in EDGE_FIELDS)):
        fail()
    require_backend_binding(backend, profile, tailscale)
    if remote['backendBindingSha256'] != digest(encoded(backend)):
        fail()
    edge = {key: remote[key] for key in EDGE_FIELDS}
    identity = {key: primary.get(field) for key, field in (
        ('installationId', 'installation_id'), ('setupSha256', 'setup_sha256'),
        ('primaryPairSha256', 'primary_pair_sha256'))}
    required_hashes = (*identity.values(), *edge.values(), remote_pair)
    if (not all(hash_value(value) for value in required_hashes)
            or remote_pair == identity['primaryPairSha256']
            or edge['generation'] in (primary.get('anchor_generation'), primary.get('active_generation'))
            or edge['receiptSha256'] in (primary.get('anchor_receipt_sha256'), primary.get('active_receipt_sha256'))
            or edge['certificateSha256'] == primary.get('certificate_sha256')
            or edge['profileSha256'] != digest(encoded(profile))):
        fail()
    binding = {'operationId': operation, 'reviewSha256': digest(review), **identity,
               'remoteEdge': edge, 'remoteBackend': backend, 'remotePairSha256': remote_pair}
    return plan, binding


def _check_receipt(operation, review, approval, terminal):
    approved = _canonical(approval)
    complete = _canonical(terminal)
    remote_pair = approved.get('remotePairSha256')
    plan, binding = _approval_binding(operation, review, remote_pair)
    if (not hash_value(approved.get('approvalId'))
            or approved != {'schema': APPROVAL, **binding, 'approvalId': approved['approvalId']}
            or complete != {'schema': COMPLETE, **binding, 'approvalSha256': digest(approval), 'phase': 'complete'}):
        fail()
    authority = SecondaryRecoveryAdmission(plan['tailscaleProfile']['origin'], binding['installationId'], binding['setupSha256'],
                                           binding['primaryPairSha256'], digest(terminal))
    backend = binding['remoteBackend']
    public = binding['remoteEdge']
    return SecondaryTransportAdmission(authority, backend['address'], backend['port'],
                                       backend['clientLeafSha256'], remote_pair, digest(approval),
                                       public['generation'], public['profileSha256'], public['certificateSha256'],
                                       plan['tailscaleBinding']['relayPort'])


def _approval_parts(operation, review, approval, approval_sha256):
    approved = _canonical(approval)
    remote_pair = approved.get('remotePairSha256')
    _, binding = _approval_binding(operation, review, remote_pair)
    if (digest(approval) != approval_sha256 or not hash_value(approved.get('approvalId'))
            or approved != {'schema': APPROVAL, **binding, 'approvalId': approved['approvalId']}):
        fail()
    return SecondaryLaunchApproval(operation, review, approval_sha256, remote_pair), binding


@contextmanager
def _held_provision(verify_current, review, remote_pair, check_custody):
    if not callable(verify_current):
        fail()
    held = verify_current()
    if not callable(getattr(held, '__enter__', None)) or not callable(getattr(held, '__exit__', None)):
        fail()
    with held as observe:
        if not callable(observe):
            fail()

        def check_provision():
            current = observe()
            if (type(current) is not CurrentSecondaryProvision or type(current.review) is not bytes
                    or current.review != review or not hash_value(current.remote_pair_sha256)
                    or current.remote_pair_sha256 != remote_pair):
                fail()
            check_custody()

        check_provision()
        try:
            yield check_provision
        finally:
            check_provision()
    check_custody()


@contextmanager
def _pending_operation(operation, *, create):
    if not hash_value(operation):
        fail()
    if create:
        _make_role_root(STORE)
    with PrivateDirectory(STORE) as root:
        fcntl.flock(root.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if set(directory_entries(root.fd)) - {'operations'}:
            fail()
        with (_subdirectory(root, 'operations', create=create) as operations,
              _subdirectory(operations, operation, create=create) as directory):
            if set(directory_entries(directory.fd)) - {'review.json', '.review.json.pending',
                                                  'approval.json', '.approval.json.pending'}:
                fail()
            yield directory
            directory.verify()
            operations.verify()
            root.verify()


def stage_secondary_review(operation, provision, verify_current):
    """Retain the exact unapproved review and return the two digests to review."""
    publisher._root()
    if type(provision) is not CurrentSecondaryProvision or type(provision.review) is not bytes:
        fail()
    _approval_binding(operation, provision.review, provision.remote_pair_sha256)
    with _pending_operation(operation, create=True) as directory:
        with _held_provision(verify_current, provision.review, provision.remote_pair_sha256, directory.verify):
            _exact_component(directory, 'review.json', provision.review)
    return digest(provision.review), provision.remote_pair_sha256


def approve_secondary_review(operation, review_sha256, remote_pair_sha256, approval_id, verify_current):
    """Retain explicit Root approval without opening the browser or relay route."""
    publisher._root()
    if not all(hash_value(value) for value in (review_sha256, remote_pair_sha256, approval_id)):
        fail()
    with (_pending_operation(operation, create=False) as directory,
          PrivateFile(directory, 'review.json', 16384) as review):
        if digest(review.body) != review_sha256 or '.review.json.pending' in directory_entries(directory.fd):
            fail()
        _, binding = _approval_binding(operation, review.body, remote_pair_sha256)
        approval = encoded({'schema': APPROVAL, **binding, 'approvalId': approval_id})
        with _held_provision(verify_current, review.body, remote_pair_sha256, review.verify):
            _exact_component(directory, 'approval.json', approval)
        return digest(approval)


@contextmanager
def hold_secondary_launch_approval(operation, approval_sha256, verify_current):
    """Hold the reviewed local startup inputs while the remote selector is absent."""
    publisher._root()
    if not hash_value(approval_sha256):
        fail()
    with (_pending_operation(operation, create=False) as directory,
          PrivateFile(directory, 'review.json', 16384) as review,
          PrivateFile(directory, 'approval.json', 4096) as approval):
        pending, _ = _approval_parts(operation, review.body, approval.body, approval_sha256)

        def check_custody():
            if set(directory_entries(directory.fd)) != {'review.json', 'approval.json'}:
                fail()
            directory.verify()
            review.verify()
            approval.verify()

        check_custody()
        with _held_provision(verify_current, review.body, pending.remote_pair_sha256, check_custody):
            yield pending, check_custody


@contextmanager
def hold_retained_secondary_launch_approval(operation, approval_sha256):
    """Read exact Root launch custody across startup and publication, until retirement."""
    publisher._root()
    if not all(hash_value(value) for value in (operation, approval_sha256)):
        fail()
    with (PrivateDirectory(STORE.parent) as parent, _subdirectory(parent, STORE.name) as root,
          _subdirectory(root, 'operations') as operations, _subdirectory(operations, operation) as directory,
          PrivateFile(directory, 'review.json', 16384) as review,
          PrivateFile(directory, 'approval.json', 4096) as approval, ExitStack() as resources):
        fcntl.flock(root.fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        pending, binding = _approval_parts(operation, review.body, approval.body, approval_sha256)
        active = _prior_link(root, directory='operations')
        expected_root = {'operations', 'active'} if active else {'operations'}
        files = {'review.json', 'approval.json'}
        complete = None
        if 'complete.json' in directory_entries(directory.fd):
            complete = resources.enter_context(PrivateFile(directory, 'complete.json', 4096))
            expected = encoded({'schema': COMPLETE, **binding, 'approvalSha256': approval_sha256, 'phase': 'complete'})
            if complete.body != expected:
                fail()
            files.add('complete.json')
        if active not in (None, operation) or (active is not None and complete is None):
            fail()

        def check():
            for pinned in (parent, root, operations, directory, review, approval):
                pinned.verify()
            if (set(directory_entries(root.fd)) != expected_root or _prior_link(root, directory='operations') != active
                    or set(directory_entries(directory.fd)) != files):
                fail()
            if complete is not None:
                complete.verify()

        check()
        yield pending, check
        check()


def publish_initial(operation, approval_sha256, verify_current):
    """Publish only the first proved secondary route, or replay that same operation."""
    publisher._root()
    if not hash_value(operation) or not hash_value(approval_sha256):
        fail()
    with (PrivateDirectory(STORE.parent) as parent, _subdirectory(parent, STORE.name) as root,
          ExitStack() as retained):
        fcntl.flock(root.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        previous = _prior_link(root, directory='operations')
        pending = _prior_link(root, name=PENDING, directory='operations')
        if previous not in (None, operation) or pending not in (None, operation) or (previous and pending):
            fail()
        expected_root = {'operations'}
        if previous:
            expected_root.add('active')
        if pending:
            expected_root.add(PENDING)
        operations = retained.enter_context(_subdirectory(root, 'operations'))
        directory = retained.enter_context(_subdirectory(operations, operation))
        review = retained.enter_context(PrivateFile(directory, 'review.json', 16384))
        approval = retained.enter_context(PrivateFile(directory, 'approval.json', 4096))
        if digest(approval.body) != approval_sha256:
            fail()
        approved = _canonical(approval.body)
        terminal = encoded({
            **{key: value for key, value in approved.items() if key not in ('schema', 'approvalId')},
            'schema': COMPLETE, 'approvalSha256': approval_sha256, 'phase': 'complete',
        })
        transport = _check_receipt(operation, review.body, approval.body, terminal)
        files = {'review.json', 'approval.json'}
        complete = None
        if 'complete.json' in directory_entries(directory.fd):
            complete = retained.enter_context(PrivateFile(directory, 'complete.json', 4096))
            files.add('complete.json')
        if (previous or pending) and complete is None:
            fail()

        def check_custody():
            for protected in (parent, root, operations, directory, review, approval):
                protected.verify()
            if (set(directory_entries(root.fd)) != expected_root
                    or set(directory_entries(directory.fd)) != files
                    or any(not hash_value(name) for name in directory_entries(operations.fd))
                    or _prior_link(root, directory='operations') != previous
                    or _prior_link(root, name=PENDING, directory='operations') != pending):
                fail()
            if complete is not None:
                complete.verify()
                if complete.body != terminal:
                    fail()

        check_custody()
        published_here = False
        try:
            with _held_provision(verify_current, review.body, transport.remote_pair_sha256, check_custody) as verify:
                if complete is None:
                    create_file(directory, 'complete.json', terminal)
                    complete = retained.enter_context(PrivateFile(directory, 'complete.json', 4096))
                    files.add('complete.json')
                verify()
                if previous is None:
                    _select(root, operation, None, directory='operations')
                    published_here = True
                    previous, pending = operation, None
                    expected_root = {'active', 'operations'}
                    os.fsync(root.fd)
        except (OSError, ValueError, RuntimeError):
            if published_here and _prior_link(root, directory='operations') == operation:
                root.verify()
                os.unlink('active', dir_fd=root.fd)
                os.fsync(root.fd)
            raise
        return transport.admission


def retire_active(operation, complete_sha256):
    """Retire one exact secondary authority from local Root, even during provider outage."""
    publisher._root()
    if not hash_value(operation) or not hash_value(complete_sha256):
        fail()
    with PrivateDirectory(STORE.parent) as parent, _subdirectory(parent, STORE.name) as root:
        fcntl.flock(root.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        active = _prior_link(root, directory='operations')
        if active not in (operation, None):
            fail()
        expected_root = {'operations', 'active'} if active else {'operations'}
        with (_subdirectory(root, 'operations') as operations,
              _subdirectory(operations, operation) as directory,
              PrivateFile(directory, 'review.json', 16384) as review,
              PrivateFile(directory, 'approval.json', 4096) as approval,
              PrivateFile(directory, 'complete.json', 4096) as terminal):
            _check_receipt(operation, review.body, approval.body, terminal.body)
            if digest(terminal.body) != complete_sha256:
                fail()
            before = set(directory_entries(directory.fd))
            marker = 'retired.json'
            after = {*PUBLIC_FILES, marker}
            if set(directory_entries(root.fd)) != expected_root or before not in (PUBLIC_FILES, after):
                fail()
            if active is None and before != after:
                fail()
            expected = encoded({'schema': RETIRED, 'operationId': operation, 'completeSha256': complete_sha256})
            if before == PUBLIC_FILES:
                create_file(directory, marker, expected)
            with PrivateFile(directory, marker, 4096) as retired:
                if retired.body != expected:
                    fail()
                for protected in (parent, root, operations, directory, review, approval, terminal, retired):
                    protected.verify()
                if (set(directory_entries(root.fd)) != expected_root or set(directory_entries(directory.fd)) != after
                        or _prior_link(root, directory='operations') != active):
                    fail()
                if active:
                    os.unlink('active', dir_fd=root.fd)
                    os.fsync(root.fd)
            return digest(expected)


@contextmanager
def _hold_selected():
    publisher._root()
    with PrivateDirectory(STORE.parent) as parent, _subdirectory(parent, STORE.name) as root:
        fcntl.flock(root.fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        selected = _selected(root)
        with (_subdirectory(root, 'operations') as operations,
              _subdirectory(operations, selected[0]) as directory,
              PrivateFile(directory, 'review.json', 16384) as review,
              PrivateFile(directory, 'approval.json', 4096) as approval,
              PrivateFile(directory, 'complete.json', 4096) as terminal):
            transport = _check_receipt(selected[0], review.body, approval.body, terminal.body)

            def check_custody():
                parent.verify()
                root.verify()
                operations.verify()
                for receipt in (review, approval, terminal):
                    receipt.verify()
                if (set(directory_entries(directory.fd)) != PUBLIC_FILES or _selected(root) != selected
                        or any(not hash_value(name) for name in directory_entries(operations.fd))):
                    fail()

            check_custody()
            yield transport, review.body, check_custody
            check_custody()


def active_pair_selection():
    """Read the approved selection for reconciliation without opening admission."""
    from .recovery_secondary_pair_origin import hold_selected_pair

    with (_hold_selected() as (transport, review, _),
          hold_selected_pair(review, transport.remote_pair_sha256) as (owner, _)):
        return owner['pairId'], transport.admission.receipt_sha256


def active_pair_generation():
    return active_pair_selection()[0]


@contextmanager
def hold_active_transport(
    verify_current: Callable[[], ContextManager[Callable[[], CurrentSecondaryProvision]]],
) -> Iterator[SecondaryTransportAdmission]:
    """Hold the receipt and independent live custody for the full consumer lease.

    The installed verifier must hold both approved routes and return a fresh
    observation function. It receives no receipt fields to echo back.
    """
    with (_hold_selected() as (transport, review, check_custody),
          _held_provision(verify_current, review, transport.remote_pair_sha256, check_custody)):
        yield transport


@contextmanager
def hold_active(
    verify_current: Callable[[], ContextManager[Callable[[], CurrentSecondaryProvision]]],
) -> Iterator[SecondaryRecoveryAdmission]:
    with hold_active_transport(verify_current) as transport:
        yield transport.admission
