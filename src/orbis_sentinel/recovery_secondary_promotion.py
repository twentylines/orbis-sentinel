"""Root transaction for one reviewed secondary renewal, with native effects delegated."""

from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass
import errno
import fcntl
from http.client import HTTPException
import os
import stat
import subprocess
from time import monotonic, sleep, time
from urllib.parse import urlsplit

from . import host_source_publication as publisher, recovery_https_install as retained
from . import recovery_secondary_admission as admission, recovery_secondary_https_namespace as secondary
from . import recovery_tailscale as tailscale
from .bootstrap_source import PrivateDirectory, PrivateFile, digest, encoded, fail, hash_value
from .recovery_worker_provision import _subdirectory
from .writer_journal import directory_entries, mount_id

from . import recovery_secondary_renewal as renewal


DIRECTORY = 'renewal-promotion'
SCHEMA = 'orbis.sentinel-secondary-renewal-promotion.v1'
MARKERS = {'intent.json', 'ready.json', 'restore.json', 'result.json', 'promote-selector.json', 'restore-selector.json'}
LINKS = {'promote.link', 'restore.link'}
NATIVE_EFFECT = 'native-effect.json'
MARKERS.add(NATIVE_EFFECT)
MAX_MARKER = 8192
FORWARD_ERRORS = (OSError, ValueError, RuntimeError, HTTPException, subprocess.SubprocessError)
ROLLBACK_RESULTS = ('rolled-back', 'rolled-back-unavailable')


@dataclass(frozen=True)
class Deployment:
    operation: str
    admission_sha256: str
    generation: str
    stage_sha256: str
    certificate_sha256: str
    launch_sha256: str
    native_sha256: str


@dataclass(frozen=True)
class PromotionReview:
    origin: str
    predecessor_slot: str
    preflight_sha256: str
    policy_scope_sha256: str
    previous: Deployment
    successor: Deployment

    def body(self):
        return encoded({'schema': SCHEMA, **asdict(self)})


@dataclass(frozen=True)
class PromotionResult:
    phase: str
    review_sha256: str
    active_operation: str


def _validate_review(review, expected):
    if (type(review) is not PromotionReview or type(review.origin) is not str
            or not all(hash_value(value) for value in (
                review.predecessor_slot, review.preflight_sha256, review.policy_scope_sha256))):
        fail()
    for value in (review.previous, review.successor):
        if type(value) is not Deployment or not all(hash_value(item) for item in asdict(value).values()):
            fail()
    if (any(getattr(review.previous, name) == getattr(review.successor, name)
            for name in Deployment.__dataclass_fields__) or digest(review.body()) != expected):
        fail()


def _published_records(pins, operations, deployment):
    directory = pins.enter_context(_subdirectory(operations, deployment.operation))
    names = ('review.json', 'approval.json', 'complete.json')
    sources = [pins.enter_context(PrivateFile(directory, name, 16384 if name == 'review.json' else 4096))
               for name in names]
    review, approval, terminal = (source.body for source in sources)
    parsed, transport = _deployment_receipt(deployment, review, approval, terminal)

    def verify():
        if set(directory_entries(directory.fd)) != admission.PUBLIC_FILES:
            fail()
        for source in sources:
            source.verify()

    verify()
    return parsed, transport, verify


def _deployment_receipt(deployment, review, approval, terminal):
    transport = admission._check_receipt(deployment.operation, review, approval, terminal)
    parsed = retained._canonical(review)
    if (deployment.admission_sha256, deployment.generation, deployment.stage_sha256, deployment.certificate_sha256) != (
            transport.admission.receipt_sha256, transport.public_generation, parsed['remoteObservation']['receiptSha256'],
            transport.public_certificate_sha256):
        fail()
    return parsed, transport


def _read_preflight(pins, state, review, previous, next_review, transport):
    journal = pins.enter_context(_subdirectory(state, renewal.DIRECTORY))
    fcntl.flock(journal.fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    stage = pins.enter_context(_subdirectory(journal, review.predecessor_slot))
    sources = {name: pins.enter_context(PrivateFile(stage, name, renewal.LIMITS[name])) for name in renewal.RECORD_FILES}
    record = retained._canonical(sources[renewal.RECEIPT].body)
    anchor = record.get('previous')
    if (digest(sources[renewal.RECEIPT].body) != review.preflight_sha256 or record.get('phase') != 'prepared'
            or record.get('schema') != renewal.SCHEMA or record.get('predecessorSlot') != review.predecessor_slot
            or type(anchor) is not dict or type(record.get('successor')) is not dict):
        fail()
    incumbent = review.previous
    candidate = review.successor
    source_hashes = {
        'profileSha256': digest(sources['profile.json'].body), 'factsSha256': digest(sources['facts.json'].body),
        'chainSha256': digest(sources['chain.pem'].body), 'keySha256': digest(sources['key.pem'].body),
    }
    stage_record = retained._canonical(sources['stage.json'].body)
    facts = retained._canonical(sources['facts.json'].body)
    leaf = retained._certificates(sources['chain.pem'].body)[0]
    expected_stage = {
        'schema': secondary.STAGE, 'namespace': secondary.NAME, 'generation': candidate.generation,
        'installationId': transport.admission.installation,
        'primaryPredecessorSha256': digest(encoded(previous['localPredecessor'])), **source_hashes,
    }
    if (any(anchor.get(key) != expected for key, expected in {
            'previousOperationId': incumbent.operation, 'previousLaunchSha256': incumbent.launch_sha256,
            'previousEdgeGeneration': incumbent.generation, 'previousStageSha256': incumbent.stage_sha256,
            'previousCertificateSha256': incumbent.certificate_sha256, 'admissionSha256': incumbent.admission_sha256,
            'backendPairSha256': transport.remote_pair_sha256, 'approvalSha256': transport.approval_sha256,
            'reviewSha256': digest(encoded(previous)), 'policyScopeSha256': review.policy_scope_sha256,
            'primaryPredecessorSha256': expected_stage['primaryPredecessorSha256'],
            'policyConfigurationSha256': previous['policyConfigurationSha256'],
            'nodeSha256': previous['remoteObservation']['nodeSha256'],
            'policySha256': previous['remoteObservation']['policySha256'],
        }.items())
            or stage_record != expected_stage or digest(sources['stage.json'].body) != candidate.stage_sha256
            or facts.get('certificateSha256') != candidate.certificate_sha256
            or retained._certificate_sha(leaf) != candidate.certificate_sha256
            or sources['profile.json'].body != encoded(next_review['tailscaleProfile'])
            or record['successor'] != {**source_hashes, 'stageSha256': candidate.stage_sha256,
                'generation': candidate.generation, 'certificateSha256': candidate.certificate_sha256,
                'leafExpiresAtSec': retained._certificate_expiry(leaf)}
            or type(anchor.get('previousCertificateExpiry')) is not int
            or record['successor']['leafExpiresAtSec'] <= anchor['previousCertificateExpiry']):
        fail()
    # Recompute the original epoch instead of trusting the retained directory name.
    expected_slot = digest(encoded({'schema': renewal.SCHEMA, 'admissionSha256': incumbent.admission_sha256,
                                   'previousLaunchSha256': incumbent.launch_sha256}))
    if expected_slot != review.predecessor_slot:
        fail()

    generations = pins.enter_context(_subdirectory(state, 'generations'))
    previous_stage = pins.enter_context(_subdirectory(generations, incumbent.generation))
    previous_receipt = pins.enter_context(PrivateFile(previous_stage, 'stage.json', renewal.LIMITS['stage.json']))
    previous_chain = pins.enter_context(PrivateFile(previous_stage, 'chain.pem', retained.MAX_CHAIN))
    previous_leaf = retained._certificates(previous_chain.body)[0]
    previous_expiry = retained._certificate_expiry(previous_leaf)
    if (digest(previous_receipt.body) != incumbent.stage_sha256
            or retained._canonical(previous_receipt.body).get('chainSha256') != digest(previous_chain.body)
            or retained._certificate_sha(previous_leaf) != incumbent.certificate_sha256
            or previous_expiry != anchor['previousCertificateExpiry']):
        fail()

    def verify():
        journal.verify()
        if (f'.{review.predecessor_slot}.preparing' in directory_entries(journal.fd)
                or set(directory_entries(stage.fd)) != renewal.RECORD_FILES):
            fail()
        for source in sources.values():
            source.verify()
        previous_receipt.verify()
        previous_chain.verify()

    def verify_forward():
        verify()
        profile = next_review['tailscaleProfile']
        hostname = urlsplit(profile['origin']).hostname
        retained._leaf_scope(leaf, hostname)
        retained._ssl('x509', '-noout', '-checkend', '86400', value=leaf)
        retained._validate_retained(stage, {'schema': retained.TAILSCALE_REQUEST, 'mode': 'import', 'profile': profile}, facts)
        secondary._verify_public_chain(sources['chain.pem'].body, hostname)
        verify()

    verify()
    return verify, verify_forward, previous_expiry


def _same_route(review, before, after, old, new, policy_bytes):
    old_proof, new_proof = before['remoteObservation'], after['remoteObservation']
    if type(policy_bytes) is not bytes or not 0 < len(policy_bytes) <= 16384:
        fail()
    policy, _, _ = tailscale._check_configuration(policy_bytes)
    scope = {key: value for key, value in policy.items() if key != 'edge'}
    old_edge = {key: old_proof[key] for key in admission.EDGE_FIELDS}
    next_edge = {key: new_proof[key] for key in admission.EDGE_FIELDS}
    if (policy['schema'] != tailscale.GATED_SCHEMA or encoded(policy) != policy_bytes
            or policy['edge'] != old_edge or policy['installationId'] != old.admission.installation
            or {key: policy[key] for key in before['tailscaleBinding']} != before['tailscaleBinding']
            or digest(policy_bytes) != before['policyConfigurationSha256']
            or digest(encoded(scope)) != review.policy_scope_sha256
            or digest(encoded({**scope, 'edge': next_edge})) != after['policyConfigurationSha256']
            or review.origin != old.admission.origin or review.origin != new.admission.origin
            or any(before[field] != after[field] for field in (
                'packageSha256', 'localPredecessor', 'tailscaleProfile', 'tailscaleBinding', 'backendEndpoint'))
            or any(old_proof[field] != new_proof[field] for field in (
                'nodeSha256', 'policySha256', 'nodeBindingSha256', 'backendBindingSha256', 'profileSha256'))
            or (old.remote_pair_sha256, old.client_leaf_sha256) != (new.remote_pair_sha256, new.client_leaf_sha256)):
        fail()


def _link(folder, name):
    try:
        info = os.stat(name, dir_fd=folder.fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not stat.S_ISLNK(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
        fail()
    target = os.readlink(name, dir_fd=folder.fd)
    fresh = os.stat(name, dir_fd=folder.fd, follow_symlinks=False)
    if (not os.path.samestat(info, fresh) or info.st_ctime_ns != fresh.st_ctime_ns
            or not target.startswith('operations/') or not hash_value(target.removeprefix('operations/'))):
        fail()
    # Inode, device and owner survive rename. Timestamps need not.
    return [target.removeprefix('operations/'), info.st_dev, info.st_ino, info.st_uid]


def _marker(folder, name):
    names = set(directory_entries(folder.fd))
    pending = f'.{name}.pending'
    if name in names and pending in names:
        fail()
    selected = name if name in names else pending if pending in names else None
    if selected is None:
        return None
    with PrivateFile(folder, selected, MAX_MARKER) as file:
        value = retained._canonical(file.body)
        if encoded(value) != file.body:
            fail()
        return value


def _native_effect_record(folder, review):
    value = _marker(folder, NATIVE_EFFECT)
    if value is None:
        return None
    old = value.get('previousSelection')
    if (value != {'schema': SCHEMA, 'reviewSha256': digest(review.body()), 'previousSelection': old}
            or type(old) is not dict or old.get('operationId') != review.previous.operation
            or old.get('launchSha256') != review.previous.launch_sha256):
        fail()
    return value


class _Transaction:
    def __init__(self, store, folder, review, expected, owner, verify, verify_forward, previous_expiry):
        self.store, self.folder, self.review = store, folder, review
        self.owner, self.verify_ownership, self.verify_forward = owner, verify, verify_forward
        self.expected = expected
        self.previous, self.successor = review.previous, review.successor
        self.base = {'schema': SCHEMA, 'reviewSha256': expected}
        self.previous_expiry = previous_expiry
        self.intent = None

    def _read(self, name):
        value = _marker(self.folder, name)
        if value is not None and any(value.get(key) != item for key, item in self.base.items()):
            fail()
        return value

    def _write(self, name, **fields):
        value = {**self.base, **fields}
        if self._read(name) not in (None, value):
            fail()
        retained._exact_component(self.folder, name, encoded(value))
        return value

    def _selector(self, direction, target):
        record = self._read(direction + '-selector.json')
        if record is None:
            return None
        item = record.get('link')
        if (set(record) != {*self.base, 'link'} or type(item) is not list or len(item) != 4
                or item[0] != target.operation or any(type(num) is not int or num < 0 for num in item[1:])
                or item[-1] != os.geteuid()):
            fail()
        return item

    def _active(self):
        self.verify_ownership()
        self.folder.verify()
        if set(directory_entries(self.store.fd)) != {'active', 'operations'}:
            fail()
        active = _link(self.store, 'active')
        if active is None:
            fail()
        return active

    def _owned(self):
        actual = self.owner.observe()
        if type(actual) is not Deployment or actual not in (self.previous, self.successor):
            fail()
        return actual

    def _permit(self, active):
        if self._active() != active or self.intent is not None and self._read('intent.json') != self.intent:
            fail()

    def _health(self, target, active):
        if self._owned() != target:
            fail()
        self._permit(active)
        alive = self.owner.healthy(target, lambda: self._permit(active))
        self._permit(active)
        if type(alive) is not bool or self._owned() != target:
            fail()
        return alive

    def _native(self, target, active):
        current = self._owned()
        self._permit(active)
        pending = getattr(self.owner, 'pending', None)
        if current != target or pending is not None and pending():
            self.owner.switch(current, target, lambda: self._permit(active))
        self._permit(active)
        if self._owned() != target or pending is not None and pending():
            fail()

    def _move(self, direction, source, target):
        filename = direction + '.link'
        current = self._active()
        record = self._selector(direction, target)
        staged = _link(self.folder, filename)
        if current == record:
            if staged is not None:
                fail()
            return current
        if current != source:
            fail()
        if record is None:
            if staged is not None:
                # A crash before the inode stamp leaves an inert ambiguous link.
                fail()
            os.symlink('operations/' + target.operation, filename, dir_fd=self.folder.fd)
            os.fsync(self.folder.fd)
            staged = _link(self.folder, filename)
            record = self._write(direction + '-selector.json', link=staged)['link']
        else:
            self._write(direction + '-selector.json', link=record)
        if staged is None or staged != record:
            fail()
        self._permit(source)
        if mount_id(self.folder.fd) != mount_id(self.store.fd) or os.fstat(self.folder.fd).st_dev != os.fstat(self.store.fd).st_dev:
            fail()
        os.replace(filename, 'active', src_dir_fd=self.folder.fd, dst_dir_fd=self.store.fd)
        os.fsync(self.store.fd)
        os.fsync(self.folder.fd)
        self._permit(record)
        return record

    def _check_staging(self, direction, record, active):
        link = _link(self.folder, direction + '.link')
        expected = None if record is None or active == record else record
        if link != expected:
            fail()

    def _terminal(self, outcome, active):
        self._permit(active)
        pending = getattr(self.owner, 'pending', None)
        if pending is not None and pending():
            fail()
        if (outcome == 'committed' and (self._read('ready.json') != self.base or self._read('restore.json') is not None
                                      or self._selector('promote', self.successor) != active)
                or outcome in ROLLBACK_RESULTS and (
                    self._read('restore.json') != self.base or active not in (
                        self.intent['previous'], self._selector('restore', self.previous)))):
            fail()
        self._write('result.json', phase=outcome, active=active)
        return PromotionResult(outcome, self.expected, active[0])

    def _begin(self):
        inventory = set(directory_entries(self.folder.fd))
        if inventory - (MARKERS | LINKS | {f'.{name}.pending' for name in MARKERS}):
            fail()
        active = self._active()
        intent = self._read('intent.json')
        if intent is None:
            if inventory or active[0] != self.previous.operation or self._owned() != self.previous:
                fail()
            self.verify_forward()
            if not self._health(self.previous, active):
                fail()
            intent = self._write('intent.json', previous=active)
        original = intent.get('previous')
        if (set(intent) != {*self.base, 'previous'} or type(original) is not list or len(original) != 4
                or original[0] != self.previous.operation or any(type(item) is not int or item < 0 for item in original[1:])
                or original[-1] != os.geteuid()):
            fail()
        self.intent = self._write('intent.json', previous=original)
        return active, original

    def run(self, prove_selected=None):
        active, original = self._begin()
        ready, restore, result = (self._read(name) for name in ('ready.json', 'restore.json', 'result.json'))
        promoted = self._selector('promote', self.successor)
        restored = self._selector('restore', self.previous)
        if (ready not in (None, self.base) or restore not in (None, self.base)
                or promoted is not None and ready is None or restored is not None and (restore is None or promoted is None)
                or active not in (original, promoted, restored)):
            fail()
        # A staged promote link after a rollback stays immutable as evidence.
        # It has no effect and can never be adopted by a later transaction.
        if restored is None or active == promoted:
            self._check_staging('promote', promoted, active)
        elif _link(self.folder, 'promote.link') is not None:
            fail()
        self._check_staging('restore', restored, active)
        if result is not None:
            outcome = result.get('phase')
            if (result != {**self.base, 'phase': outcome, 'active': active}
                    or outcome == 'committed' and (ready is None or restore is not None or active != promoted or self._owned() != self.successor)
                    or outcome in ROLLBACK_RESULTS and (
                        restore is None or active not in (original, restored) or self._owned() != self.previous)
                    or outcome not in ('committed', *ROLLBACK_RESULTS)):
                fail()
            return self._terminal(outcome, active)
        if restore is None:
            # Establish ownership and state consistency outside the rollback
            # catch. A foreign or unexplained checkpoint is never repaired.
            owned = self._owned()
            if (active == promoted or ready is not None) and owned != self.successor:
                fail()
            try:
                self.verify_forward()
                self._native(self.successor, active)
                if prove_selected is None and not self._health(self.successor, active):
                    fail()
            except FORWARD_ERRORS:
                self._permit(active)
                self._owned()
                restore = self._write('restore.json')
            if restore is None:
                self._write('ready.json')
                # Exceptions from the filesystem CAS leave its exact journal
                # replayable. A write error is not a health result.
                active = self._move('promote', original, self.successor)
                try:
                    self.verify_forward()
                    if prove_selected is None:
                        healthy = self._health(self.successor, active)
                    else:
                        self._permit(active)
                        healthy = prove_selected(active)
                        self._permit(active)
                    if healthy is not True:
                        fail()
                except FORWARD_ERRORS:
                    self._permit(active)
                    self._owned()
                    restore = self._write('restore.json')
                if restore is None:
                    return self._terminal('committed', active)
                promoted = active
        self._write('restore.json')
        self._native(self.previous, active)
        expired = time() >= self.previous_expiry
        if not expired and not self._health(self.previous, active):
            fail()
        if active == promoted or active == restored:
            active = self._move('restore', promoted, self.previous)
        return self._terminal('rolled-back-unavailable' if expired else 'rolled-back', active)


@contextmanager
def _hold_promotion_store(*, wait_for_readers=False):
    with PrivateDirectory(admission.STORE.parent) as parent, _subdirectory(parent, admission.STORE.name) as store:
        deadline = monotonic() + 2 if wait_for_readers else None
        while True:
            try:
                fcntl.flock(store.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError as error:
                if deadline is None or error.errno != errno.EAGAIN:
                    raise
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise
                sleep(min(0.1, remaining))
        if wait_for_readers:
            parent.verify()
            store.verify()
        live = True

        def verify():
            if not live:
                fail()
            parent.verify()
            store.verify()
            return True

        try:
            yield parent, store, verify
            verify()
        finally:
            live = False


def _retain_proved_successor(operations, deployment, records, verify):
    """Materialize the exact terminal receipt last under the existing promotion lock."""
    verify()
    with _subdirectory(operations, deployment.operation, create=True) as directory:
        names = set(directory_entries(directory.fd))
        permitted = set(records) | {f'.{name}.pending' for name in records}
        if names - permitted or any({name, f'.{name}.pending'} <= names for name in records):
            fail()
        if 'complete.json' in names and names != admission.PUBLIC_FILES:
            fail()
        for name in names:
            key = name[1:-len('.pending')] if name.startswith('.') else name
            with PrivateFile(directory, name, 16384 if key == 'review.json' else 4096) as present:
                if present.body != records[key]:
                    fail()
                present.verify()
        for name, body in records.items():
            directory.verify()
            verify()
            retained._exact_component(directory, name, body)
        if set(directory_entries(directory.fd)) != admission.PUBLIC_FILES:
            fail()
        verify()


def prepare_proved_secondary_promotion(operation, expected_review_sha256, *, package, verify_package,
                                      inspect_primary_scope, policy_bytes, verify_forward, owner=None, hold_worker=None,
                                      promote=False, healthy_incumbent=None, native_system=None):
    """Retain proved successor admission while the same Root journal keeps its incumbent selected.

    The native supervisor supplies a held process observer, fixed authority
    endpoint verifier and exchange driver. The driver runs both the broker
    and the Root-owned trusted hostname handshake during the held phase.
    The normal selector and general application traffic have no writer here.
    """
    from .recovery_secondary_pre_cas_broker import hold_post_cas_broker, hold_pre_cas_broker
    from .recovery_secondary_health_native import hold_health_worker
    from .recovery_secondary_successor import hold_approved_successor
    from .recovery_secondary_tls_health import observe_tls_health

    publisher._root()
    if type(promote) is not bool:
        fail()
    with (_hold_promotion_store() as (parent, store, verify_store),
          hold_approved_successor(operation, expected_review_sha256, package=package, verify_package=verify_package,
                                  inspect_primary_scope=inspect_primary_scope) as approved, ExitStack() as pins):
        review, _, body, approval, terminal, verify_approved = approved
        state = pins.enter_context(PrivateDirectory(secondary.namespace(secondary.NAME).state))
        if mount_id(state.fd) != mount_id(store.fd) or os.fstat(state.fd).st_dev != os.fstat(store.fd).st_dev:
            fail()
        operations = pins.enter_context(_subdirectory(store, 'operations'))
        before, previous, verify_old = _published_records(pins, operations, review.previous)
        after, successor = _deployment_receipt(review.successor, body, approval, terminal)
        _same_route(review, before, after, previous, successor, policy_bytes)
        verify_stage, verify_trust, previous_expiry = _read_preflight(pins, state, review, before, after, previous)
        verify_published = None

        def verify():
            verify_store()
            verify_approved()
            verify_old()
            verify_stage()
            operations.verify()
            if verify_published is not None:
                verify_published()

        def fresh():
            verify()
            if verify_forward() is not True:
                fail()
            verify_trust()

        with (_subdirectory(state, DIRECTORY, create=True) as journal,
              _subdirectory(journal, review.predecessor_slot, create=True) as folder):
            if owner is None:
                from .recovery_secondary_native_actuator import NativeActuator
                if not promote or not callable(healthy_incumbent):
                    fail()
                owner = NativeActuator(folder, review, package, approved, before, previous, verify,
                                       inspect_primary_scope, healthy_incumbent, system=native_system)
            transaction = _Transaction(store, folder, review, expected_review_sha256, owner, verify, fresh, previous_expiry)

            @contextmanager
            def prove(broker, active):
                def verify_phase():
                    transaction._permit(active)
                    return True

                runner = (hold_worker(review, verify_phase) if hold_worker is not None else
                          hold_health_worker(package, review, expected_review_sha256, verify_package, verify_phase))

                with (runner as (hold_process, verify_endpoint, exchange),
                      broker(parent, store, operation, expected_review_sha256, package=package,
                          verify_package=verify_package, inspect_primary_scope=inspect_primary_scope,
                          policy_bytes=policy_bytes, verify_exclusive_owner=verify_store, verify_phase=verify_phase,
                          hold_process=hold_process, verify_endpoint=verify_endpoint) as (serve, verify_completed)):
                    observed = None

                    def observe():
                        nonlocal observed
                        if observed is not None:
                            fail()
                        verify_phase()
                        observed = observe_tls_health(review.origin)
                        verify_phase()

                    exchange(serve, observe)
                    identity = verify_completed(observed)
                    if identity.origin != review.origin or identity.stage_sha256 != review.successor.stage_sha256:
                        fail()
                    fresh()
                    yield lambda: verify_completed(observed)
                    verify_completed(observed)

            def prove_selected(active):
                with prove(hold_post_cas_broker, active):
                    if transaction._owned() != review.successor:
                        fail()
                return True

            journal_started = set(directory_entries(folder.fd)) - {'intent.json', '.intent.json.pending'}
            if journal_started and not promote:
                fail()
            if not journal_started:
                active, original = transaction._begin()
                if active != original:
                    fail()
                if transaction._owned() == review.previous:
                    fresh()
                    with prove(hold_pre_cas_broker, original) as verify_completed:
                        _retain_proved_successor(operations, review.successor,
                            {'review.json': body, 'approval.json': approval, 'complete.json': terminal}, verify_completed)
                elif not promote:
                    fail()
            _, _, verify_published = _published_records(pins, operations, review.successor)
            if promote:
                return transaction.run(prove_selected)
            return PromotionResult('proved', expected_review_sha256, review.previous.operation)
