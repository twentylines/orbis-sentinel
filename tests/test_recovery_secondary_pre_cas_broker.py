"""Exchange the pending TLS-only identity from a real exclusive lock."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from orbis_sentinel import recovery_secondary_admission as admission
from orbis_sentinel import recovery_secondary_health_channel as channel
from orbis_sentinel import recovery_secondary_install as native
from orbis_sentinel import recovery_secondary_pre_cas_broker as broker
from orbis_sentinel import recovery_secondary_proof as proof
from orbis_sentinel import recovery_secondary_promotion as promotion
from orbis_sentinel import recovery_secondary_startup as startup
from orbis_sentinel import recovery_secondary_tls_health as tls_health
from orbis_sentinel.bootstrap_source import PrivateDirectory, digest, encoded, fail
from orbis_sentinel.recovery_secondary_https_activation import SecondaryHttpsProcessIdentity, SecondaryHttpsProcessWitness
from orbis_sentinel.recovery_secondary_tls_health import HEALTH_SERVICE
from orbis_sentinel.recovery_worker_provision import _subdirectory
import test_recovery_secondary_successor as prior


class InterruptedPublication(BaseException):
    pass


# On Darwin the test transport takes the PID directly from LOCAL_PEERPID.
# UID/GID presentation adapts the test host account only. Shipped code uses Linux SO_PEERCRED.
def kernel_pid(connection):
    if sys.platform == 'darwin':
        return struct.unpack('i', connection.getsockopt(0, 2, 4))[0]
    return struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]


CHILD = """
import json, socket, struct, sys
from dataclasses import asdict
from types import SimpleNamespace
from orbis_sentinel import recovery_secondary_health_channel as channel
target, root, stage = sys.argv[1], int(sys.argv[2]), sys.argv[3]

try:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(8)
        conn.connect(target)
        if sys.platform == 'darwin':
            # LOCAL_PEERPID becomes unavailable after peer shutdown. Linux
            # SO_PEERCRED retains the peer credentials of the connected socket.
            connected_pid = struct.unpack('i', conn.getsockopt(0, 2, 4))[0]
            channel.proof = SimpleNamespace(_peer=lambda sock: (connected_pid, 0, 0) if sock is conn else None)
        else:
            def peer(sock):
                pid = struct.unpack('3i', sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]
                return pid, 0, 0
            channel.proof = SimpleNamespace(_peer=peer)
        with channel.hold_health_authority(conn, root, stage, lambda: True) as (identity, verify):
            verify(identity)
        print(json.dumps(asdict(identity),sort_keys=True))
except (OSError, ValueError):
    sys.exit(1)
"""


class PreCasBrokerTests(unittest.TestCase):
    def setUp(self):
        fixture = prior.SecondarySuccessorTests('test_exact_review_and_approval_retain_one_inert_native_successor')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture = fixture
        self.source = fixture.source
        with patch.object(native, '_signed_out_secondary'):
            self.expected = fixture.inspect()['reviewSha256']
            fixture.inspect(self.expected)
        self.review = native.retained._canonical(fixture.authorized.read_bytes())['review']
        self.stage = self.review['successor']['stage_sha256']
        self.phase = True
        self.locked = False
        self.alive = True
        self.intent = self.source.state / promotion.DIRECTORY / fixture.slot
        self.intent.mkdir(mode=0o700, parents=True)
        self.intent.parent.chmod(0o700)
        self.pointer = self.source.state / 'launch-authorizations' / startup.SELECTION_FILE
        self.original_pointer = self.pointer.read_bytes()
        self.next_pointer = encoded(native.retained._canonical(fixture.authorized.read_bytes())['selection'])
        self.current = promotion.Deployment(**self.review['previous'])
        self.incumbent_health_checks = 0
        self.old_admission_inode = fixture.held.lstat().st_ino
        self.old_admission = fixture.held.readlink()

    @contextmanager
    def exclusive(self):
        with PrivateDirectory(admission.STORE.parent) as parent, _subdirectory(parent, admission.STORE.name) as store:
            fcntl.flock(store.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.locked = True
            self.source.write(self.intent / 'intent.json', encoded({
                'schema': promotion.SCHEMA, 'reviewSha256': self.expected, 'previous': promotion._link(store, 'active'),
            }))
            try:
                yield parent, store
            finally:
                self.locked = False

    @contextmanager
    def supervised(self, pid, origin, stage):
        self.assertEqual((origin, stage), (self.review['origin'], self.stage))
        process = SecondaryHttpsProcessIdentity(pid, 'a' * 32, 'b' * 64, 23, 62000, 62000, (62000,),
                    '/system.slice/' + HEALTH_SERVICE, 37, 3, '127.0.0.2', tls_health.HEALTH_PORT)

        def verify():
            if not self.alive:
                fail()

        yield SecondaryHttpsProcessWitness(process, verify)
        verify()

    def hold(self, parent, store, pid, **overrides):
        kwargs = {'package': self.fixture.fixture.package, 'verify_package': lambda: True,
                  'inspect_primary_scope': lambda: (self.source.primary, self.fixture.fixture.scope),
                  'policy_bytes': self.source.effective_policy._configuration,
                  'verify_exclusive_owner': lambda: self.locked, 'verify_phase': lambda: self.phase,
                  'hold_process': lambda origin, stage: self.supervised(pid, origin, stage),
                  'verify_endpoint': lambda: True}
        return broker.hold_pre_cas_broker(parent, store, self.fixture.operation, self.expected, **{**kwargs, **overrides})

    def assert_incumbent(self):
        self.assert_selectors()
        self.assertFalse(self.fixture.admission_directory.exists())

    def assert_selectors(self):
        self.assertEqual(self.fixture.held.readlink(), self.old_admission)
        self.assertEqual(self.fixture.held.lstat().st_ino, self.old_admission_inode)
        self.assertEqual(self.pointer.read_bytes(), self.original_pointer)

    def exchange(self, *, wrong_peer=False):
        with (TemporaryDirectory(prefix='unix-') as route,
              socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener):
            endpoint = str(Path(route) / 'h.sock')
            listener.bind(endpoint)
            listener.listen(1)
            listener.settimeout(10)
            with subprocess.Popen([sys.executable, '-B', '-c', CHILD, endpoint, str(os.getpid()), self.stage],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as worker:
                def peer(conn):
                    return kernel_pid(conn), 62000, 62000

                @contextmanager
                def pin(conn, expected_pid):
                    def verify():
                        if kernel_pid(conn) != expected_pid or worker.poll() is not None:
                            fail()
                    verify()
                    yield verify

                conn, _ = listener.accept()
                with (conn, self.exclusive() as (parent, store),
                      patch.object(channel, 'os', SimpleNamespace(geteuid=lambda: 0)),
                      patch.object(proof, '_peer', side_effect=peer), patch.object(channel, '_hold_peer', pin),
                      self.hold(parent, store, worker.pid + int(wrong_peer)) as (serve, verify_completed)):
                    self.assertEqual(kernel_pid(conn), worker.pid)
                    with self.assertRaises(BlockingIOError), admission._hold_selected():
                        self.fail('Normal shared admission entered the exclusive transaction')
                    if wrong_peer:
                        with self.assertRaises(ValueError):
                            serve(conn)
                    else:
                        serve(conn)
                        self.assertEqual(verify_completed(self.review['successor']['certificate_sha256']).stage_sha256,
                                         self.stage)
                    with self.assertRaises(ValueError):
                        verify_completed('f' * 64)
                    replay, client = socket.socketpair()
                    with replay, client, self.assertRaises(ValueError):
                        serve(replay)
                    self.assert_incumbent()
                output, stderr = worker.communicate(timeout=10)
                self.assertEqual(worker.returncode, int(wrong_peer), stderr)
        if wrong_peer:
            self.assertEqual(output, '')
            return
        expected = {'origin': self.review['origin'], 'stage_sha256': self.stage, 'listener_inode': 37,
                    'leaf_sha256': self.review['successor']['certificate_sha256'],
                    'chain_sha256': digest(self.source.new_chain), 'key_sha256': digest(self.source.new_key)}
        self.assertEqual(json.loads(output), expected)
        self.assertEqual(set(expected), {'origin', 'stage_sha256', 'listener_inode', 'leaf_sha256',
                                        'chain_sha256', 'key_sha256'})

    @unittest.skipUnless(sys.platform in ('linux', 'darwin'), 'Kernel Unix peer PID unavailable')
    def test_actual_separately_supervised_process_receives_the_exact_identity_only_once(self):
        self.exchange()

    @unittest.skipUnless(sys.platform in ('linux', 'darwin'), 'Kernel Unix peer PID unavailable')
    def test_wrong_actual_peer_pid_receives_no_health_authority(self):
        self.exchange(wrong_peer=True)

    def test_authority_lost_after_identity_never_acknowledges_health(self):
        root, client = socket.socketpair()
        real_write = channel._write

        def lose_on_issue(conn, data, deadline):
            real_write(conn, data, deadline)
            if len(data) > 1:
                self.phase = False

        @contextmanager
        def pin(_connection, _pid):
            yield lambda: None

        with (root, client, self.exclusive() as (parent, store),
              patch.object(proof, '_peer', side_effect=lambda conn: (321, 62000, 62000) if conn is root else (123, 0, 0)),
              patch.object(channel, 'os', SimpleNamespace(geteuid=lambda: 0)),
              patch.object(channel, '_hold_peer', pin), patch.object(channel, '_write', side_effect=lose_on_issue),
              ThreadPoolExecutor(max_workers=1) as tasks):
            with self.assertRaises(ValueError), self.hold(parent, store, 321) as (serve, verify_completed):
                response = tasks.submit(serve, root)
                with self.assertRaises((OSError, ValueError)), channel.hold_health_authority(
                        client, 123, self.stage, lambda: True):
                    self.fail('Revoked health identity was accepted')
                with self.assertRaises(ValueError):
                    response.result(timeout=8)
                with self.assertRaises(ValueError):
                    verify_completed(self.review['successor']['certificate_sha256'])
            self.assert_incumbent()

    def test_missing_exclusive_permit_and_mismatched_intent_fail_before_transport(self):
        with self.exclusive() as (parent, store):
            with self.assertRaises(ValueError), self.hold(parent, store, 321, verify_exclusive_owner=lambda: False):
                self.fail('An absent transaction owner was accepted')
            self.source.write(self.intent / 'intent.json', encoded({'reviewSha256': 'c' * 64}))
            with self.assertRaises(ValueError), self.hold(parent, store, 321):
                self.fail('Foreign intent was accepted')
        self.assert_incumbent()

    def test_supervisor_pins_unit_boot_exact_argv_and_inherited_listener(self):
        group = '/system.slice/' + HEALTH_SERVICE
        port = tls_health.HEALTH_PORT
        launch = self.fixture.fixture.package['launcher']
        facts = {**broker.HEALTH_PROFILE, 'MainPID': '321', 'InvocationID': 'a' * 32, 'ControlGroup': group}
        facts['RestrictAddressFamilies'] = 'AF_UNIX AF_INET'
        listener = {'inode': 37, 'fd': 3, 'address': '127.0.0.2', 'port': port}

        def show(unit, fields):
            self.assertEqual(unit, HEALTH_SERVICE)
            self.assertEqual(set(fields), set(facts))
            return facts.copy()

        with (patch.object(broker, 'boot_identity', return_value='b' * 64),
              patch.object(broker, '_observe_process', return_value=((23, 62000, 62000, (62000,)), listener)) as observe,
              broker.hold_supervised_health_process(self.review['origin'], self.stage,
                  package=self.fixture.fixture.package, verify_package=lambda: None, verify_unit=lambda: True,
                  show=show) as witnessed):
            self.assertEqual(witnessed.identity.listener_inode, 37)
            observe.assert_called_with('321', ['/usr/bin/python3', '-I', '-B', launch, broker.MODE, self.stage,
                                               str(os.getpid())], broker.HEALTH_PRINCIPAL, group, '127.0.0.2', port)
            with patch.dict(listener, inode=38):
                with self.assertRaises(ValueError):
                    witnessed.verify()
            with patch.dict(facts, NeedDaemonReload='yes'):
                with self.assertRaises(ValueError):
                    witnessed.verify()

    def prepare(self, hold_worker, *, promote=False):
        def observe():
            return self.current

        def incumbent_healthy(target, permit):
            permit()
            self.assertEqual(target, observe())
            self.incumbent_health_checks += 1
            return True

        def switch(previous, target, permit):
            permit()
            self.assertEqual(previous, self.current)
            self.source.write(self.pointer, self.next_pointer if target.operation == self.fixture.operation
                              else self.original_pointer)
            self.current = target
            permit()

        return promotion.prepare_proved_secondary_promotion(self.fixture.operation, self.expected,
            package=self.fixture.fixture.package, verify_package=lambda: True,
            inspect_primary_scope=lambda: (self.source.primary, self.fixture.fixture.scope),
            policy_bytes=self.source.effective_policy._configuration, verify_forward=lambda: self.phase,
            owner=SimpleNamespace(observe=observe, healthy=incumbent_healthy, switch=switch),
            hold_worker=hold_worker, promote=promote)

    @contextmanager
    def journal_worker(self, _review=None, _verify_phase=None, *, release_policy=False):
        with (TemporaryDirectory(prefix='unix-') as route,
              socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener):
            endpoint = str(Path(route) / 'h.sock')
            listener.bind(endpoint)
            listener.listen(1)
            listener.settimeout(10)
            with subprocess.Popen([sys.executable, '-B', '-c', CHILD, endpoint, str(os.getpid()), self.stage],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as worker:
                def peer(conn):
                    return kernel_pid(conn), 62000, 62000

                @contextmanager
                def pin(conn, expected_pid):
                    def verify():
                        if kernel_pid(conn) != expected_pid or worker.poll() is not None:
                            fail()
                    verify()
                    yield verify

                def exchange(serve, observe):
                    if self.current.operation == self.fixture.operation:
                        self.assertEqual(self.fixture.held.readlink().name, self.fixture.operation)
                        self.assertEqual(self.pointer.read_bytes(), self.next_pointer)
                        expected_files = {'intent.json', 'ready.json', 'promote-selector.json'}
                        if (self.intent / promotion.NATIVE_EFFECT).exists():
                            expected_files.add(promotion.NATIVE_EFFECT)
                        self.assertEqual(set(path.name for path in self.intent.iterdir()), expected_files)
                    else:
                        self.assert_selectors()
                        self.assertEqual(set(self.intent.iterdir()), {self.intent / 'intent.json'})
                    with self.assertRaises(BlockingIOError), admission._hold_selected():
                        self.fail('Ordinary shared admission entered the proof transaction')
                    connection, _ = listener.accept()
                    with connection:
                        self.assertEqual(kernel_pid(connection), worker.pid)
                        serve(connection)
                    output, stderr = worker.communicate(timeout=10)
                    self.assertEqual(worker.returncode, 0, stderr)
                    self.assertEqual(json.loads(output)['stage_sha256'], self.stage)
                    observe()
                    if release_policy:
                        self.phase = False

                with (patch.object(channel, 'os', SimpleNamespace(geteuid=lambda: 0)),
                      patch.object(proof, '_peer', side_effect=peer), patch.object(channel, '_hold_peer', pin)):
                    yield (lambda origin, stage: self.supervised(worker.pid, origin, stage),
                           lambda: True, exchange)

    @unittest.skipUnless(sys.platform in ('linux', 'darwin'), 'Kernel Unix peer PID unavailable')
    def test_exact_real_broker_completion_precedes_terminal_and_replays_partial_files(self):
        target = self.fixture.admission_directory
        write = promotion.retained._exact_component

        def interrupt(directory, name, body):
            if directory.path == target and name == 'complete.json':
                raise InterruptedPublication
            return write(directory, name, body)

        with (patch.object(promotion.retained, '_exact_component', side_effect=interrupt),
              patch.object(tls_health, 'observe_tls_health', return_value=self.review['successor']['certificate_sha256'])):
            with self.assertRaises(InterruptedPublication):
                self.prepare(self.journal_worker)
        self.assert_selectors()
        self.assertEqual(set(path.name for path in target.iterdir()), {'review.json', 'approval.json'})
        original = {path.name: path.stat().st_ino for path in target.iterdir()}
        with patch.object(tls_health, 'observe_tls_health', return_value=self.review['successor']['certificate_sha256']):
            result = self.prepare(self.journal_worker)
        self.assertEqual(result, promotion.PromotionResult('proved', self.expected, self.review['previous']['operation']))
        self.assert_selectors()
        self.assertEqual(set(path.name for path in target.iterdir()), admission.PUBLIC_FILES)
        self.assertEqual({name: (target / name).stat().st_ino for name in original}, original)
        self.assertEqual(digest((target / 'complete.json').read_bytes()), self.review['successor']['admission_sha256'])
        terminal = (target / 'complete.json').stat().st_ino
        with patch.object(tls_health, 'observe_tls_health', return_value=self.review['successor']['certificate_sha256']):
            self.assertEqual(self.prepare(self.journal_worker), result)
        self.assertEqual((target / 'complete.json').stat().st_ino, terminal)
        self.assert_selectors()

    @unittest.skipUnless(sys.platform in ('linux', 'darwin'), 'Kernel Unix peer PID unavailable')
    def test_wrong_root_tls_observation_and_revoked_policy_leave_no_admission(self):
        with patch.object(tls_health, 'observe_tls_health', return_value='1' * 64), self.assertRaises(ValueError):
            self.prepare(self.journal_worker)
        self.assert_incumbent()
        with (patch.object(tls_health, 'observe_tls_health', return_value=self.review['successor']['certificate_sha256']),
              self.assertRaises(ValueError)):
            self.prepare(lambda review, verify: self.journal_worker(review, verify, release_policy=True))
        self.assert_incumbent()

    def test_matching_leaf_without_an_authenticated_exchange_cannot_publish(self):
        @contextmanager
        def unmatched(_review, _verify):
            yield (lambda *_: self.fail('No process must be selected in this control'), lambda: True,
                   lambda serve, observe: observe())

        with (patch.object(tls_health, 'observe_tls_health', return_value=self.review['successor']['certificate_sha256']),
              self.assertRaises(ValueError)):
            self.prepare(unmatched)
        self.assert_incumbent()

    @unittest.skipUnless(sys.platform in ('linux', 'darwin'), 'Kernel Unix peer PID unavailable')
    def test_joined_cas_requires_fresh_tls_and_real_mutual_tls_under_exclusive_lock(self):
        with (patch.object(tls_health, 'observe_tls_health',
                           return_value=self.review['successor']['certificate_sha256']) as tls,
              patch.object(broker, 'verify_renewal_pair_tls', wraps=broker.verify_renewal_pair_tls) as pair):
            result = self.prepare(self.journal_worker, promote=True)
            self.assertEqual((result.phase, result.active_operation), ('committed', self.fixture.operation))
            self.assertEqual(tls.call_count, 2)
            pair.assert_called_once()
            self.assertEqual(self.prepare(self.journal_worker, promote=True), result)
            self.assertEqual(tls.call_count, 2)
        self.assertEqual(self.pointer.read_bytes(), self.next_pointer)
        self.assertEqual(self.fixture.held.readlink().name, self.fixture.operation)

    @unittest.skipUnless(sys.platform in ('linux', 'darwin'), 'Kernel Unix peer PID unavailable')
    def test_rejected_post_cas_pair_rolls_back_both_selectors(self):
        with (patch.object(tls_health, 'observe_tls_health',
                           return_value=self.review['successor']['certificate_sha256']),
              patch.object(broker, 'verify_renewal_pair_tls', return_value=False) as pair):
            result = self.prepare(self.journal_worker, promote=True)
            self.assertEqual((result.phase, result.active_operation), ('rolled-back', self.review['previous']['operation']))
            pair.assert_called_once()
        self.assertEqual(self.pointer.read_bytes(), self.original_pointer)
        self.assertEqual(self.fixture.held.readlink(), self.old_admission)
        self.assertEqual(self.current.operation, self.review['previous']['operation'])

    @unittest.skipUnless(sys.platform in ('linux', 'darwin'), 'Kernel Unix peer PID unavailable')
    def test_wrong_post_cas_leaf_restores_expired_incumbent_without_trusting_it(self):
        leaf = self.review['successor']['certificate_sha256']
        with (patch.object(tls_health, 'observe_tls_health', side_effect=(leaf, '1' * 64)),
              patch.object(promotion, 'time', return_value=2 ** 41),
              patch.object(broker, 'verify_renewal_pair_tls') as pair):
            result = self.prepare(self.journal_worker, promote=True)
            self.assertEqual(result.phase, 'rolled-back-unavailable')
            pair.assert_not_called()
        self.assertEqual(self.incumbent_health_checks, 1)
        self.assertEqual(self.pointer.read_bytes(), self.original_pointer)
        self.assertEqual(self.fixture.held.readlink(), self.old_admission)

    @unittest.skipUnless(sys.platform in ('linux', 'darwin'), 'Kernel Unix peer PID unavailable')
    def test_crash_after_cas_resumes_fresh_post_cas_proof_before_commit(self):
        leaf = self.review['successor']['certificate_sha256']
        with patch.object(tls_health, 'observe_tls_health', return_value=leaf) as observe:
            with patch.object(promotion._Transaction, '_terminal', side_effect=InterruptedPublication):
                with self.assertRaises(InterruptedPublication):
                    self.prepare(self.journal_worker, promote=True)
            inode = self.fixture.held.lstat().st_ino
            self.assertEqual(self.fixture.held.readlink().name, self.fixture.operation)
            self.assertFalse((self.intent / 'result.json').exists())
            result = self.prepare(self.journal_worker, promote=True)
            self.assertEqual(result.phase, 'committed')
            self.assertEqual(self.fixture.held.lstat().st_ino, inode)
            self.assertEqual(observe.call_count, 3)
