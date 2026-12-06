"""Exercise the retained setup writer against a real sole owner and local TLS."""

from contextlib import ExitStack, closing, contextmanager, nullcontext, redirect_stderr, redirect_stdout
import errno
import http.client
import http.server
import io
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock
from urllib.parse import urlsplit

from orbis_sentinel import bootstrap_control, bootstrap_host_transition, bootstrap_source, recovery_bootstrap, recovery_config, recovery_control
from orbis_sentinel import collector_execution, recovery_backend_tls, recovery_gateway, recovery_https_install, recovery_https_edge
from orbis_sentinel import recovery_listener_install as listener
from orbis_sentinel import recovery_runtime, recovery_sessions, recovery_worker_provision as worker, runtime, writer_control
from orbis_sentinel.bootstrap_source import PrivateDirectory, decode, digest, encoded
from test_bootstrap_host_transition import portable_write
import test_recovery_worker_provision as d1
import test_recovery_https_edge as edge_fixtures

ASSETS = {name: digest(recovery_gateway._asset(name)) for name in listener.ASSETS}
RECEIVER = {'pid': os.getpid(), 'startTicks': 781, 'invocationId': '7' * 32, 'executableIdentity': [1, 2]}
ROLE = {'filesystem': 'controlled-fixture'}
VERIFY_STORAGE_ROLE = listener.storage.verify_role


class SetupBindingTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='s')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.start(mock.patch.object(recovery_sessions, '_OWNER_UID', os.getuid()))
        self.config = {'origin': 'https://localhost:4443'}
        self.marker = encoded({'schema': listener.MARKER, 'operationId': '0' * 64,
            'installationId': 'a' * 64, 'origin': self.config['origin'], 'configSha256': digest(encoded(self.config))})
        self.time = 20
        self.binding = self.make_binding()

    def start(self, patch):
        self.addCleanup(patch.stop)
        return patch.start()

    def make_binding(self, marker=None):
        return listener.SetupBinding(self.config, marker or self.marker, lambda: None, monotonic=lambda: self.time)

    def test_mode_persists_without_reopening_normal_auth_or_writer_on_restart(self):
        for _ in range(2):
            with self.subTest(), recovery_store(self.root, self.binding) as store:
                self.assertEqual(store._transaction(store._operator_status)['state'], 'never-enrolled')
                with self.assertRaises(recovery_sessions.RecoverySessionError):
                    store.prepare_recovery_key(origin=self.config['origin'], expected_revision=None)
                with self.assertRaises(recovery_sessions.RecoverySessionError):
                    store.revoke_operator(expected_generation=0, expected_revision=None)
                with self.assertRaises(recovery_sessions.RecoverySessionError):
                    store.authentication_options()
                with self.assertRaises(BlockingIOError):
                    recovery_sessions.RecoverySessions(self.root, setup=self.binding)
        with self.assertRaises(ValueError):
            recovery_sessions.RecoverySessions(self.root)
        crossed = self.make_binding(encoded({**decode(self.marker), 'operationId': 'b' * 64}))
        with self.assertRaises(ValueError):
            recovery_sessions.RecoverySessions(self.root, setup=crossed)

    def test_empty_preexisting_legacy_store_cannot_be_adopted(self):
        with recovery_store(self.root) as store:
            self.assertEqual(store.operator_status()['state'], 'never-enrolled')
        original = (self.root / 'recovery.sqlite3').read_bytes()
        with self.assertRaises(ValueError):
            recovery_sessions.RecoverySessions(self.root, setup=self.binding)
        self.assertEqual((self.root / 'recovery.sqlite3').read_bytes(), original)
        self.assertFalse((self.root / listener.STORE_BINDING).exists())

    def test_lost_first_store_rename_recovers_only_exact_owned_pending(self):
        pending = self.root / ('.' + listener.STORE_BINDING + '.pending')
        binding = encoded({'operationId': self.binding.operation, 'markerSha256': self.binding.sha256})
        pending.write_bytes(binding + b' ')
        pending.chmod(0o600)
        with self.assertRaises(ValueError):
            recovery_sessions.RecoverySessions(self.root, setup=self.binding)
        self.assertFalse((self.root / 'recovery.sqlite3').exists())
        with self.assertRaises(ValueError):
            recovery_sessions.RecoverySessions(self.root)
        pending.write_bytes(binding)
        with recovery_store(self.root, self.binding):
            self.assertFalse(pending.exists())
            self.assertEqual((self.root / listener.STORE_BINDING).read_bytes(), binding)

    def test_cookie_witness_is_single_use_and_rejects_replay_expiry_or_overflow(self):
        setup = self.binding
        nonce = setup.arm(setup.operation, setup.sha256)
        with self.assertRaises(ValueError):
            setup.arm(setup.operation, setup.sha256)
        setup.observe('A' * 43)
        proof = digest(b'A' * 43)
        with self.assertRaises(ValueError):
            setup.confirm(setup.operation, setup.sha256, 'c' * 64, proof)
        setup.confirm(setup.operation, setup.sha256, nonce, proof)
        with self.assertRaises(ValueError):
            setup.confirm(setup.operation, setup.sha256, nonce, proof)
        nonce = setup.arm(setup.operation, setup.sha256)
        setup.observe('A' * 43)
        self.time += listener.PROBE_TTL
        with self.assertRaises(ValueError):
            setup.confirm(setup.operation, setup.sha256, nonce, proof)
        nonce = setup.arm(setup.operation, setup.sha256)
        for index in range(listener.PROBE_LIMIT + 1):
            setup.observe(chr(65 + index) * 43)
        with self.assertRaises(ValueError):
            setup.confirm(setup.operation, setup.sha256, nonce, proof)
        nonce = setup.arm(setup.operation, setup.sha256)
        with self.assertRaises(ValueError):
            setup.confirm(setup.operation, setup.sha256, nonce, proof)


@contextmanager
def recovery_store(directory, setup=None):
    store = recovery_sessions.RecoverySessions(directory, setup=setup)
    try:
        yield store
    finally:
        store.close()


class ListenerInstallTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix='j')
        self.addCleanup(work.cleanup)
        self.base = Path(work.name).resolve()
        self.recovery = self.base / 'r'
        self.config = self.recovery / 'config.json'
        self.etc = self.base / 'etc'
        self.units = self.base / 'systemd'
        self.units.mkdir(mode=0o700)
        self.marker = self.etc / 'recovery-setup.json'
        self.environment = self.etc / 'recovery.env'
        self.unit = self.units / 'orbis-sentinel-recovery.service'
        self.prefix = self.base / 'prefix'
        self.release = self.prefix / 'releases' / '1.2.3'
        for relative in ('web', 'packaging/systemd'):
            (self.release / relative).mkdir(parents=True, mode=0o755)
        self.unit_bytes = (Path(__file__).resolve().parents[1] / 'packaging/systemd/orbis-sentinel-recovery.service').read_bytes()
        unit_source = self.release / 'packaging' / 'systemd' / self.unit.name
        unit_source.write_bytes(self.unit_bytes)
        unit_source.chmod(0o644)
        for name in listener.ASSETS:
            asset = self.release / 'web' / name
            asset.write_bytes(recovery_gateway._asset(name))
            asset.chmod(0o644)
        self.start(mock.patch.object(listener.floor, 'RECOVERY_ROOT', self.recovery))
        self.start(mock.patch.object(listener.floor, 'RECOVERY_ENV', self.environment))
        self.start(mock.patch.object(listener.floor, 'RECOVERY_UNIT', self.unit))
        self.start(mock.patch.object(listener, 'RECOVERY_CONFIG', self.config))
        self.start(mock.patch.object(listener, 'SETUP_CONFIG', self.marker))
        self.start(mock.patch.object(listener.publisher, 'ROOT', self.prefix))
        self.start(mock.patch.object(listener.storage, 'observe', return_value=ROLE))
        self.start(mock.patch.object(listener.storage, 'verify_role', side_effect=self.verify_storage))
        self.start(mock.patch.object(recovery_runtime, '_require_root'))
        self.start(mock.patch.object(recovery_config, '_OWNER_UID', os.getuid()))
        self.start(mock.patch.object(bootstrap_control, '_OWNER_UID', os.getuid()))
        self.start(mock.patch.object(writer_control, '_OWNER_UID', os.getuid()))
        self.start(mock.patch.object(recovery_control, '_OWNER_UID', os.getuid()))
        if not hasattr(socket, 'SO_PEERCRED'):
            self.start(mock.patch.object(recovery_control.RecoveryControlServer, '_peer_uid', return_value=os.getuid()))
            self.start(mock.patch.object(bootstrap_control.RootBootstrapControlClient, '_peer', return_value=True))
            self.start(mock.patch.object(bootstrap_control.RootBootstrapControlClient, '_peer_pid', return_value=os.getpid()))
            self.start(mock.patch.object(writer_control.WriterControlClient, '_peer', return_value=True))
        self.start(mock.patch.object(recovery_runtime.RecoveryWorker, 'capability', return_value=d1.CAPABILITY))
        self.start(mock.patch.object(recovery_bootstrap, '_receiver_invocation', side_effect=lambda: dict(self.process)))
        self.start(mock.patch.object(listener, '_https_process', side_effect=self.tls_proof))
        self.process = dict(RECEIVER)
        self.systemd_commands = []
        self.errors = []
        self.started = False
        self.enabled = False
        self.loaded = False
        self.listener_thread = None
        self.ready = threading.Event()
        self.stop = threading.Event()
        self.start_lost = False
        self.fail_phase = None
        self.disable_probe = False
        self.alter_response = None
        with socket.socket() as reserve:
            reserve.bind(('127.0.0.1', 0))
            self.port = reserve.getsockname()[1]
        self.origin = 'https://localhost:4443'
        self.provision = d1.WorkerProvisionTests()
        self.provision.setUp()
        self.addCleanup(self.provision.doCleanups)
        self.prepare_proxy_docker()
        self.product = SimpleNamespace(UNIT=self.unit.name, UNIT_SHA256=digest(self.unit_bytes),
            RECOVERY_CONFIG=self.config, RECOVERY_ENV=self.environment, UNITS=self.units, RECOVERY_INTERPRETER=Path('/usr/bin/python3'),
            _write_storage=self.write_journal, _systemd=self.effective, _run=self.control_unit)
        self.actor = listener.ListenerInstall(lambda: None)

    def start(self, patch):
        self.addCleanup(patch.stop)
        return patch.start()

    def prepare_proxy_docker(self):
        p = self.provision
        original = p.docker.run
        self.proxy = {'Id': '9' * 64, 'Name': '/runtipi-reverse-proxy', 'Config': {'Labels': {
            'com.docker.compose.service': 'runtipi-reverse-proxy', 'com.docker.compose.project': 'runtipi',
            'com.docker.compose.project.working_dir': p.review['root']}},
            'State': {'Running': False, 'Paused': False, 'Restarting': False, 'Dead': False, 'Pid': 0, 'Status': 'exited'}}
        self.responder = False

        def docker(arguments, **kwargs):
            if arguments[0] == 'inspect' and arguments[-1] == 'runtipi-reverse-proxy':
                return p.docker.exit_codes.get("inspect-proxy", 0), encoded(self.proxy)
            if 'label=io.orbis.restore.role=responder' in arguments:
                return p.docker.exit_codes.get('ps-responder', 0), b'active\n' if self.responder else b''
            return original(arguments, **kwargs)

        p.docker.run = docker

    @staticmethod
    def verify_storage(role, directory, expected, *, recovery=False):
        if role != 'recovery' or expected != ROLE:
            raise ValueError('Fixture crossed recovery storage')
        directory.verify()

    def write_journal(self, authority, directory, name, body, *, previous):
        portable_write(authority, directory, name, body, previous=previous)
        if name == 'intent.json' and decode(body)['phase'] == self.fail_phase:
            self.fail_phase = None
            raise OSError('Fixture lost durable reply')

    def prepare_source(self, *, generation=7):
        p = self.provision
        p.review['origin'] = self.origin
        p.plan['scope']['origin'] = self.origin
        p.plan['runtime']['version'] = '1.2.3'
        self.host = self.base / 'host'
        p.namespace = self.host / 'installations' / digest(os.fsencode(p.review['root']))
        for path in (self.host, p.namespace.parent, p.namespace):
            path.mkdir(mode=0o700)
        p.guard = d1.HostGuard(p.namespace)
        prior = encoded({'origin': self.origin, 'mode': 'unmanaged'})
        self.write_private(self.host / 'credential-admission.json', prior)
        previous = encoded({'schema': 'orbis.recovery-admission-history.v1', 'installationId': p.review['installationId'],
            'mode': 'unmanaged', 'managedEver': False, 'generation': generation, 'configSha256': digest(prior)})
        self.write_private(p.namespace / 'recovery-admission-history.json', previous)
        p.review['previousAdmissionSha256'] = p.plan['configSha256'] = digest(prior)
        p.review['hostHistorySha256'] = p.plan['historySha256'] = digest(previous)
        self.start(mock.patch.object(bootstrap_source, 'HOST_STATE', self.host))
        worker_result = p.actor().apply(*p.prepare())

        @contextmanager
        def scope(operation, receipt):
            if (operation, receipt) != (p.operation, p.publication_sha):
                raise ValueError('Fixture crossed the retained B source')
            with PrivateDirectory(p.namespace) as namespace:
                admission = SimpleNamespace(authority=None, supervisor=SimpleNamespace(
                    bootstrap_recovery=self.observe_running, _held_runtime=lambda **kw: nullcontext((p.plan['runtime'], {}, namespace.verify)),
                    ), **getattr(self,'origin_admission',{}))
                yield namespace, admission, self.product, p.guard, p.plan, p.docker, namespace.verify

        self.start(mock.patch.object(worker.WorkerProvision, '_scope', side_effect=scope))
        return p.operation, p.publication_sha, worker_result['receiptSha256'], self.port

    @staticmethod
    def write_private(path, body):
        path.write_bytes(body)
        path.chmod(0o600)

    def prepare_approval(self):
        params = self.prepare_source()
        response = self.actor.review(*params)
        self.assertEqual(self.actor.review(*params), response)
        self.assertFalse(self.recovery.exists())
        p = self.provision
        self.journal = p.namespace / listener.OPERATIONS / response['operationId']
        self.assertFalse((self.journal / 'approval.json').exists())
        body = encoded({'schema': listener.APPROVAL, 'operationId': response['operationId'],
             'installationId': p.plan['scope']['installationId'], 'reviewSha256': response['reviewSha256'], 'approvalId': '6' * 64})
        approval = self.journal / 'approval.json'
        approval.write_bytes(body)
        approval.chmod(0o600)
        return (*params, response['reviewSha256'], digest(body))

    def effective(self, name, *, effective_recovery):
        if name != self.unit.name or not effective_recovery:
            raise AssertionError('Wrong unit scope')
        argv = '/usr/bin/python3 -I ${ORBIS_SENTINEL_RECOVERY_RUNTIME} --recovery-profile ${ORBIS_SENTINEL_RECOVERY_PROFILE}'
        return {**self.unit_status(), 'KillMode': 'control-group', 'User': 'root', 'Group': 'root',
                'ProtectHome': 'yes', 'ProtectProc': 'invisible', 'ProtectSystem': 'strict',
                'NoNewPrivileges': 'yes', 'CapabilityBoundingSet': '',
                'ExecStart': '{ path=/usr/bin/python3 ; argv[]=' + argv + ' ; ignore_errors=no }'}

    def unit_status(self):
        return {'LoadState': 'loaded' if self.loaded else 'not-found',
                'ActiveState': 'active' if self.started else 'inactive', 'SubState': 'running' if self.started else 'dead',
                'FragmentPath': str(self.unit) if self.loaded else '', 'DropInPaths': '', 'NeedDaemonReload': 'no',
                'MainPID': str(self.process['pid']) if self.started else '0', 'ControlPID': '0',
                'UnitFileState': 'enabled' if self.enabled else 'disabled' if self.loaded else 'not-found'}

    def control_unit(self, argv, **options):
        self.assertEqual(argv[0], '/usr/bin/systemctl')
        command = argv[1]
        if command == 'show':
            self.assertEqual(argv[-1], self.unit.name)
            return ''.join(f'{key}={value}\n' for key, value in self.unit_status().items()).encode()
        self.systemd_commands.append(command)
        if command == 'daemon-reload':
            self.assertEqual(self.unit.read_bytes(), self.unit_bytes)
            self.loaded = True
        elif command == 'start':
            self.assertEqual(argv[2:], [self.unit.name])
            self.assertTrue(self.loaded and not self.started)
            self.start_owner()
            if self.start_lost:
                self.start_lost = False
                raise OSError('Fixture lost the successful systemd start reply')
        elif command == 'enable':
            self.assertEqual(argv[2:], [self.unit.name])
            self.assertTrue(self.started and not self.enabled and (self.recovery / listener.RECEIPT_FILE).exists())
            self.enabled = True
        else:
            raise AssertionError('Unexpected systemd command')
        return b''

    @contextmanager
    def observe_running(self, origin, main, runtime_info, _, *, builtin_marker_sha=None):
        self.assertEqual(origin, self.origin)
        self.assertEqual(main, self.provision.plan['main'])
        self.assertEqual(runtime_info, self.provision.plan['runtime'])
        if not self.started:
            raise ValueError('Fixture unit did not start')
        process = dict(self.process)
        if getattr(self,'paired',False):
            if builtin_marker_sha is not None:
                self.assertEqual(builtin_marker_sha, digest(self.marker.read_bytes()))
            arguments = ('/usr/bin/python3','-I',str(self.release/'bin/orbis-sentinel'),'--recovery-profile',str(self.config))
            profile = digest(encoded(recovery_config.builtin_effective_profile(self.paired_listener_profile(), arguments)))
        else:
            self.assertIsNone(builtin_marker_sha)
            profile = 'd'*64
        observation = {'process': process, 'effectiveSha256': profile, 'environmentSha256': digest(self.environment.read_bytes()),
                       'configSha256': digest(self.config.read_bytes()), 'unitSha256': digest(self.unit.read_bytes())}

        def check():
            if self.errors:
                raise ValueError('Fixture recovery worker failed') from self.errors[0]
            if self.process != process or not self.started:
                raise ValueError('Fixture recovery invocation changed')
        check()
        yield observation, check
        check()

    def paired_listener_profile(self):
        profile = self.effective(self.unit.name,effective_recovery=True)
        profile.pop('UnitFileState')
        runtime = getattr(self,'fixture_listener_runtime',None)
        if runtime is not None:
            path,launcher = runtime
            command = f'{launcher} --recovery-profile {self.config}'
            profile['ExecStart'] = profile['ExecStart'].replace(
                '${ORBIS_SENTINEL_RECOVERY_RUNTIME} --recovery-profile ${ORBIS_SENTINEL_RECOVERY_PROFILE}',command)
            profile['DropInPaths'] = str(path)
        start, pid = ('[n/a]', '0') if getattr(self,'listener_status_reset',False) else (
            '[Fri 2026-11-20 05:20:59 UTC]', str(self.process['pid']))
        profile['ExecStart'] = (profile['ExecStart'][:-2] + f' ; start_time={start} ; stop_time=[n/a] ; pid={pid}'
                                ' ; code=(null) ; status=0/0 }')
        return {**profile,'InvocationID':self.process['invocationId']}

    def start_owner(self):
        def serve():
            try:
                with recovery_config.RecoveryConfig(self.config) as config, listener.setup_profile(config, self.config) as setup:
                    self.owner_setup = setup
                    recovery_runtime.run_recovery(directory=str(self.recovery), image_id=d1.IMAGE, origin=self.origin,
                        address=('127.0.0.1', self.port), status=lambda: {}, stop=self.stop, ready=lambda _: self.ready.set(),
                        control=True, installed_listener=True, setup=setup, check=setup.verify,backend=setup.backend)
            except BaseException as error:
                self.errors.append(error)
                self.ready.set()
        self.listener_thread = threading.Thread(target=serve)
        self.listener_thread.start()
        self.addCleanup(self.stop_owner)
        self.assertTrue(self.ready.wait(5))
        self.assertEqual(self.errors, [])
        self.started = True

    def stop_owner(self):
        self.stop.set()
        self.listener_thread.join(5)
        self.assertFalse(self.listener_thread.is_alive())
        if self.errors:
            raise AssertionError('Fixture recovery worker failed') from self.errors[0]

    def tls_proof(self, _launcher):
        if self.disable_probe:
            raise ssl.SSLError('Fixture independent TLS unavailable')
        if not hasattr(self, 'trusted_context'):
            # A direct socket exchange exercises production Root IPC and cookie
            # observation for filesystem crash cases that do not exercise TLS.
            with closing(http.client.HTTPConnection('127.0.0.1', self.port, timeout=3)) as proxy:
                proxy.request('GET', recovery_gateway.BASE + '/', headers={'Host': self.origin.split('//')[1]})
                reply = proxy.getresponse()
                cookie = listener._binding_cookie(reply.getheaders())
                reply.read()
            return {'bindingSha256': digest(cookie.encode()), 'certificateSha256': '5' * 64, 'assetSha256': ASSETS}
        return {**listener.signed_out_https(self.origin, ASSETS, context=self.trusted_context), 'assetSha256': ASSETS}

    def start_tls(self):
        openssl = shutil.which('openssl')
        if not openssl:
            self.skipTest('OpenSSL required to create local synthetic test certificate')
        chain, key = self.base / 'cert.pem', self.base / 'tls-key.pem'
        subprocess.run([openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost',
                        '-addext', 'subjectAltName=DNS:localhost', '-keyout', str(key), '-out', str(chain)],
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=True)
        self.trusted_context = ssl.create_default_context(cafile=str(chain))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(chain, key)
        fixture = self

        class Proxy(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, *_):
                pass

            def do_GET(self):
                request_headers = {'Host': self.headers['Host']}
                if 'Cookie' in self.headers:
                    request_headers['Cookie'] = self.headers['Cookie']
                with closing(http.client.HTTPConnection('127.0.0.1', fixture.port, timeout=3)) as upstream:
                    upstream.request('GET', self.path, headers=request_headers)
                    reply = upstream.getresponse()
                    status, headers, body = reply.status, reply.getheaders(), reply.read()
                if fixture.alter_response is not None:
                    status, headers, body = fixture.alter_response(self.path, status, headers, body)
                self.send_response_only(status)
                for name, value in headers:
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body)

        edge = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Proxy)
        edge.socket = context.wrap_socket(edge.socket, server_side=True)
        self.origin = 'https://localhost:' + str(edge.server_port)
        serving = threading.Thread(target=lambda: edge.serve_forever(poll_interval=0.05))
        serving.start()

        def cleanup():
            edge.shutdown()
            serving.join(5)
            edge.server_close()
        self.addCleanup(cleanup)

    def receipt_review(self):
        receipt = decode((self.recovery / listener.RECEIPT_FILE).read_bytes())
        p = self.provision
        review = {**p.review, 'captureRoot': str(p.namespace / 'bootstrap-sources'), 'recovery': receipt['recovery'],
                  'storage': {**p.review['storage'], 'recovery': ROLE}}
        return review, receipt

    @contextmanager
    def observed_host_transition(self, review):
        namespace = self.provision.namespace
        (namespace/'credential-journal').mkdir(mode=0o700,exist_ok=True)
        host_copy = {'sourceFiles':{},'unitSha256':'8'*64,'environmentSha256':'9'*64}
        observed = {**review,'operationId':'3'*64,'host':{'inventorySha256':digest(encoded({})),'unitSha256':'8'*64,
                    'environmentSha256':'9'*64,'effectiveSha256':'a'*64},'layoutSha256':digest(encoded({})),
                    'journal':{}}
        supervisor = SimpleNamespace(_held_runtime=lambda **_:nullcontext((review['runtime'],{},lambda:None)),
            bootstrap_recovery=self.observe_running,_main=lambda *_a,**_kw:
            (review['installationId'],review['main'],review['daemon']),
            _host_stopped=lambda:{'custody':host_copy,'systemdSha256':'a'*64})
        admission = SimpleNamespace(supervisor=supervisor,_journal=lambda *_a,**_kw:{},
            service=SimpleNamespace(state_dir=self.host,require_credential_idle=mock.Mock()),
            layout=SimpleNamespace(read=lambda *_:{}))
        actor = bootstrap_host_transition.HostActivation(lambda:None)
        selected = {'controlledFixture':'retained Worker'}

        def role_check(role, directory, expected, *, recovery=False):
            self.assertEqual(expected,review['storage'][role])
            directory.verify()

        with (mock.patch.object(actor,'_qualified_worker',return_value=selected),
              mock.patch.object(bootstrap_host_transition,'require_retained_worker',return_value=selected),
              mock.patch.object(listener.storage,'verify_role',side_effect=role_check),
              PrivateDirectory(self.host) as root,
              actor._observed(observed,admission,self.product,root,mock.Mock(),lambda:None) as result):
            yield result[-1]

    def approve_c1_fixture(self, review):
        operation = '3' * 64
        directory = self.recovery / 'bootstrap' / operation
        directory.parent.mkdir(mode=0o700)
        directory.mkdir(mode=0o700)
        content = {**review, 'schema': 'orbis.sentinel-bootstrap-review.v2', 'operationId': operation,
                   'previousGeneration': 7, 'previousSentinelVersion': '1.2.3',
                   'previousWriterProtocol': 1, 'layoutSha256': '2' * 64, 'journal': {},
                   'host': {}, 'collector': {'protocol': 'orbis.stopped-main-source.v1',
                   'programSha256': 'b' * 64, 'imageId': d1.IMAGE, 'inventorySha256': 'c' * 64}}
        review_sha = digest(encoded(content))
        self.write_private(directory / 'review-plan.json', encoded(content))
        self.write_private(directory / 'review-approval.json', encoded({'schema': 'orbis.sentinel-bootstrap-review-approval.v2',
            'operationId': operation, 'reviewSha256': review_sha, 'installationId': review['installationId'],
            'approvalId': 'b' * 64}))
        return {'operationId': operation, 'reviewSha256': review_sha}

    def test_retained_worker_to_real_independent_tls_and_same_owner_receipt(self):
        self.start_tls()
        params = self.prepare_approval()
        result = self.actor.apply(*params)
        self.assertEqual(self.actor.apply(*params), result)
        self.assertEqual(self.systemd_commands, ['daemon-reload', 'start', 'enable'])
        self.assertIsNone(self.provision.guard.read())
        review, receipt = self.receipt_review()
        self.assertEqual(listener.read_setup_receipt(self.recovery, review), receipt)
        with self.observed_host_transition(review) as recheck:
            recheck()
        self.assertEqual(result['receiptSha256'], digest(encoded(receipt)))
        self.assertEqual(receipt['recovery']['process'], self.process)
        args = self.approve_c1_fixture(review)
        root_path = str(self.recovery / 'bootstrap-control.sock')
        bootstrap = bootstrap_control.RootBootstrapControlClient(root_path, timeout=2, expected_pid=os.getpid())
        self.assertEqual(bootstrap.call('bootstrap-held-review', args), {**args, 'phase': 'review-capture-ready'})
        wrong_peer = bootstrap_control.RootBootstrapControlClient(root_path, timeout=2, expected_pid=os.getpid() + 1)
        with self.assertRaises(bootstrap_control.RootBootstrapControlError):
            wrong_peer.call('bootstrap-held-review', args)
        receipt_path = self.recovery / listener.RECEIPT_FILE
        receipt_path.write_bytes(encoded({**receipt, 'markerSha256': '0' * 64}))
        with self.assertRaises(bootstrap_control.RootBootstrapControlError):
            bootstrap.call('bootstrap-held-review', args)
        receipt_path.write_bytes(encoded(receipt))
        with self.assertRaises(BlockingIOError):
            recovery_sessions.RecoverySessions(self.recovery)
        client = writer_control.WriterControlClient(str(self.recovery / 'control.sock'), timeout=2)
        self.assertEqual(client.call('operator-capability', {}), d1.CAPABILITY)
        for operation, args in (('operator-status', {}), ('operator-stage', {'identityBase64': 'YQ=='})):
            with self.subTest(operation=operation), self.assertRaises(writer_control.WriterControlError):
                client.call(operation, args)
        self.assertFalse((self.recovery / 'profiles').exists())

    def make_origin_terminal(self,public_edge=None,*,local=False,tailnet=False,initial=False):
        # Controlled installed Docker/B observations surround real retained D1
        # state and the production reader of the protected 2A file graph.
        p = self.provision
        operation = '8'*64
        root = Path(p.review['root'])
        root.mkdir(mode=0o700, exist_ok=True)
        env = f'KEEP_EXACT_PRIOR_BYTES=yes\nORBIS_SENTINEL_RECOVERY_ORIGIN={self.origin}\n'.encode('ascii')
        self.write_private(root/'.env',env)
        definition = '4'*64
        main = {key:p.plan['main'][key] for key in ('id','imageId','publicationSha256','definitionSha256','protocol')}
        scope = p.plan['scope']
        request = {'mode':'unmanaged','origin':self.origin,'unmanagedAdoption':'root-approved-no-managed-claim.v1'}
        choose = lambda values: {key:digest(encoded([key,values])) for key in ('certificateSha256','profileSha256')}
        edge = public_edge or {**choose(self.origin),'generation':'9'*64,'receiptSha256':'3'*64}
        older_config = encoded({'origin':'https://earlier.fixture','mode':'unmanaged'})+b'\n'
        older_history = encoded({'generation':6,'managedEver':False,'installationId':scope['installationId'],
                                'configSha256':digest(older_config)})+b'\n'
        older_env = b'KEEP_EXACT_PRIOR_BYTES=yes\n'
        current_config = decode((self.host/'credential-admission.json').read_bytes())
        current_history = decode((p.namespace/'recovery-admission-history.json').read_bytes())
        original_encoder = lambda value: encoded(value)
        names = {'ORIGIN_OPERATIONS':'recovery-origin-operations','ORIGIN_COMPLETE':'orbis.recovery-origin-complete.v1',
                 'ORIGIN_REVIEW':'orbis.recovery-origin-review.v1','ORIGIN_APPROVAL':'orbis.recovery-origin-approval.v1',
                 'ORIGIN_INTENT':'orbis.recovery-origin-intent.v1','ORIGIN_READY':'orbis.recovery-origin-v1-ready.v1',
                 'ORIGIN_INGRESS':'orbis.recovery-origin-ingress.v1','SCHEMA':'orbis.recovery-admission-plan.v1'}
        for key,value in names.items():
            setattr(self.product,key,value)
        path = p.namespace/names['ORIGIN_OPERATIONS']/operation
        path.parent.mkdir(mode=0o700)
        path.mkdir(mode=0o700)
        approval_directory = p.namespace/'recovery-admission-approvals'
        approval_directory.mkdir(mode=0o700)
        observed_request = {**scope,'operationId':operation,'schema':'orbis.recovery-origin-request.v1'}
        review = {'schema':names['ORIGIN_REVIEW'],**{key:scope[key] for key in ('root','context','origin','installationId')},
                  'operationId':operation,'requestSha256':digest(encoded(observed_request)),'oldOrigin':'https://earlier.fixture',
                  'custody':{'hostCopySha256':'c'*64},'ingress':{'proxyId':self.proxy['Id']},'edge':edge,
                  'oldHistorySha256':digest(older_history),'oldAdmissionSha256':digest(older_config),
                  'oldEnvironmentSha256':digest(older_env),'newEnvironmentSha256':digest(env)}
        if local or tailnet:
            schema = recovery_backend_tls.ORIGIN_TAILSCALE_REQUEST if tailnet else recovery_backend_tls.ORIGIN_LOCAL_REQUEST
            mode = recovery_https_edge.TAILSCALE_INGRESS if tailnet else recovery_backend_tls.LOCAL_INGRESS
            address = '127.0.0.2' if tailnet else '127.0.0.1'
            observed_request.update(schema=schema,address=address,
                                    edge={key:edge[key] for key in ('generation','receiptSha256')})
            review.update(requestSha256=digest(encoded(observed_request)),guardSha256=None,dashboardHosts=[],
                          ingress={'mode':mode,'address':address})
        if initial:
            self.assertTrue(local or tailnet)
            review.update(oldOrigin=None,oldHistorySha256=None,oldAdmissionSha256=None,priorJournal=None,
                          priorOriginFields={'dotenv':False,'container':False})
        approval = {'schema':names['ORIGIN_APPROVAL'],'operationId':operation,'installationId':scope['installationId'],
                    'reviewSha256':digest(encoded(review)),'approvalId':'d'*64}
        bind = {key:approval[key] for key in ('operationId','installationId','reviewSha256')}
        bind['approvalSha256'] = digest(encoded(approval))
        plan = {'schema':names['SCHEMA'],'request':request,'managedEver':False,'previousGeneration':6,
                'dependencies':{'main':main,'installationId':scope['installationId'],'sentinel':p.plan['runtime']},
                'previousHistorySha256':digest(older_history),'previousConfigSha256':digest(older_config)}
        if initial:
            self.assertEqual(current_history['generation'],1)
            plan.update(previousGeneration=0,previousHistorySha256=None,previousConfigSha256=None,journal=None)
        ready = {'schema':names['ORIGIN_READY'],**bind,'main':main,'origin':self.origin,
                 'planSha256':digest(encoded(plan)),'envSha256':digest(env)}
        authorization = encoded({'root':str(root),'planSha256':ready['planSha256'],'approvalId':'5'*64})
        authorization_sha = digest(authorization)
        self.write_private(approval_directory/(operation+'.json'),authorization)
        archive_id = digest(encoded({'plan':ready['planSha256'],'authorization':authorization_sha}))
        auth = {'sha256':authorization_sha}
        archive = encoded({'phase':'complete','operationId':archive_id,'authorization':auth,'plan':plan,
                           'history':current_history,'candidate':current_config})
        self.write_private(p.namespace/('recovery-admission-'+archive_id+'.json'),archive)
        terminal = {'schema':names['ORIGIN_COMPLETE'],**bind,'main':main,'origin':self.origin,'envSha256':digest(env),
                    'planSha256':ready['planSha256'],'v1AuthorizationSha256':authorization_sha,'v1ArchiveSha256':digest(archive),
                    'historySha256':p.plan['historySha256'],'admissionSha256':p.plan['configSha256']}
        networks = {'tipi':{'NetworkID':'e'*64}}
        candidate = {'id':main['id'],'definitionSha256':definition,'networksSha256':digest(encoded(networks))}
        ingress = {'schema':names['ORIGIN_INGRESS'],**bind,'ingress':review['ingress'],'edge':edge}
        if local or tailnet:
            ingress.update(guardSha256=None,evidence={'tls':'retained-tailscale.v3' if tailnet else 'retained-loopback.v4'})
        files = {'request.json':observed_request,'review.json':review,'approval.json':approval,
                 'complete.json':terminal,'v1-ready.json':ready,'v1-plan.json':plan,
                 'intent.json':{'schema':names['ORIGIN_INTENT'],**bind},'candidate.json':candidate,
                 'ingress-receipt.json':ingress,'prior-environment.json':older_env}
        if not initial:
            files.update({'prior-history.json':older_history,'prior-admission.json':older_config})
        for filename,value in files.items():
            self.write_private(path/filename,value if type(value) is bytes else encoded(value))
        self.product.MAXIMUM = 2*1024*1024
        self.product._encoded = original_encoder
        raw = {'Id':main['id'],'definition':definition,'networks':networks,'initial':True}
        self.product.OriginObservations = lambda _:SimpleNamespace(named=lambda _name:raw,network=lambda _name:networks)
        def stopped_note(_fd, seen, reviewed, binding):
            if (seen,reviewed,binding) != (observed_request,review,bind):
                raise ValueError('Fixture switched observed 2A ingress')
        self.product.OriginTransition = lambda *_:SimpleNamespace(_stopped=stopped_note)
        def require_inert(candidate):
            if not candidate['initial']:
                raise ValueError('Fixture previously started')
        self.product._origin_never_started = require_inert
        self.product._origin_definition = lambda value:value['definition']
        self.product._origin_networks = lambda value,_network:value['networks']
        self.origin_admission = {'service':SimpleNamespace(root=root),'request':lambda *_args,**_kw:request,
            '_authorization':lambda path,sha,seen:auth if seen==plan and digest(path.read_bytes())==sha else None,
            '_candidate':lambda _:current_config,'_desired':lambda *_:current_history}

        @contextmanager
        def completed(publisher_operation, verify):
            if publisher_operation != p.operation:
                raise ValueError('Wrong retained B fixture')
            evidence = SimpleNamespace(observation={'schema':listener.publisher.SCHEMA_CUSTODY,'copyCustodySha256':'c'*64},
                                       receipt_sha256=p.publication_sha,recheck=lambda:None)
            verify(None,evidence)
            yield evidence

        self.start(mock.patch.object(listener.publisher,'_completed',side_effect=completed))
        return (operation,digest(encoded(terminal))),path

    def test_prepare_builtin_pair_from_retained_origin_and_worker_holds_for_real_public_proof(self):
        self.provision.plan['main'].update(publicationSha256='b'*64,definitionSha256='4'*64,
                                          protocol='orbis.credentials.v1',storageRestartPolicy='no')
        params = self.prepare_source()
        origin,path = self.make_origin_terminal()
        self.start(mock.patch.object(recovery_backend_tls,'LISTENER_ROOT',self.base/'listener-pair'))
        self.start(mock.patch.object(recovery_backend_tls,'AUTHORITY_ROOT',self.base/'issuer-pair'))
        result = self.actor.review(*params,builtin=origin)
        journal = self.provision.namespace/listener.OPERATIONS/result['operationId']
        review = decode((journal/'review.json').read_bytes())
        self.assertEqual(review['schema'],listener.BUILTIN_PLAN)
        self.assertEqual(review['transport']['origin']['receiptSha256'],origin[1])
        body = encoded({'schema':listener.APPROVAL,'operationId':result['operationId'],
                        'installationId':review['scope']['installationId'],'reviewSha256':result['reviewSha256'],
                        'approvalId':'6'*64})
        self.write_private(journal/'approval.json',body)
        arguments = (*params,result['reviewSha256'],digest(body),origin)
        previous = (path/'candidate.json').read_bytes()
        self.write_private(path/'candidate.json',encoded({**decode(previous),'id':'1'*64}))
        with self.assertRaises(ValueError):
            self.actor.prepare_backend(*arguments)
        self.assertIsNone(self.provision.guard.read())
        self.write_private(path/'candidate.json',previous)
        self.fail_phase = 'backend-prepared'
        with self.assertRaisesRegex(OSError,'durable reply'):
            self.actor.prepare_backend(*arguments)
        outcome = self.actor.prepare_backend(*arguments)
        self.assertEqual(outcome['phase'],'backend-prepared')
        self.assertEqual(self.actor.prepare_backend(*arguments),outcome)
        self.assertIsNotNone(self.provision.guard.read())
        self.assertEqual(self.systemd_commands,[])
        self.assertFalse(self.marker.exists())
        self.assertFalse(self.recovery.exists())
        with self.assertRaises(ValueError):
            self.actor.apply(*arguments[:-1])

    def paired_fixture(self, *, local=False, tailnet=False, initial=False, package_binding=None, runtime_switch=False,
                       retained_local=False):
        https = recovery_https_install
        edge = recovery_https_edge
        public = edge_fixtures.RecoveryEdgeTests()
        public.setUp()
        self.addCleanup(public.doCleanups)
        if local or tailnet:
            self.start(mock.patch.object(https,'SSL_TOOL',public.tool))
            public.sock.close()
            public.sock = edge_fixtures.FixtureListener()
            self.addCleanup(public.sock.close)
            public.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                public.sock.bind(('127.0.0.2' if tailnet else '127.0.0.1', 9443))
                public.sock.listen(16)
                with socket.socket() as reservation:
                    reservation.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    reservation.bind(('127.0.0.1', 9444))
            except OSError as error:
                if error.errno == errno.EADDRINUSE:
                    self.skipTest('Fixed recovery loopback ports occupied')
                if tailnet and error.errno == errno.EADDRNOTAVAIL:
                    self.skipTest('The dedicated recovery loopback address is unavailable')
                raise
            self.port = 9444
        profile = {**public.config,'upstreamPort':self.port}
        if local:
            profile = https._local_profile()
        elif tailnet:
            hostname = 'recovery.example.ts.net'
            profile.update(origin=f'https://{hostname}:9443', bind='127.0.0.2')
            public.chain, public.key = public.certificate('tailnet', hostname)
            public.context = ssl.create_default_context(cafile=str(public.chain))
        self.origin = profile['origin']
        state_root = self.base/'edge-state'
        source = {'selectionDirectory':str(self.base/'selected-release'),'hostCopySha256':'3'*64}
        gen = https._local_operation(source) if local else '9'*64
        installation = self.provision.review['installationId']
        generation = state_root/'generations'/gen
        generation.mkdir(mode=0o700,parents=True)
        for path in (state_root,state_root/'generations'):
            path.chmod(0o700)
        (state_root/'active').symlink_to('generations/'+gen)
        profile_bytes = encoded(profile)
        operation = state_root/'operations'/gen
        operation.mkdir(mode=0o700,parents=True)
        operation.parent.chmod(0o700)
        package = {'launcher':str(self.release/'bin/orbis-sentinel'),
                   'binding':package_binding or {'packageSha256':'0'*64}}
        if retained_local:
            self.assertTrue(local)
            files = {name: {'sha256': '1' * 64} for name in (*https.EDGE_PACKAGE_MEMBERS, *https.LOCAL_ENROLLMENT_MEMBERS)}
            retained = {'files': files, 'version': '1.2.2', 'sha256': '3' * 64, 'sourceCommit': '4' * 40}
            installed = {**retained, 'version': '1.2.3', 'sha256': '0' * 64, 'sourceCommit': '5' * 40}
            current_package = {**package, 'producer': {'installation': installed},
                               'binding': https._edge_package_binding(installed)}
            package = {**package, 'producer': {'installation': retained}, 'binding': https._edge_package_binding(retained),
                       'launcher': str(self.release.parent / retained['version'] / 'bin/orbis-sentinel')}
        if local or tailnet:
            request = {'installationId':installation,'operationId':gen,'profile':profile,
                       'root':str(self.provision.review['root']),'context':self.provision.review['context'],
                       'daemon':self.provision.review['daemon'],'previous':None}
            review_scope = {}
            if tailnet:
                request.update(schema=https.TAILSCALE_REQUEST,mode='import',dashboardHosts=['dashboard.test'],
                               dashboardHttpsPorts=[443],
                               tailscale={'tailnet':'example.test','nodeId':'nFixture','tag':'tag:recovery','relayPort':9445})
                chain = public.chain.read_bytes()
                self.write_private(generation/'profile.json',profile_bytes)
                self.write_private(generation/'chain.pem',chain)
                units = https.relay_units
                sources = {name:(Path(__file__).resolve().parents[1]/'packaging/systemd'/name).read_bytes()
                           for name in units.NAMES}
                relay = encoded(units.plan(sources,'/opt/orbis-sentinel/releases/1.0.0/bin/orbis-sentinel',9445))
                self.write_private(operation/units.PLAN_FILE,relay)
                review_scope['tailscaleRelayUnitsSha256'] = digest(relay)
                facts = {'certificateSha256':edge._leaf_hash(chain),'chainSha256':digest(chain),
                         'leafExpiresAtSec':https._certificate_expiry(https._certificates(chain)[0])}
            else:
                request.update(schema=https.LOCAL_REQUEST,mode='local',provisioning=source)
                with PrivateDirectory(state_root) as root, PrivateDirectory(generation) as leaf:
                    facts = https.EdgeInstall(lambda:None)._generate(root,leaf,request,{},None)
                public.chain, public.key = (generation/name for name in ('chain.pem','key.pem'))
                public.context = ssl.create_default_context(cafile=str(generation/'trust.pem'))
                chain = public.chain.read_bytes()
            reviewed = encoded({'schema':https.REVIEW,'operationId':gen,'installationId':installation,
                                'requestSha256':digest(encoded(request)),'package':package['binding'],'imports':{},
                                **review_scope})
            approval = encoded({'schema':https.APPROVAL,'operationId':gen,'installationId':installation,
                                 'reviewSha256':digest(reviewed),'approvalId':'2'*64})
            intent = https._binding(request,(reviewed,approval))
            for name, body in (('request.json',encoded(request)),('review.json',reviewed),('approval.json',approval),
                               ('intent.json',encoded(intent)),('credential-generation.json',encoded(facts))):
                self.write_private(operation/name,body)
            certificate_bytes = encoded(https._result(intent,request,facts))
            certificate = facts['certificateSha256']
        else:
            chain = public.chain.read_bytes()
            certificate = edge._leaf_hash(chain)
            self.write_private(generation/'profile.json',profile_bytes)
            self.write_private(generation/'chain.pem',chain)
            certificate_bytes = encoded({'profileSha256':digest(profile_bytes),'certificateSha256':certificate,
                                         'chainSha256':digest(chain),'leafExpiresAtSec':int(time.time())+3600})
        self.write_private(operation/'complete.json',certificate_bytes)
        reference = {'generation':gen,'receiptSha256':digest(certificate_bytes),'profileSha256':digest(profile_bytes),
                     'certificateSha256':certificate}

        if tailnet:
            self.start(mock.patch.object(https.RetainedEdge,'context',return_value=public.context))
        elif not local:
            request = {'operationId':gen,'profile':profile}

        @contextmanager
        def held(candidate,install,verify,**options):
            if candidate != reference or install != self.provision.review['installationId']:
                raise ValueError('Crossed public fixture')
            def current():
                verify()
                if getattr(self,'edge_start_fault',None)=='expired' and not self.edge_state['ready']:
                    raise ValueError('Fixture retained public leaf expired')
            current()
            yield https.RetainedEdge(package,request,{'certificateSha256':certificate},chain,reference,current)

        self.provision.plan['main'].update(publicationSha256='b'*64,definitionSha256='4'*64,
                                          protocol='orbis.credentials.v1',storageRestartPolicy='no')
        self.provision.plan['runtime']['artifactSha256'] = '0'*64
        args = self.prepare_source(generation=1 if initial else 7)
        origin, origin_dir = self.make_origin_terminal(reference,local=local,tailnet=tailnet,initial=initial)
        self.origin_dir = origin_dir
        self.public_edge_fixture = public
        self.start(mock.patch.object(https,'STATE',state_root))
        self.start(mock.patch.object(https,'UNIT_ROOT',self.units))
        if local:
            def held_package(*, recovery_binding=None):
                if retained_local and recovery_binding is None:
                    return nullcontext((current_package, lambda: None))
                if retained_local and recovery_binding != package['binding']:
                    raise ValueError('Unknown package')
                return nullcontext((package, lambda: None))

            self.start(mock.patch.object(https.EdgeInstall,'_package',side_effect=held_package))
        else:
            self.start(mock.patch.object(https,'held_public_edge',side_effect=held))
        self.start(mock.patch.object(recovery_backend_tls,'LISTENER_ROOT',self.base/'listener-pair'))
        self.start(mock.patch.object(recovery_backend_tls,'AUTHORITY_ROOT',self.base/'issuer-pair'))
        self.start(mock.patch.object(collector_execution,'_root'))
        self.start(mock.patch.object(listener,'_https_process',side_effect=lambda _:listener.https_child()))
        boot = self.start(mock.patch.object(https,'boot_identity',return_value='a'*64))
        def socket_facts(pid,address,port,*,inherited=None):
            return {'inode':port,'fd':3 if inherited is not None else 9,'address':address,'port':port}
        self.start(mock.patch.object(https,'socket_identity',side_effect=socket_facts))
        self.paired = True
        proc = self.base/'proc'
        self.start(mock.patch.object(listener,'PROC_ROOT',proc))
        record = proc/str(self.process['pid'])
        record.mkdir(parents=True)
        executable = record/'exe'
        executable.touch()
        stat_info = executable.stat()
        self.process['executableIdentity'] = [stat_info.st_dev,stat_info.st_ino]
        arguments = ('/usr/bin/python3','-I',self.release/'bin/orbis-sentinel','--recovery-profile',self.config)
        (record/'cmdline').write_bytes(b'\0'.join(os.fsencode(item) for item in arguments)+b'\0')
        (record/'environ').write_bytes(b'INVOCATION_ID='+self.process['invocationId'].encode('ascii')+b'\0')
        (record/'stat').write_bytes(b'1 (fixture) '+b'0 '*19+str(self.process['startTicks']).encode('ascii'))

        before = [711,'b'*32,110]
        after = [712,'c'*32,120]
        restored = [713,'d'*32,130]
        state = {'worker':before,'ready':True,'dropinLoaded':False}
        state['runningLauncher'] = package['launcher']
        self.edge_state = state
        self.expected_attached_edge = after
        actions = []
        active = []

        def stop_edge():
            if active:
                server,thread,resources = active.pop()
                server.shutdown()
                thread.join(3)
                server.server_close()
                resources.close()
                self.assertFalse(thread.is_alive())
        self.addCleanup(stop_edge)

        def start_edge(*, pairing):
            stop_edge()
            resources = ExitStack()
            backend = None
            state['loadedCredentialSha256'] = None
            certificate_path = state_root/'active'/'chain.pem' if local else public.chain
            key_path = state_root/'active'/'key.pem' if local else public.key
            context = edge.server_context(str(certificate_path),str(key_path),urlsplit(self.origin).hostname)
            if pairing:
                credentials = Path(resources.enter_context(tempfile.TemporaryDirectory(dir=self.base,prefix='loaded-edge-creds-')))
                dropin = self.units/(https.SERVICE+'.d')/https.ATTACH_DROPIN
                sources = dict(line.removeprefix('LoadCredential=').split(':',1)
                               for line in dropin.read_text().splitlines() if line.startswith('LoadCredential='))
                self.assertEqual(set(sources),set(edge.BACKEND_FILES))
                values = (profile_bytes,certificate_path.read_bytes(),key_path.read_bytes(),
                          *(Path(sources[name]).read_bytes() for name in edge.BACKEND_FILES))
                state['loadedCredentialSha256'] = tuple(digest(body) for body in values[len(edge.TRUST_FILES):])
                for name,body in zip((*edge.TRUST_FILES,*edge.BACKEND_FILES),values):
                    self.write_private(credentials/name,body)
                    (credentials/name).chmod(0o400)
                fd = os.open(credentials,os.O_RDONLY|os.O_DIRECTORY)
                resources.callback(os.close,fd)
                base = []
                for name in edge.TRUST_FILES:
                    item = edge._credential(fd,name,65536)
                    resources.callback(os.close,item[0])
                    base.append(item)
                backend = edge._pending_backend(fd,base,resources,profile)
                self.assertIs(type(backend),edge.PendingBackendTLS)
            sock = edge_fixtures.FixtureListener(fileno=os.dup(public.sock.fileno()))
            sock.listening = True
            server = edge.EdgeServer(sock,config=profile,context=context,backend=backend)
            thread = threading.Thread(target=server.serve_forever,kwargs={'poll_interval':.02})
            thread.start()
            active.append((server,thread,resources))

        def loaded(_,request,*,socket_active,attachment=None):
            self.assertTrue(socket_active)
            self.assertEqual(request['profile'],profile)
            if state['dropinLoaded'] != (attachment is not None):
                raise ValueError('Fixture effective edge attachment changed')
            if attachment is not None:
                attachment.verify_files()
            pid,invocation,ticks = state['worker']
            return {'LoadState':'loaded','ActiveState':'active','MainPID':str(pid),
                    'InvocationID':invocation,'startTicks':ticks}

        original_command = https._command
        def runtime_override(name):
            path = self.units/(name+'.d')/https.RUNTIME_DROPIN
            if not path.exists():
                return None
            return path,path.read_text().splitlines()[2].split()[2]

        def command(program,*call,**options):
            if program != https.SYSTEMCTL:
                return original_command(program,*call,**options)
            if call[0] == 'show':
                self.assertEqual(call[-1],self.unit.name)
                value = self.paired_listener_profile()
                self.assertEqual({item.split('=',1)[1] for item in call[3:-1]},set(value))
                return ''.join(f'{key}={data}\n' for key,data in value.items()).encode('ascii')
            actions.append(call)
            active_dropin = self.units/(https.SERVICE+'.d')/https.ATTACH_DROPIN
            if call[0] == 'daemon-reload':
                state['dropinLoaded'] = active_dropin.exists()
                self.listener_status_reset = True
                if runtime_switch:
                    self.fixture_listener_runtime = runtime_override(self.unit.name)
                    state['configuredRuntime'] = runtime_override(https.SERVICE)
            if call[0] in ('restart','start'):
                if runtime_switch and call[1] == self.unit.name:
                    selected = self.fixture_listener_runtime
                    launch = package['launcher'] if selected is None else selected[1]
                    self.process['startTicks'] += 1
                    self.process['invocationId'] = f"{self.process['startTicks']:032x}"
                    (record/'cmdline').write_bytes(b'\0'.join(os.fsencode(item) for item in (
                        '/usr/bin/python3','-I',launch,'--recovery-profile',self.config))+b'\0')
                    (record/'environ').write_bytes(b'INVOCATION_ID='+self.process['invocationId'].encode('ascii')+b'\0')
                    (record/'stat').write_bytes(b'1 (fixture) '+b'0 '*19+str(self.process['startTicks']).encode('ascii'))
                    if getattr(self,'listener_restart_lost',False):
                        self.listener_restart_lost = False
                        raise OSError('Fixture lost the successful listener restart reply')
                    return b''
                self.assertEqual(call[1],https.SERVICE)
                if runtime_switch:
                    selected = runtime_override(https.SERVICE)
                    state['runningLauncher'] = package['launcher'] if selected is None else selected[1]
                if runtime_switch or getattr(self, 'rotating_local_leaf', False):
                    pid, _, ticks = state['worker']
                    state['worker'] = [pid+1, f'{pid+1:032x}', ticks+1]
                else:
                    state['worker'] = after if active_dropin.exists() else restored
                state['ready'] = False
                start_edge(pairing=active_dropin.exists())
                if getattr(self,'edge_restart_lost',False):
                    self.edge_restart_lost = False
                    raise OSError('Fixture lost the successful edge restart reply')
            return b''

        def show(unit,fields):
            self.assertEqual(unit,https.SERVICE)
            pid,invocation,_ = state['worker']
            dropin = self.units/(https.SERVICE+'.d')/https.ATTACH_DROPIN
            values = {'LoadState':'loaded','ActiveState':'active','MainPID':str(pid),'InvocationID':invocation,
                      'DropInPaths':str(dropin) if state['dropinLoaded'] else '',
                      'NeedDaemonReload':'no' if state['dropinLoaded']==dropin.exists() else 'yes'}
            selected = state.get('configuredRuntime')
            if selected is not None:
                values['DropInPaths'] += ' '+str(selected[0])
            if getattr(self,'foreign_edge_dropin',False):
                values['DropInPaths'] = '/foreign/override.conf'
            return {key:values[key] for key in fields}

        def verify_edge_base(candidate,current):
            self.assertEqual(candidate,package)
            self.assertEqual(current['profile'],profile)
            if getattr(self,'crossed_edge_base',False):
                raise ValueError('Fixture edge base bytes changed')

        def worker_identity(value,launcher):
            if not state['ready']:
                raise ValueError('Fixture PID 1 reported active before Python exec')
            if runtime_switch and state['runningLauncher'] != launcher:
                raise ValueError('Fixture worker has a different running launcher')
            return value['MainPID'],value['InvocationID'],str(value['startTicks'])

        original_fingerprint = https._wire_fingerprint
        def wire_fingerprint(settings,tls,deadline):
            fault = getattr(self,'edge_start_fault',None) if not state['ready'] else None
            if fault == 'timeout':
                raise TimeoutError('Fixture fixed TLS deadline elapsed')
            leaf = original_fingerprint(settings,tls,deadline)
            if fault == 'wrong-leaf':
                return '0'*64
            state['ready'] = True
            if fault == 'crossed-invocation':
                state['worker'] = [714,'e'*32,140]
            return leaf

        def loaded_credentials(pid,attachment):
            self.assertEqual(pid,state['worker'][0])
            self.assertEqual(attachment is not None,state['dropinLoaded'])
            if getattr(self,'edge_start_fault',None)=='missing-credentials':
                raise FileNotFoundError('Fixture PID 1 credential load absent')
            if attachment is not None and state['loadedCredentialSha256'] != https._backend_hashes(attachment.credential()):
                raise ValueError('Fixture PID 1 still has the previous credential set')

        self.start(mock.patch.object(listener,'_edge_system',return_value=SimpleNamespace(
            loaded=loaded,show=show,verify_files=verify_edge_base,listener_profile=https.EdgeSystem().listener_profile,
            restart=lambda *_:command(https.SYSTEMCTL,'restart',https.SERVICE))))
        self.start(mock.patch.object(https,'_command',side_effect=command))
        self.start(mock.patch.object(https,'_worker_identity',side_effect=worker_identity))
        self.start(mock.patch.object(https,'_wire_fingerprint',side_effect=wire_fingerprint))
        self.start(mock.patch.object(https.EdgeAttachment,'loaded_credentials',side_effect=loaded_credentials))
        start_edge(pairing=False)
        response = self.actor.review(*args,builtin=origin)
        journal = self.provision.namespace/listener.OPERATIONS/response['operationId']
        plan = decode((journal/'review.json').read_bytes())
        approval = encoded({'schema':listener.APPROVAL,'operationId':response['operationId'],
                            'installationId':self.provision.review['installationId'],'reviewSha256':response['reviewSha256'],
                            'approvalId':'6'*64})
        self.write_private(journal/'approval.json',approval)
        arguments = (*args,response['reviewSha256'],digest(approval),origin)
        self.actor.prepare_backend(*arguments)
        return arguments,journal,plan,boot,actions

    def test_builtin_start_waits_for_the_control_sockets_after_systemd_reports_active(self):
        arguments, journal, _, _, _ = self.paired_fixture(local=True)
        start = self.start_owner
        observe = self.observe_running

        def start_async():
            self.started = True
            launch = threading.Timer(0.4, start)
            self.addCleanup(launch.join)
            launch.start()

        def observe_ready(*args, **kwargs):
            if not all((self.recovery / name).is_socket() for name in ('bootstrap-control.sock', 'control.sock')):
                raise ValueError('Recovery service is active but its control sockets are still opening')
            return observe(*args, **kwargs)

        with (mock.patch.object(self, 'start_owner', side_effect=start_async),
              mock.patch.object(self, 'observe_running', side_effect=observe_ready)):
            self.assertEqual(self.actor.apply_builtin(*arguments)['phase'], 'listener-verified')
        self.assertEqual(decode((journal / 'intent.json').read_bytes())['phase'], 'complete')
        self.assertEqual(self.systemd_commands.count('start'), 1)

    def test_retained_v4_localhost_reaches_the_same_root_worker_over_both_tls_legs(self):
        arguments, journal, plan, _boot, actions = self.paired_fixture(local=True)
        self.assertEqual(plan['scope']['origin'], 'https://localhost:9443')
        self.assertEqual(plan['listenPort'], 9444)
        self.assertEqual(plan['transport']['origin']['ingressMode'], recovery_backend_tls.LOCAL_INGRESS)
        with self.assertRaises(ValueError):
            self.actor.review(*arguments[:3], 9445, builtin=arguments[-1])
        with self.assertRaises(ValueError):
            self.actor.review(*arguments[:4])
        original = self.origin_dir/'ingress-receipt.json'
        signed_body = original.read_bytes()
        self.write_private(original, encoded({**decode(signed_body),'evidence':{'tls':'unverified'}}))
        with self.assertRaises(ValueError):
            self.actor.apply_builtin(*arguments)
        self.assertFalse(self.marker.exists())
        self.assertEqual(actions, [])
        self.write_private(original, signed_body)

        result = self.actor.apply_builtin(*arguments)
        self.assertEqual(result['phase'], 'listener-verified')
        self.assertEqual(self.actor.apply_builtin(*arguments), result)
        review, receipt = self.receipt_review()
        self.assertEqual(listener.read_setup_receipt(self.recovery, review), receipt)
        with recovery_config.RecoveryConfig(self.config) as config, listener.setup_profile(config,self.config) as setup:
            self.assertEqual(listener.read_setup_receipt(self.recovery,review,marker_sha=setup.sha256,setup=setup),receipt)
        paired = decode((self.recovery/listener.PAIRED_FILE).read_bytes())
        self.assertEqual(paired['listenerSocket']['port'], 9444)
        self.assertEqual(paired['edge']['socket']['port'], 9443)
        self.assertEqual(paired['proof']['certificateSha256'],plan['transport']['origin']['publicEdge']['certificateSha256'])
        self.assertEqual(decode((journal/'intent.json').read_bytes())['phase'], 'complete')
        base, api = recovery_gateway.BASE, recovery_gateway.API
        context = self.public_edge_fixture.context
        headers = {'Origin': 'https://localhost:9443', 'Content-Type': 'application/json'}
        with closing(http.client.HTTPSConnection('localhost',9443,context=context,timeout=3)) as client:
            client.request('GET', base + '/')
            response = client.getresponse()
            self.assertEqual(response.status, 200)
            self.assertTrue(listener._binding_cookie(response.getheaders()))
            response.read()
            client.request('POST', api + '/login', body=b'{}', headers=headers)
            response = client.getresponse()
            self.assertEqual(response.status, 503)
            self.assertFalse(response.getheader('Set-Cookie'))
            response.read()
            client.request('GET', base + '/', headers={recovery_gateway.LOCAL_EDGE_PUBLICATION: 'forged browser header'})
            response = client.getresponse()
            self.assertEqual(response.status, 400)
            self.assertIsNone(response.getheader(recovery_gateway.LOCAL_EDGE_PUBLICATION))
            response.read()
            # The paired-publication tests exercise the real durable proof.
            # This fixture isolates the private assertion/response on both TLS legs.
            with mock.patch.object(recovery_sessions.RecoverySessions, 'check_local_edge_publication') as gate:
                client.request('POST', api + '/login', body=b'{}', headers=headers)
                response = client.getresponse()
                self.assertEqual(response.status, 400)
                response.read()
                self.assertIsNone(response.getheader(recovery_gateway.LOCAL_EDGE_PUBLICATION))
                self.assertIsNone(response.getheader('Set-Cookie'))
                gate.assert_called_once()
                transport = decode((self.recovery/listener.PAIRED_FILE).read_bytes())
                self.assertEqual(gate.call_args.args[:2], (
                    'https://localhost:9443', '.'.join((plan['scope']['installationId'], plan['markerSha256'],
                                                       transport['pairSha256']))))
        with closing(http.client.HTTPSConnection('localhost',9443,timeout=3)) as client:
            with self.assertRaises(ssl.SSLCertVerificationError):
                client.request('GET', base + '/')

    def test_retained_local_initial_admission_attaches_without_a_prior_v1_record(self):
        arguments, _, plan, _, actions = self.paired_fixture(local=True, initial=True)
        self.assertEqual(plan['transport']['origin']['ingressMode'], recovery_backend_tls.LOCAL_INGRESS)
        with socket.socket() as competing:
            competing.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            competing.bind(('127.0.0.1', 9444))
            competing.listen(1)
            with self.assertRaises(OSError):
                listener._new_listener_footprint(self.product,9444)
        illicit = self.origin_dir / 'prior-history.json'
        self.write_private(illicit, b'{}')
        with self.assertRaises(ValueError):
            self.actor.apply_builtin(*arguments)
        self.assertFalse(self.marker.exists())
        self.assertEqual(actions, [])
        illicit.unlink()
        self.assertEqual(self.actor.apply_builtin(*arguments)['phase'], 'listener-verified')
        review, receipt = self.receipt_review()
        self.assertEqual(listener.read_setup_receipt(self.recovery, review), receipt)

    def _local_installation_identity(self):
        installed = self.provision.review
        directory = Path(installed['root'])
        directory.mkdir(mode=0o700, exist_ok=True)
        protected = recovery_https_install._InstallationDirectory(directory)
        try:
            identity = digest(encoded({**{key: installed[key] for key in ('root', 'context', 'daemon')},
                                       'rootIdentity': protected.identity}))
        finally:
            protected.close()
        installed['installationId'] = self.provision.plan['scope']['installationId'] = identity
        return identity

    def test_current_worker_pairs_with_the_retained_signed_local_edge(self):
        https = recovery_https_install
        self._local_installation_identity()
        arguments, journal, plan, _, _ = self.paired_fixture(local=True, initial=True, retained_local=True)
        anchor = plan['transport']['origin']['publicEdge']
        operation = https.STATE / 'operations' / anchor['generation']
        original = {name: (operation / name).read_bytes() for name in ('approval.json', 'review.json', 'complete.json')}
        self.assertNotEqual(decode(original['review.json'])['package']['packageSha256'],
                            plan['runtime']['artifactSha256'])
        self.assertEqual(self.actor.apply_builtin(*arguments)['phase'], 'listener-verified')
        self.assertEqual(self.actor.apply_builtin(*arguments)['phase'], 'listener-verified')
        review, receipt = self.receipt_review()
        self.assertEqual(listener.read_setup_receipt(self.recovery, review), receipt)
        self.assertEqual({name: (operation / name).read_bytes() for name in original}, original)
        self.assertTrue((journal / 'intent.json').exists())

    def test_local_leaf_renewal_preserves_the_published_worker_and_browser_ca(self):
        https = recovery_https_install
        original_issue = https._issue
        self._local_installation_identity()

        def issue_short_leaf(*args):
            original_ssl = https._ssl

            def short_validity(*command, **kwargs):
                if '-days' in command:
                    index = command.index('-days') + 1
                    command = (*command[:index], '20', *command[index+1:])
                return original_ssl(*command, **kwargs)

            with mock.patch.object(https, '_ssl', side_effect=short_validity):
                return original_issue(*args)

        with mock.patch.object(https, '_issue', side_effect=issue_short_leaf):
            arguments, _, plan, _, actions = self.paired_fixture(local=True, initial=True)
        self.assertEqual(self.actor.apply_builtin(*arguments)['phase'], 'listener-verified')
        review, receipt = self.receipt_review()
        anchor = plan['transport']['origin']['publicEdge']
        attachment = (https.STATE/https.ATTACHMENT).read_bytes()
        self.assertEqual(decode(attachment)['schema'], https.BUNDLED_ATTACH_SCHEMA)
        selected = https.STATE/'active'/https.BACKEND_SELECTOR
        original_roles = tuple((selected/name).read_bytes() for name in https.BACKEND_FILES[1:])
        original_bundle = selected.resolve()
        marker = self.marker.read_bytes()
        writer = https.EdgeInstall(lambda: None, system=listener._edge_system())
        ca = writer.export_ca(anchor['generation'])
        self.rotating_local_leaf = True
        self.edge_restart_lost = True
        binding = '.'.join((plan['scope']['installationId'], plan['markerSha256'], decode(attachment)['pairSha256']))

        def authorized(origin, supplied, peer):
            self.assertEqual((origin, supplied), (https.LOCAL_ORIGIN, binding))
            self.assertEqual(peer.pair_sha256, decode(attachment)['pairSha256'])

        with (mock.patch.object(https, '_local_installation', side_effect=AssertionError('Docker custody reread')),
              mock.patch.object(recovery_sessions.RecoverySessions, 'check_local_edge_publication', side_effect=authorized) as owner):
            with self.assertRaisesRegex(OSError, 'lost the successful edge restart'):
                writer.renew_local()
            candidate = https.STATE/https.LOCAL_RENEWAL/'candidate.json'
            approved = candidate.read_bytes()
            with PrivateDirectory(https.STATE) as root:
                self.assertEqual(https._local_renewal_predecessor(root, https._prior_link(root)),
                                 (anchor['generation'], anchor['receiptSha256']))
                self.write_private(candidate, encoded({**decode(approved), 'renewalDay': True}))
                with self.assertRaises(ValueError):
                    https._local_renewal_predecessor(root, https._prior_link(root))
                self.write_private(candidate, approved)
            result = writer.renew_local()
            self.assertEqual(result['phase'], 'https-transport-verified')
            self.assertEqual(writer.renew_local()['phase'], 'https-renewal-not-due')
            self.assertEqual(listener.read_setup_receipt(self.recovery, review), receipt)
            self.assertGreater(owner.call_count, 0)
        self.assertEqual(actions.count(('restart', https.SERVICE)), 2)
        self.assertEqual((https.STATE/https.ATTACHMENT).read_bytes(), attachment)
        self.assertEqual(self.marker.read_bytes(), marker)
        exported = writer.export_ca(anchor['generation'])
        self.assertEqual(exported['caCertificateSha256'], ca['caCertificateSha256'])
        self.assertEqual(exported['receiptSha256'], result['receiptSha256'])
        self.assertFalse(candidate.exists())
        self.assertNotEqual(https._certificate_sha((https.STATE/'active'/'chain.pem').read_bytes()),
                            anchor['certificateSha256'])
        self.assertNotEqual(selected.resolve(),original_bundle)
        self.assertEqual(tuple((selected/name).read_bytes() for name in https.BACKEND_FILES[1:]),original_roles)
        with closing(http.client.HTTPSConnection('localhost', 9443, context=self.public_edge_fixture.context, timeout=3)) as client:
            client.request('GET', recovery_gateway.BASE + '/')
            with client.getresponse() as reply:
                self.assertEqual(reply.status, 200)
                self.assertTrue(listener._binding_cookie(reply.getheaders()))

    def _apply_legacy_attachment(self,arguments):
        https = recovery_https_install
        original = https.EdgeAttachment.__init__

        def legacy_layout(attachment,*args,**kwargs):
            original(attachment,*args,**kwargs)
            if not (https.STATE/https.ATTACHMENT).exists():
                attachment.schema = attachment.layout = https.SELECTED_ATTACH_SCHEMA

        with mock.patch.object(https.EdgeAttachment,'__init__',legacy_layout):
            self.assertEqual(self.actor.apply_builtin(*arguments)['phase'],'listener-verified')

    def _signed_recovery_packages(self,*,extra=()):
        https = recovery_https_install
        files = {member:{'sha256':'1'*64} for member in https.EDGE_PACKAGE_MEMBERS}
        files[https.LISTENER_UNIT_MEMBER] = {'sha256':digest(self.unit_bytes)}
        old = {'version':self.release.name,'sha256':'0'*64,'sourceCommit':'2'*40,'files':files}
        new = {**old,'version':'9.0.0','sha256':'3'*64,'sourceCommit':'4'*40}
        older = {**old,'version':'0.1.0','sha256':'5'*64}
        packages = {entry['sha256']:entry for entry in (old,new,older,*extra)}

        def retained(_pins,binding,*,require_launcher=False):
            entry = packages.get(binding.get('packageSha256'))
            return {'installation':entry} if entry and binding == https._edge_package_binding(entry) else None

        return old,new,older,retained

    def _live_runtime_switch(self,*,legacy_layout=False):
        https = recovery_https_install
        self._local_installation_identity()
        old,new,_,_ = self._signed_recovery_packages()
        successors = tuple({**new,'version':f'{version}.0.0','sha256':format(version,'x')*64} for version in (10,11,12))
        _,_,_,retained = self._signed_recovery_packages(extra=successors)
        binding = https._edge_package_binding(old)
        arguments,journal,plan,_,actions = self.paired_fixture(
            local=True,initial=True,package_binding=binding,runtime_switch=True)
        if legacy_layout:
            self._apply_legacy_attachment(arguments)
        else:
            self.assertEqual(self.actor.apply_builtin(*arguments)['phase'],'listener-verified')
        attachment = decode((https.STATE/https.ATTACHMENT).read_bytes())
        route_binding = '.'.join((plan['scope']['installationId'],plan['markerSha256'],attachment['pairSha256']))

        def owner(origin,supplied,peer):
            self.assertEqual((origin,supplied,peer.pair_sha256),(https.LOCAL_ORIGIN,route_binding,attachment['pairSha256']))

        self.start(mock.patch.object(recovery_sessions.RecoverySessions,'check_local_edge_publication',side_effect=owner))
        templates = {name:(Path(__file__).resolve().parents[1]/'packaging/systemd'/name).read_bytes()
                     for name in https.relay_units.MAINTENANCE_UNITS}
        with https.EdgeInstall(lambda:None)._package() as (original,_):
            targets = tuple({**original,'binding':https._edge_package_binding(entry),'maintenanceTemplates':templates,
                             'launcher':str(self.prefix/'releases'/entry['version']/'bin/orbis-sentinel')}
                            for entry in (new,*successors))
        self.fixture_release_index = 0
        self.fixture_targets = targets

        def selected(*, recovery_binding=None):
            if recovery_binding is None:
                package = targets[self.fixture_release_index]
            elif recovery_binding == binding:
                package = original
            else:
                package, = (candidate for candidate in targets if candidate['binding'] == recovery_binding)
            return nullcontext((package,lambda:None))

        self.start(mock.patch.object(https.EdgeInstall,'_package',side_effect=selected))
        self.start(mock.patch.object(https,'_retained_runtime',side_effect=retained))
        return https.EdgeInstall(lambda:None,system=listener._edge_system()),journal,plan,actions,targets[0]

    def test_runtime_switch_retains_first_selected_signed_activation(self):
        https = recovery_https_install
        signed = https.publisher
        real_retained = https._retained_runtime
        writer, _, _, actions, target = self._live_runtime_switch()
        fixture_retained = https._retained_runtime.side_effect
        old, new, _, _ = self._signed_recovery_packages()

        state = self.base / 'sentinel-activation'
        state.mkdir(mode=0o700)
        self.start(mock.patch.object(signed, 'STATE', state))
        self.start(mock.patch.object(recovery_sessions, '_OWNER_UID', os.getuid()))
        self.start(mock.patch.object(signed, '_runtime_payload', return_value=Path(target['launcher']).parent.parent))
        identifier = 'a' * 32
        activation = {'schema': 'orbis-sentinel.activation.v1', 'id': identifier, 'phase': 'complete',
                      'candidate': new, 'previous': old, 'previousUnits': {}}
        active = encoded(activation)
        admitted = encoded({**activation, 'phase': 'prepared'})
        advice = state / ('admission-' + identifier + '.json')
        archive = state / ('result-' + identifier + '.json')
        self.write_private(state / 'activation.json', active)
        self.write_private(advice, admitted)
        target['producer'] = {'activationId': identifier, 'installation': new,
                              'activationSha256': digest(active), 'admissionSha256': digest(admitted)}
        closure = https._runtime_closure_path(target['binding'])

        def retained(pins, binding, *, require_launcher=False):
            if binding == target['binding']:
                return real_retained(pins, binding, require_launcher=require_launcher)
            return fixture_retained(pins, binding, require_launcher=require_launcher)

        original_attachment = (https.STATE / https.ATTACHMENT).read_bytes()
        listener_restarts = actions.count(('restart', self.unit.name))
        edge_restarts = actions.count(('restart', https.SERVICE))
        with mock.patch.object(https, '_retained_runtime', side_effect=retained):
            with closing(signed._Pins()) as pins:
                self.assertIsNone(real_retained(pins, target['binding']))
            self.write_private(advice, encoded({**activation, 'phase': 'prepared', 'previousUnits': {'changed': True}}))
            with self.subTest(admitted=False):
                with self.assertRaises(ValueError):
                    writer.adopt_runtime()
                self.assertFalse(archive.exists())
                self.assertFalse(closure.exists())
            self.write_private(advice, admitted)

            self.assertEqual(writer.adopt_runtime(), {'phase': 'runtime-verified'})
            self.assertEqual(archive.read_bytes(), active)
            self.assertEqual(decode(closure.read_bytes()), target['producer'])
            self.assertEqual(decode((https.STATE / https.RUNTIME_ADOPTION).read_bytes())['successor'], target['binding'])
            self.assertEqual(writer.adopt_runtime(), {'phase': 'runtime-current'})
        self.assertEqual(actions.count(('restart', self.unit.name)), listener_restarts + 1)
        self.assertEqual(actions.count(('restart', https.SERVICE)), edge_restarts + 1)
        self.assertEqual((https.STATE / https.ATTACHMENT).read_bytes(), original_attachment)

    def test_runtime_switch_recovers_after_lost_listener_restart_reply(self):
        https = recovery_https_install
        writer,journal,_,actions,target = self._live_runtime_switch()
        paths = (journal/'review.json',journal/'approval.json',self.marker,self.config,self.unit,self.environment,
                 https.STATE/https.ATTACHMENT)
        before = {path:path.read_bytes() for path in paths}
        review,original_receipt = self.receipt_review()
        self.listener_restart_lost = True
        starting_edges = actions.count(('restart',https.SERVICE))
        with self.assertRaisesRegex(OSError,'lost the successful listener restart reply'):
            writer.adopt_runtime()
        selected = https.STATE/https.RUNTIME_ADOPTION
        self.assertFalse(selected.exists())
        self.assertEqual(actions.count(('restart',self.unit.name)),1)
        self.assertEqual(actions.count(('restart',https.SERVICE)),starting_edges)
        with PrivateDirectory(https.STATE) as root:
            self.assertTrue(https._runtime_switch_pending(root))
        self.assertEqual(writer.schedule_maintenance(),{'phase':'maintenance-renewal-pending'})
        self.assertEqual(writer.adopt_runtime(),{'phase':'runtime-verified'})
        self.assertEqual(decode(selected.read_bytes())['successor'],target['binding'])
        self.assertEqual(writer.adopt_runtime(),{'phase':'runtime-current'})
        self.assertEqual(actions.count(('restart',self.unit.name)),1)
        self.assertEqual(actions.count(('restart',https.SERVICE)),starting_edges+1)
        with PrivateDirectory(https.STATE) as root:
            self.assertFalse(https._runtime_switch_pending(root))
        self.assertEqual(listener.read_setup_receipt(self.recovery,review),original_receipt)
        self.assertEqual({path:path.read_bytes() for path in paths},before)

    def test_runtime_switch_restores_approved_route_on_refused_owner(self):
        https = recovery_https_install
        writer,_,_,actions,_ = self._live_runtime_switch()
        review,original_receipt = self.receipt_review()
        owner = https.EdgeAttachment.prove_owner

        def prove(attachment):
            if attachment.runtime is not None:
                raise ValueError('Fixture refused the candidate owner')
            return owner(attachment)

        with mock.patch.object(https.EdgeAttachment,'prove_owner',prove):
            self.assertEqual(writer.adopt_runtime(),{'phase':'runtime-rolled-back'})
        self.assertFalse((https.STATE/https.RUNTIME_ADOPTION).exists())
        with PrivateDirectory(https.STATE) as root, closing(https.publisher._Pins()) as pins:
            self.assertTrue(https._restored_runtime(root,pins,(https.STATE/https.ATTACHMENT).read_bytes()))
            pins.verify()
        for unit in (self.unit.name,https.SERVICE):
            self.assertFalse((self.units/(unit+'.d')/https.RUNTIME_DROPIN).exists())
        count = actions.count(('restart',self.unit.name))
        self.assertEqual(count,2)
        self.assertEqual(writer.adopt_runtime(),{'phase':'runtime-rolled-back'})
        self.assertEqual(actions.count(('restart',self.unit.name)),count)
        self.assertEqual(listener.read_setup_receipt(self.recovery,review),original_receipt)

    def test_repeated_runtime_upgrade_replays_rollback_and_retains_timer_lineage(self):
        https = recovery_https_install
        from orbis_sentinel.recovery_tailscale_boot import RelayBoot
        import re

        writer,_,_,actions,first = self._live_runtime_switch()
        review,receipt = self.receipt_review()
        selection = https.STATE/https.RUNTIME_ADOPTION
        self.assertEqual(writer.adopt_runtime(),{'phase':'runtime-verified'})
        first_receipt = selection.read_bytes()
        self.fixture_release_index = 1
        second = self.fixture_targets[1]
        self.edge_restart_lost = True
        with self.assertRaisesRegex(OSError,'lost the successful edge restart reply'):
            writer.adopt_runtime()
        self.assertEqual(selection.read_bytes(),first_receipt)
        self.assertEqual(writer.schedule_maintenance(),{'phase':'maintenance-renewal-pending'})
        attempts = actions.count(('restart',https.SERVICE))
        self.assertEqual(writer.adopt_runtime(),{'phase':'runtime-verified'})
        self.assertEqual(actions.count(('restart',https.SERVICE)),attempts)
        second_receipt = selection.read_bytes()
        self.assertEqual(decode(second_receipt)['previousRuntimeSha256'],digest(first_receipt))
        self.fixture_release_index = 2
        prove = https.EdgeAttachment.prove_owner

        def refuse(attachment):
            if attachment.runtime is not None and attachment.runtime.binding == self.fixture_targets[2]['binding']:
                raise ValueError('Fixture refused the third owner')
            return prove(attachment)

        with mock.patch.object(https.EdgeAttachment,'prove_owner',refuse):
            self.assertEqual(writer.adopt_runtime(),{'phase':'runtime-rolled-back'})
            self.assertEqual(writer.adopt_runtime(),{'phase':'runtime-rolled-back'})
        self.assertEqual(selection.read_bytes(),second_receipt)
        self.assertEqual(self.edge_state['runningLauncher'],second['launcher'])
        self.assertEqual(listener.read_setup_receipt(self.recovery,review),receipt)
        self.fixture_release_index = 3
        self.assertEqual(writer.adopt_runtime(),{'phase':'runtime-verified'})
        self.assertEqual(decode(selection.read_bytes())['previousRuntimeSha256'],digest(second_receipt))
        name = https.relay_units.MAINTENANCE_SERVICE
        pattern = re.compile(re.escape(str(self.prefix))+r'/releases/[0-9.]+/bin/orbis-sentinel\Z')
        with mock.patch.object(https.relay_units,'LAUNCHER',pattern):
            path = self.units/name
            service,_ = RelayBoot._timer_service(first,first['maintenanceTemplates'][name],True)
            path.write_bytes(service)
            path.chmod(0o644)
            with mock.patch.object(RelayBoot,'schedule_maintenance',side_effect=lambda _pkg,check,**_:check()) as timer:
                self.assertEqual(writer.schedule_maintenance(),{'phase':'maintenance-scheduled'})
            self.assertEqual(timer.call_args.kwargs['predecessor']['binding'],first['binding'])
        self.assertEqual(listener.read_setup_receipt(self.recovery,review),receipt)

    def test_adopted_runtime_migrates_legacy_layout_and_renews_under_original_approval(self):
        https = recovery_https_install
        from orbis_sentinel import recovery_tailscale_boot

        writer,_,plan,_,target = self._live_runtime_switch(legacy_layout=True)
        review,receipt = self.receipt_review()
        self.assertEqual(writer.adopt_runtime(),{'phase':'runtime-verified'})
        self.assertEqual(writer.migrate_layout(),{'phase':'layout-verified'})
        with closing(https.publisher._Pins()) as pins:
            implementation = https.retained_transport_runtime(pins,renewal=True,local_renewal=True)
            self.assertEqual(https._edge_package_binding(implementation['installation']),target['binding'])
            https._retained_runtime.assert_called_with(pins,target['binding'],require_launcher=True)
        anchor = plan['transport']['origin']['publicEdge']
        public_state = https.STATE/'operations'/anchor['generation']
        original = decode((public_state/'review.json').read_bytes())['package']
        expected_ca = writer.export_ca(anchor['generation'])['caCertificateSha256']
        with mock.patch.object(recovery_tailscale_boot.RelayBoot,'schedule_maintenance',
                               side_effect=lambda _package,check,**_:check()) as schedule:
            self.assertEqual(writer.schedule_maintenance(),{'phase':'maintenance-scheduled'})
            args,options = schedule.call_args
            self.assertEqual(args[0]['binding'],target['binding'])
            self.assertEqual(options['predecessor']['binding'],original)
        with mock.patch.object(https,'RENEWAL_WINDOW_SECONDS',500*https.SECONDS_PER_DAY):
            private = writer.renew_private()
            public = writer.renew_local()
        self.assertEqual(private['phase'],'private-renewal-verified')
        self.assertEqual(public['phase'],'https-transport-verified')
        renewed = https.STATE/'operations'/public['operationId']
        self.assertEqual(decode((renewed/'review.json').read_bytes())['package'],original)
        self.assertNotEqual(original,target['binding'])
        self.assertEqual(writer.export_ca(public['operationId'])['caCertificateSha256'],expected_ca)
        self.assertEqual(writer.export_ca(anchor['generation'])['caCertificateSha256'],expected_ca)
        self.assertEqual(listener.read_setup_receipt(self.recovery,review),receipt)

    def test_root_listener_rechecks_rotated_system_python_without_rebinding_initial_approval(self):
        arguments,journal,plan,_,_ = self.paired_fixture(local=True,initial=True)
        self.assertEqual(self.actor.apply_builtin(*arguments)['phase'],'listener-verified')
        intent = decode((journal/'intent.json').read_bytes())
        system = SimpleNamespace(listener_profile=self.paired_listener_profile)
        proc = listener.PROC_ROOT/str(self.process['pid'])
        host = self.base/'system'
        binary = host/'usr/bin'
        binary.mkdir(parents=True)
        interpreter = binary/'python3.12'
        interpreter.write_bytes(b'current Python')
        interpreter.chmod(0o755)
        (binary/'python3').symlink_to(interpreter.name)
        (proc/'root').symlink_to(host)
        with (mock.patch.object(recovery_sessions, '_OWNER_UID', os.getuid()),
              mock.patch.object(listener, 'SYSTEM_BIN', binary)):
            process, endpoint = listener._observe_root_listener(plan,intent,system)
            self.assertEqual(process,intent['recovery']['process'])
            (proc/'exe').unlink()
            (proc/'exe').symlink_to(interpreter)
            process, port = listener._observe_root_listener(plan,intent,system)
            info = interpreter.stat()
            self.assertEqual(process,{**intent['recovery']['process'], 'executableIdentity': [info.st_dev, info.st_ino]})
            self.assertEqual(port, endpoint)
            with mock.patch.object(listener, '_edge_system', return_value=system), self.assertRaises(ValueError):
                listener._root_listener_live(plan,intent)

            with self.subTest('writable interpreter'):
                interpreter.chmod(0o775)
                with self.assertRaises(ValueError):
                    listener._observe_root_listener(plan,intent,system)
                interpreter.chmod(0o755)

            foreign = self.base/'foreign/usr/bin'
            foreign.mkdir(parents=True)
            foreign_python = foreign/'python3'
            foreign_python.write_bytes(b'foreign Python')
            foreign_python.chmod(0o755)
            with self.subTest('foreign process executable'):
                (proc/'exe').unlink()
                (proc/'exe').symlink_to(foreign_python)
                with self.assertRaises(ValueError):
                    listener._observe_root_listener(plan,intent,system)
                (proc/'exe').unlink()
                (proc/'exe').symlink_to(interpreter)

            with self.subTest('service root resolves another interpreter'):
                (proc/'root').unlink()
                (proc/'root').symlink_to(foreign.parent.parent)
                with self.assertRaises(ValueError):
                    listener._observe_root_listener(plan,intent,system)
                (proc/'root').unlink()
                (proc/'root').symlink_to(host)

            def change_during_socket_check(*args):
                (proc/'exe').unlink()
                (proc/'exe').symlink_to(foreign_python)
                return endpoint

            with (mock.patch.object(recovery_https_install, 'socket_identity', side_effect=change_during_socket_check),
                  self.assertRaises(ValueError)):
                listener._observe_root_listener(plan,intent,system)

    def test_recovery_runtime_selection_preserves_both_original_approvals(self):
        https = recovery_https_install
        self._local_installation_identity()
        old,new,older,retained = self._signed_recovery_packages()
        old_binding = https._edge_package_binding(old)
        arguments,journal,plan,_,_ = self.paired_fixture(local=True,initial=True,package_binding=old_binding)
        self.assertEqual(self.actor.apply_builtin(*arguments)['phase'],'listener-verified')
        reviewed = {path:path.read_bytes() for path in (journal/'review.json',journal/'approval.json',
                    self.marker,self.config,self.unit,self.environment,https.STATE/https.ATTACHMENT)}
        marker = reviewed[https.STATE/https.ATTACHMENT]
        intent = decode((journal/'intent.json').read_bytes())
        target = str(self.prefix/'releases'/new['version']/'bin/orbis-sentinel')
        edge_path = self.units/(https.SERVICE+'.d')/https.RUNTIME_DROPIN
        listener_path = self.units/(self.unit.name+'.d')/https.RUNTIME_DROPIN
        listener_path.parent.mkdir(mode=0o700)
        edge_body = https._runtime_override(target,('--recovery-https-edge',))
        worker_args = ('--recovery-profile',str(self.config))
        listener_body = https._runtime_override(target,worker_args)
        receipt_path = https.STATE/https.RUNTIME_ADOPTION
        receipt = https._runtime_adoption_record(marker,old_binding,plan,https._edge_package_binding(new),
                                                 edge_body,listener_body)

        def check_runtime():
            with PrivateDirectory(https.STATE) as root, closing(https.publisher._Pins()) as pins:
                selected = https._adopted_runtime(root,pins)
                pins.verify()
                return selected

        self.assertIsNone(check_runtime())
        for path,body in ((edge_path,edge_body),(listener_path,listener_body)):
            path.write_bytes(body)
            path.chmod(0o644)
        self.write_private(receipt_path,encoded(receipt))
        with mock.patch.object(https,'_retained_runtime',side_effect=retained):
            self.assertEqual(check_runtime().launcher,target)
            selected = https._edge_package_binding(new)
            current_worker = {**plan, 'runtime': {**plan['runtime'], 'version': selected['version'],
                              'artifactSha256': selected['packageSha256'], 'sourceCommit': selected['sourceCommit']}}
            with closing(https.publisher._Pins()) as pins:
                resumed = https._runtime_candidate(pins, marker, current_worker, old_binding, selected)
                self.assertEqual(resumed.launcher, target)
                current_worker['runtime']['sourceCommit'] = '0' * 40
                self.assertIsNone(https._runtime_candidate(pins, marker, current_worker, old_binding, selected))
            profile = self.paired_listener_profile()
            profile['DropInPaths'] = str(listener_path)
            new_arguments = ('/usr/bin/python3','-I',target,*worker_args)
            _, status = profile['ExecStart'].split(' ; ignore_errors=no',1)
            profile['ExecStart'] = ('{ path=/usr/bin/python3 ; argv[]='+' '.join(new_arguments)
                                    +' ; ignore_errors=no'+status)
            system = SimpleNamespace(listener_profile=lambda:dict(profile))
            with self.assertRaises(ValueError):
                listener._observe_root_listener(plan,intent,system)
            argv = listener.PROC_ROOT/str(self.process['pid'])/'cmdline'
            argv.write_bytes(b'\0'.join(os.fsencode(item) for item in new_arguments)+b'\0')
            process,port = listener._observe_root_listener(plan,intent,system)
            self.assertEqual(process,self.process)
            self.assertEqual(port['port'],plan['listenPort'])
            with self.subTest('unexpected effective sandbox value'):
                profile['NoNewPrivileges'] = 'no'
                with self.assertRaises(ValueError):
                    listener._observe_root_listener(plan,intent,system)
            with self.subTest('modified override'):
                edge_path.write_bytes(edge_body+b'\n')
                with self.assertRaises(ValueError):
                    check_runtime()
                edge_path.write_bytes(edge_body)
            with self.subTest('older and unavailable runtimes'):
                for substitute in (https._edge_package_binding(older),{**receipt['successor'],'packageSha256':'6'*64}):
                    self.write_private(receipt_path,encoded({**receipt,'successor':substitute}))
                    with self.assertRaises(ValueError):
                        check_runtime()
            self.write_private(receipt_path,encoded(receipt))
            pending = receipt_path.with_name('.'+receipt_path.name+'.pending')
            self.write_private(pending,encoded(receipt))
            with self.assertRaises(ValueError):
                check_runtime()
            pending.unlink()
            self.assertEqual(check_runtime().launcher,target)
        self.assertEqual({path:path.read_bytes() for path in reviewed},reviewed)

    def test_bundled_layout_preserves_the_old_review_and_renewal_history(self):
        https = recovery_https_install
        self._local_installation_identity()
        original_ssl = https._ssl
        days = '12'

        def short_leaf(*args, **kwargs):
            if args[:2] == ('x509','-req') and '-days' in args:
                i = args.index('-days') + 1
                args = (*args[:i],days,*args[i+1:])
            return original_ssl(*args,**kwargs)

        with mock.patch.object(https,'_ssl',side_effect=short_leaf):
            arguments,_,plan,_,actions = self.paired_fixture(local=True,initial=True)
        self._apply_legacy_attachment(arguments)
        review,original_receipt = self.receipt_review()
        writer = https.EdgeInstall(lambda:None,system=listener._edge_system())
        paired_file = self.recovery/listener.PAIRED_FILE
        paired = paired_file.read_bytes()
        marker_path = https.STATE/https.ATTACHMENT
        marker = marker_path.read_bytes()
        anchor = plan['transport']['origin']['publicEdge']
        directory = https.STATE/https.ATTACHMENTS/plan['operationId']
        packet = decode((directory/'edge.json').read_bytes())
        dropin = self.units/(https.SERVICE+'.d')/https.ATTACH_DROPIN
        approved_dropin = dropin.read_bytes()
        self.assertEqual(decode(marker)['dropinSha256'],digest(approved_dropin))
        self.rotating_local_leaf = True
        days = '20'
        with mock.patch.object(recovery_sessions.RecoverySessions,'check_local_edge_publication'):
            with mock.patch.object(https,'_ssl',side_effect=short_leaf):
                earlier = writer.renew_local()
            self.assertEqual(earlier['phase'],'https-transport-verified')
            generation = https.STATE/'generations'/earlier['operationId']
            operation = https.STATE/'operations'/earlier['operationId']
            leaf = decode((generation/'facts.json').read_bytes())['certificateSha256']
            credential = (generation/https.SELECTED_ATTACH_CREDENTIAL).read_bytes()
            historical = (operation/https.ATTACHED_RENEWAL).read_bytes()
            self.assertNotIn('attachmentSchema',decode(historical)['attachment'])
            layout_path = https.STATE/https.BACKEND_LAYOUT
            new_dropin = https._backend_dropin(https.STATE,https.BUNDLED_ATTACH_SCHEMA,packet)
            layout = {'schema':https.MIGRATED_LAYOUT,'attachmentSha256':digest(marker),
                      'public':{**anchor,'generation':earlier['operationId'],'receiptSha256':earlier['receiptSha256'],
                                'certificateSha256':leaf},'dropinSha256':digest(new_dropin),
                      'credentialSha256':digest(credential)}
            count = actions.count(('restart',https.SERVICE))
            self.assertEqual(writer.migrate_layout()['phase'],'layout-runtime-upgrade-required')
            with writer._package() as (package,_):
                package['maintenanceTemplates'] = {name:b'fixture signed member' for name in https.relay_units.MAINTENANCE_UNITS}
            successor_package = {**package,'binding':{**package['binding'],'packageSha256':'1'*64}}

            def choose_runtime(*, recovery_binding=None):
                if recovery_binding is not None:
                    self.assertEqual(recovery_binding,package['binding'])
                selected = successor_package if recovery_binding is None else package
                return nullcontext((selected,lambda:None))

            with (mock.patch.object(https.EdgeInstall,'_package',side_effect=choose_runtime),
                  mock.patch.object(https,'_retained_runtime',return_value={'fixture':'archived admission'}),
                  mock.patch.object(https,'_retain_runtime') as retain):
                self.assertEqual(writer.migrate_layout()['phase'],'layout-runtime-upgrade-required')
                retain.assert_called_once_with(mock.ANY,package)
            self.assertFalse(layout_path.exists())
            self.assertEqual(dropin.read_bytes(),approved_dropin)
            self.assertEqual(actions.count(('restart',https.SERVICE)),count)
            dropin.write_bytes(approved_dropin+b'# foreign override\n')
            with self.assertRaises(ValueError):
                writer.migrate_layout()
            self.assertEqual(actions.count(('restart',https.SERVICE)),count)
            dropin.write_bytes(approved_dropin)
            self.edge_restart_lost = True
            with self.assertRaisesRegex(OSError,'lost the successful edge restart'):
                writer.migrate_layout()
            self.assertEqual(actions.count(('restart',https.SERVICE)),count+1)
            self.assertFalse(layout_path.exists())
            self.assertEqual(dropin.read_bytes(),new_dropin)
            with self.assertRaises(ValueError):
                listener.read_setup_receipt(self.recovery,review)
            with self.assertRaises(ValueError):
                writer.renew_local()
            candidate = https.STATE/https.LAYOUT_MIGRATION/'candidate.json'
            self.assertTrue(candidate.is_file())
            replace = https._replace_layout_file

            def lost_publication(*args):
                replace(*args)
                if args[1] == layout_path:
                    raise OSError('Fixture lost the layout publication reply')

            with (mock.patch.object(https,'_replace_layout_file',side_effect=lost_publication),
                  self.assertRaisesRegex(OSError,'lost the layout publication reply')):
                writer.migrate_layout()
            self.assertEqual(layout_path.read_bytes(),encoded(layout))
            self.assertTrue(candidate.is_file())
            self.assertEqual(writer.migrate_layout()['phase'],'layout-verified')
            self.assertEqual(writer.migrate_layout()['phase'],'layout-current')
            self.assertFalse(candidate.exists())
            self.assertEqual(actions.count(('restart',https.SERVICE)),count+1)
            self.write_private(layout_path,encoded({**layout,'attachmentSha256':'0'*64}))
            with self.assertRaises(ValueError):
                listener.read_setup_receipt(self.recovery,review)
            self.write_private(layout_path,encoded(layout))
            self.assertEqual(listener.read_setup_receipt(self.recovery,review),original_receipt)
            dropin.write_bytes(approved_dropin)
            with self.assertRaises(ValueError):
                listener.read_setup_receipt(self.recovery,review)
            dropin.write_bytes(new_dropin)
            rotated = writer.renew_private()
            self.assertEqual(rotated['phase'],'private-renewal-verified')
            later = writer.renew_local()
            self.assertEqual(later['phase'],'https-transport-verified')
            self.assertEqual(listener.read_setup_receipt(self.recovery,review),original_receipt)
            selected = https.STATE/'active'/https.BACKEND_SELECTOR/https.BACKEND_FILES[0]
            self.assertEqual(decode(selected.read_bytes())['generationId'],rotated['generationId'])
        self.assertEqual((operation/https.ATTACHED_RENEWAL).read_bytes(),historical)
        self.assertEqual((generation/https.SELECTED_ATTACH_CREDENTIAL).read_bytes(),credential)
        self.assertEqual(marker_path.read_bytes(),marker)
        self.assertEqual(paired_file.read_bytes(),paired)

    def test_bundled_layout_restores_the_paired_edge_after_owner_refusal(self):
        https = recovery_https_install
        self._local_installation_identity()
        arguments,_,_,_,actions = self.paired_fixture(local=True,initial=True)
        self._apply_legacy_attachment(arguments)
        review,receipt = self.receipt_review()
        writer = https.EdgeInstall(lambda:None,system=listener._edge_system())
        with writer._package() as (package,_):
            package['maintenanceTemplates'] = {name:b'fixture signed member' for name in https.relay_units.MAINTENANCE_UNITS}
        marker = (https.STATE/https.ATTACHMENT).read_bytes()
        dropin = self.units/(https.SERVICE+'.d')/https.ATTACH_DROPIN
        original_dropin = dropin.read_bytes()
        prove_owner = https.EdgeAttachment.prove_owner
        self.rotating_local_leaf = True

        def refuse(attachment):
            if attachment.layout == https.BUNDLED_ATTACH_SCHEMA:
                raise ValueError('Fixture owner declined candidate layout')
            prove_owner(attachment)

        with mock.patch.object(recovery_sessions.RecoverySessions,'check_local_edge_publication'):
            with mock.patch.object(https.EdgeAttachment,'prove_owner',autospec=True,side_effect=refuse):
                self.assertEqual(writer.migrate_layout()['phase'],'layout-rolled-back')
            self.assertEqual(listener.read_setup_receipt(self.recovery,review),receipt)
            self.assertEqual(dropin.read_bytes(),original_dropin)
            self.assertEqual((https.STATE/https.ATTACHMENT).read_bytes(),marker)
            self.assertFalse((https.STATE/https.BACKEND_LAYOUT).exists())
            self.assertFalse((https.STATE/https.LAYOUT_MIGRATION/'candidate.json').exists())
            self.assertEqual(writer.migrate_layout()['phase'],'layout-verified')
            self.assertEqual(listener.read_setup_receipt(self.recovery,review),receipt)
        self.assertEqual(actions.count(('restart',https.SERVICE)),3)

    def test_private_renewal_resumes_edge_restart_and_carries_pair_into_public_renewal(self):
        https = recovery_https_install
        identity = self._local_installation_identity()
        arguments, _, plan, _, actions = self.paired_fixture(local=True,initial=True)
        self.assertEqual(self.actor.apply_builtin(*arguments)['phase'],'listener-verified')
        review, receipt = self.receipt_review()
        original = (https.STATE/https.ATTACHMENT).read_bytes()
        first = (https.STATE/'active'/https.BACKEND_SELECTOR).resolve()
        self.rotating_local_leaf = True
        self.edge_restart_lost = True
        writer = https.EdgeInstall(lambda:None,system=listener._edge_system())
        binding = '.'.join((identity,plan['markerSha256'],decode(original)['pairSha256']))

        def owner(origin,supplied,peer):
            self.assertEqual((origin,supplied,peer.pair_sha256),
                             (https.LOCAL_ORIGIN,binding,decode(original)['pairSha256']))

        with (mock.patch.object(https,'RENEWAL_WINDOW_SECONDS',500*https.SECONDS_PER_DAY),
              mock.patch.object(https,'_local_installation',side_effect=AssertionError('Docker custody reread')),
              mock.patch.object(recovery_sessions.RecoverySessions,'check_local_edge_publication',side_effect=owner) as authorized):
            with self.assertRaisesRegex(OSError,'lost the successful edge restart'):
                writer.renew_private()
            candidate = https.STATE/https.PRIVATE_RENEWAL/'candidate.json'
            self.assertTrue(candidate.exists())
            chosen = https.STATE/'active'/https.BACKEND_SELECTOR
            self.assertNotEqual(chosen.resolve(),first)
            result = writer.renew_private()
            self.assertEqual(result['phase'],'private-renewal-verified')
            self.assertFalse(candidate.exists())
            after = decode((chosen/https.BACKEND_FILES[0]).read_bytes())
            self.assertEqual(after['generationId'],result['generationId'])
            self.assertEqual(listener.read_setup_receipt(self.recovery,review),receipt)
            self.assertEqual(actions.count(('restart',https.SERVICE)),2)
            public = writer.renew_local()
            self.assertEqual(public['phase'],'https-transport-verified')
            carried = decode((chosen/https.BACKEND_FILES[0]).read_bytes())
            self.assertEqual(after['generationId'],carried['generationId'])
            self.assertNotEqual(after['publicLeafSha256'],carried['publicLeafSha256'])
            self.assertEqual(listener.read_setup_receipt(self.recovery,review),receipt)
            with mock.patch.object(https,'boot_identity',return_value='b'*64):
                self.assertEqual(listener.read_setup_receipt(self.recovery,review),receipt)
            self.assertGreater(authorized.call_count,0)
        self.assertEqual(writer.renew_private()['phase'],'private-renewal-not-due')
        self.assertEqual((https.STATE/https.ATTACHMENT).read_bytes(),original)

    def test_private_renewal_restores_verified_previous_edge_when_new_owner_proof_fails(self):
        https = recovery_https_install
        identity = self._local_installation_identity()
        arguments, _, plan, _, actions = self.paired_fixture(local=True,initial=True)
        self.assertEqual(self.actor.apply_builtin(*arguments)['phase'],'listener-verified')
        review, receipt = self.receipt_review()
        marker = (https.STATE/https.ATTACHMENT).read_bytes()
        selected = https.STATE/'active'/https.BACKEND_SELECTOR
        first = selected.resolve()
        self.rotating_local_leaf = True
        writer = https.EdgeInstall(lambda:None,system=listener._edge_system())
        prove = https.EdgeAttachment.prove_owner

        def failed_successor(attachment):
            if attachment.effective != attachment.packet:
                raise ValueError('Fixture private owner proof refused')
            return prove(attachment)

        def owner(origin,supplied,peer):
            self.assertEqual((origin,supplied),(
                https.LOCAL_ORIGIN,'.'.join((identity,plan['markerSha256'],peer.pair_sha256))))

        with (mock.patch.object(https,'RENEWAL_WINDOW_SECONDS',500*https.SECONDS_PER_DAY),
              mock.patch.object(https.EdgeAttachment,'prove_owner',autospec=True,side_effect=failed_successor),
              mock.patch.object(recovery_sessions.RecoverySessions,'check_local_edge_publication',side_effect=owner)):
            self.assertEqual(writer.renew_private(),{'phase':'private-renewal-rolled-back'})
        self.assertEqual(selected.resolve(),first)
        self.assertEqual((https.STATE/https.ATTACHMENT).read_bytes(),marker)
        self.assertFalse((https.STATE/https.PRIVATE_RENEWAL/'active').exists())
        self.assertFalse((https.STATE/https.PRIVATE_RENEWAL/'candidate.json').exists())
        self.assertEqual(actions.count(('restart',https.SERVICE)),3)
        with mock.patch.object(recovery_sessions.RecoverySessions,'check_local_edge_publication',side_effect=owner):
            self.assertEqual(listener.read_setup_receipt(self.recovery,review),receipt)
            with closing(http.client.HTTPSConnection('localhost',9443,context=self.public_edge_fixture.context,timeout=3)) as client:
                client.request('GET',recovery_gateway.BASE+'/')
                with client.getresponse() as reply:
                    self.assertEqual(reply.status,200)

    def test_maintenance_scheduling_requires_the_live_published_owner(self):
        from orbis_sentinel import recovery_tailscale_boot

        https = recovery_https_install
        identity = self._local_installation_identity()
        arguments,_,plan,_,_ = self.paired_fixture(local=True,initial=True)
        self.assertEqual(self.actor.apply_builtin(*arguments)['phase'],'listener-verified')
        writer = https.EdgeInstall(lambda:None,system=listener._edge_system())
        with writer._package() as (package,_):
            package['maintenanceTemplates'] = {name:b'fixture signed member' for name in https.relay_units.MAINTENANCE_UNITS}
        marker = (https.STATE/https.ATTACHMENT).read_bytes()
        with mock.patch.object(recovery_tailscale_boot.RelayBoot,'schedule_maintenance',autospec=True) as schedule:
            with self.assertRaises(ValueError):
                writer.schedule_maintenance()
            schedule.assert_not_called()

            def owner(origin,supplied,peer):
                self.assertEqual((origin,supplied),(
                    https.LOCAL_ORIGIN,'.'.join((identity,plan['markerSha256'],peer.pair_sha256))))

            def observed(installer,received,verify):
                self.assertEqual(installer.state,https.STATE)
                self.assertEqual(received,package)
                verify()

            schedule.side_effect = observed
            with mock.patch.object(recovery_sessions.RecoverySessions,'check_local_edge_publication',side_effect=owner):
                self.assertEqual(writer.schedule_maintenance(),{'phase':'maintenance-scheduled'})
            schedule.assert_called_once()
        self.assertEqual((https.STATE/https.ATTACHMENT).read_bytes(),marker)

    def test_retained_tailnet_origin_attaches_with_both_tls_legs_and_no_dns(self):
        arguments, _, plan, _, actions = self.paired_fixture(tailnet=True, initial=True)
        self.assertEqual(plan['transport']['origin']['ingressMode'], recovery_https_edge.TAILSCALE_INGRESS)
        self.assertEqual(plan['scope']['origin'], 'https://recovery.example.ts.net:9443')
        ingress = self.origin_dir / 'ingress-receipt.json'
        original = ingress.read_bytes()
        self.write_private(ingress, encoded({**decode(original), 'evidence': {'tls': 'retained-loopback.v4'}}))
        with self.assertRaises(ValueError):
            self.actor.apply_builtin(*arguments)
        self.assertFalse(self.marker.exists())
        self.assertEqual(actions, [])
        self.write_private(ingress, original)

        resolver = socket.getaddrinfo

        def numeric_only(host, *args, **kwargs):
            self.assertIn(host, ('127.0.0.1', '127.0.0.2'))
            return resolver(host, *args, **kwargs)

        with mock.patch.object(socket, 'getaddrinfo', side_effect=numeric_only):
            https = recovery_https_install
            write = https._exact_component
            def lose_selector_write(directory,name,body):
                write(directory,name,body)
                if name == https.BACKEND_FILES[0]:
                    raise OSError('Fixture lost the selected envelope staging reply')
            with (mock.patch.object(https,'_exact_component',side_effect=lose_selector_write),
                  self.assertRaisesRegex(OSError,'lost the selected envelope')):
                self.actor.apply_builtin(*arguments)
            dropin = self.units/(https.SERVICE+'.d')/https.ATTACH_DROPIN
            self.assertFalse(dropin.exists())
            retained = https.STATE/https.ATTACHMENTS/plan['operationId']/'edge.json'
            envelope = retained.read_bytes()
            envelope_path = https.STATE/'active'/https.BACKEND_BUNDLES/digest(envelope)/https.BACKEND_FILES[0]
            staged = envelope_path.stat()
            result = self.actor.apply_builtin(*arguments)
            self.assertEqual(result['phase'], 'listener-verified')
            self.assertEqual(envelope_path.stat().st_ino,staged.st_ino)
            self.assertEqual(self.actor.apply_builtin(*arguments), result)
            review, receipt = self.receipt_review()
            self.assertEqual(listener.read_setup_receipt(self.recovery, review), receipt)
        paired = decode((self.recovery/listener.PAIRED_FILE).read_bytes())
        self.assertEqual(paired['edge']['socket']['address'], '127.0.0.2')
        self.assertEqual(paired['listenerSocket']['address'], '127.0.0.1')
        https = recovery_https_install
        retained = https.STATE/https.ATTACHMENTS/plan['operationId']/'edge.json'
        selected = https.STATE/'active'/https.BACKEND_SELECTOR/https.BACKEND_FILES[0]
        envelope = retained.read_bytes()
        self.assertEqual(selected.read_bytes(),envelope)
        attachment = decode((https.STATE/https.ATTACHMENT).read_bytes())
        self.assertEqual(attachment['schema'],https.BUNDLED_ATTACH_SCHEMA)
        dropin = self.units/(https.SERVICE+'.d')/https.ATTACH_DROPIN
        for name in https.BACKEND_FILES:
            self.assertIn(str(selected.parent/name),dropin.read_text())
        self.write_private(selected,encoded({**decode(envelope),'publicLeafSha256':'0'*64}))
        with self.assertRaises(ValueError):
            listener.read_setup_receipt(self.recovery,review)
        with (recovery_config.RecoveryConfig(self.config) as config,
              self.assertRaises(ValueError),
              listener._probe_edge(config,self.marker.read_bytes())):
            self.fail('A crossed deployment packet must not produce a held edge')
        self.write_private(selected,envelope)
        self.assertEqual(listener.read_setup_receipt(self.recovery,review),receipt)
        ca = selected.parent/https.BACKEND_FILES[1]
        original_ca = ca.read_bytes()
        self.write_private(ca,b'crossed backend CA fixture')
        with self.assertRaises(ValueError):
            listener.read_setup_receipt(self.recovery,review)
        self.write_private(ca,original_ca)
        self.assertEqual(listener.read_setup_receipt(self.recovery,review),receipt)

    def test_builtin_terminal_uses_both_tls_legs_and_same_owner_before_fence_retires(self):
        arguments,journal,plan,boot,actions = self.paired_fixture()
        def interrupt(phase):
            self.fail_phase = phase
            with self.assertRaisesRegex(OSError,'durable reply'):
                self.actor.apply_builtin(*arguments)
            self.assertEqual(decode((journal/'intent.json').read_bytes())['phase'],phase)
            self.assertIsNotNone(self.provision.guard.read())

        for phase in ('configured','starting'):
            interrupt(phase)
        self.start_lost = True
        with self.assertRaisesRegex(OSError,'lost the successful'):
            self.actor.apply_builtin(*arguments)
        self.assertTrue(self.started)
        self.assertFalse((self.recovery/listener.PAIRED_FILE).exists())
        self.assertIsNotNone(self.provision.guard.read())
        for phase in ('running','attaching'):
            interrupt(phase)
        self.crossed_edge_base = True
        with self.assertRaisesRegex(ValueError,'edge base bytes changed'):
            self.actor.apply_builtin(*arguments)
        self.crossed_edge_base = False
        self.foreign_edge_dropin = True
        with self.assertRaises(ValueError):
            self.actor.apply_builtin(*arguments)
        self.foreign_edge_dropin = False
        self.assertEqual(actions,[])
        self.edge_restart_lost = True
        with self.assertRaisesRegex(OSError,'successful edge restart'):
            self.actor.apply_builtin(*arguments)
        for phase in ('attached','paired','complete'):
            interrupt(phase)
        paired = decode((self.recovery/listener.PAIRED_FILE).read_bytes())
        self.assertEqual(paired['attempt'],1)
        self.assertIn('start_time=[n/a]',self.paired_listener_profile()['ExecStart'])
        self.assertNotEqual(paired['recovery']['process']['invocationId'],paired['edge']['invocationId'])
        self.assertEqual(actions,[('daemon-reload',),('restart',recovery_https_install.SERVICE)])
        review, expected = self.receipt_review()
        with self.assertRaises(ValueError):
            listener.read_setup_receipt(self.recovery,review)
        finish = self.provision.guard.finish
        attempt_path = journal/'proof-1'/'proof.json'
        attempt_body = attempt_path.read_bytes()

        def change_before_retirement(*args,**options):
            attempt_path.write_bytes(attempt_body+b' ')
            return finish(*args,**options)

        with mock.patch.object(self.provision.guard,'finish',side_effect=change_before_retirement):
            with self.assertRaises(ValueError):
                self.actor.apply_builtin(*arguments)
        self.assertIsNotNone(self.provision.guard.read())
        attempt_path.write_bytes(attempt_body)
        result = self.actor.apply_builtin(*arguments)
        self.assertIsNone(self.provision.guard.read())
        self.assertEqual(listener.read_setup_receipt(self.recovery,review),expected)
        self.assertEqual(self.actor.apply_builtin(*arguments),result)
        show = self.paired_listener_profile
        for key, item in (('ControlPID','66'), ('InvocationID','f'*32),
                          ('ExecStart',show()['ExecStart'].replace('pid=0',f"pid={self.process['pid']}")),
                          ('ExecStart',show()['ExecStart'].replace('stop_time=[n/a]','stop_time=[yesterday]'))):
            with self.subTest(property=key), mock.patch.object(
                    self,'paired_listener_profile',side_effect=lambda: {**show(),key:item}):
                with self.assertRaises(ValueError):
                    listener.read_setup_receipt(self.recovery,review)
        with recovery_config.RecoveryConfig(self.config) as config,listener.setup_profile(config,self.config) as setup:
            self.assertEqual(listener.read_setup_receipt(self.recovery,review,marker_sha=setup.sha256,setup=setup),expected)
            boot.return_value = 'd'*64
            with self.assertRaises(ValueError):
                listener.read_setup_receipt(self.recovery,review,marker_sha=setup.sha256,setup=setup)
            with self.assertRaises(ValueError):
                listener.read_setup_receipt(self.recovery,review)
        boot.return_value = 'a'*64
        before_host = (self.host/bootstrap_host_transition.CONFIG).read_bytes()
        generation = recovery_backend_tls.LISTENER_ROOT
        saved_marker = self.marker.with_name('retained-setup-marker')
        saved_generation = generation.with_name('retained-listener-generations')
        # Keep the tested process unchanged while withdrawing the Root-side
        # source files. The owner's separate runtime check would also refuse.
        with (mock.patch.object(self.owner_setup,'_check'),
              mock.patch.object(self.owner_setup.backend,'verify')):
            try:
                with self.assertRaises(FileNotFoundError), self.observed_host_transition(review) as recheck:
                    self.marker.rename(saved_marker)
                    generation.rename(saved_generation)
                    recheck()
                self.assertTrue(self.listener_thread.is_alive())
                self.assertEqual(review['recovery']['process'],self.process)
                with self.assertRaises(FileNotFoundError), self.observed_host_transition(review):
                    self.fail('Missing paired setup entered the Host writer')
            finally:
                if saved_generation.exists():
                    saved_generation.rename(generation)
                if saved_marker.exists():
                    saved_marker.rename(self.marker)
                self.stop_owner()
        self.assertEqual((self.host/bootstrap_host_transition.CONFIG).read_bytes(),before_host)

    def test_paired_receipt_allows_only_the_restricted_recovery_self_bind(self):
        arguments, _journal, _plan, _boot, _actions = self.paired_fixture()
        self.actor.apply_builtin(*arguments)
        review, expected_receipt = self.receipt_review()
        role = {'path': str(self.recovery), 'filesystem': 'ext4', 'uuid': '1' * 32, 'handle': '2' * 16,
                'owner': [os.getuid(), os.getgid(), self.recovery.stat().st_mode],
                'filesystemPath': str(self.recovery), 'mountPoint': '/', 'mountRoot': '/'}
        projected = {**role, 'mountPoint': role['path'], 'mountRoot': role['filesystemPath']}

        def verify(role_name, directory, expected, *, recovery=False):
            self.assertEqual(expected, ROLE)
            directory.verify()
            return VERIFY_STORAGE_ROLE(role_name, directory, role, recovery=recovery)

        with (recovery_config.RecoveryConfig(self.config) as config,
              listener.setup_profile(config, self.config) as setup,
              mock.patch.object(listener.storage, 'observe', return_value=projected) as observation,
              mock.patch.object(listener.storage, 'in_recovery_unit', return_value=True) as service,
              mock.patch.object(listener.storage, 'verify_role', side_effect=verify)):
            # The outside reader cannot adopt even the same-directory projection.
            with self.assertRaises(listener.storage.CredentialStorageError):
                listener.read_setup_receipt(self.recovery, review)
            self.assertEqual(listener.read_setup_receipt(
                self.recovery, review, marker_sha=setup.sha256, setup=setup), expected_receipt)
            service.return_value = False
            with self.assertRaises(listener.storage.CredentialStorageError):
                listener.read_setup_receipt(self.recovery, review, marker_sha=setup.sha256, setup=setup)
            service.return_value = True
            for field, value in (('uuid', '3' * 32), ('handle', '4' * 16), ('mountRoot', '/another-directory')):
                observation.return_value = {**projected, field: value}
                with self.subTest(field=field), self.assertRaises(listener.storage.CredentialStorageError):
                    listener.read_setup_receipt(self.recovery, review, marker_sha=setup.sha256, setup=setup)

    def test_exact_preterminal_rollback_restores_cookie_free_503_and_keeps_hold(self):
        arguments,journal,_plan,_boot,actions = self.paired_fixture()
        with mock.patch.object(listener,'_https_process',side_effect=OSError('fixture interrupted probe')):
            with self.assertRaisesRegex(OSError,'interrupted probe'):
                self.actor.apply_builtin(*arguments)
        with self.assertRaises(ValueError):
            self.actor.apply_builtin(*arguments)
        self.assertEqual(sorted(path.name for path in journal.glob('proof-*')),['proof-1'])
        self.assertTrue((journal/'proof-1'/'arm.json').exists())
        intent = decode((journal/'intent.json').read_bytes())
        self.assertEqual(intent['phase'],'attached')
        dropin = self.units/(recovery_https_install.SERVICE+'.d')/recovery_https_install.ATTACH_DROPIN
        settings = dropin.read_text().splitlines()
        self.assertEqual(settings[0],'[Service]')
        self.assertEqual([row.split('=',1)[0] for row in settings[1:]],['LoadCredential']*4)
        self.assertFalse((self.recovery/listener.PAIRED_FILE).exists())
        approval = {'schema':'orbis.sentinel-recovery-attachment-rollback-approval.v1','approvalId':'7'*64,
                    **{key:intent[key] for key in ('operationId','reviewSha256','pairSha256')},
                    'edgeSha256':intent['attachment']['edgeSha256']}
        self.write_private(journal/'rollback-approval.json',encoded(approval))
        write = listener._new_file
        def lose_reply(path,body,mode):
            write(path,body,mode)
            if path.name == 'rollback-intent.json':
                raise OSError('Fixture lost the durable rollback intent reply')
        with mock.patch.object(listener,'_new_file',side_effect=lose_reply):
            with self.assertRaisesRegex(OSError,'rollback intent reply'):
                self.actor.apply_builtin(*arguments)
        crossed = {**intent['edge'],'pid':799}
        with mock.patch.object(recovery_https_install.EdgeAttachment,'observe',return_value=crossed):
            with self.assertRaises(ValueError):
                self.actor.apply_builtin(*arguments)
        self.assertTrue(dropin.exists())
        original_command = recovery_https_install._command
        def lose_reload(program,*call,**options):
            if (program,*call) == (recovery_https_install.SYSTEMCTL,'daemon-reload'):
                raise OSError('Fixture lost control after removing the owned drop-in')
            return original_command(program,*call,**options)
        with mock.patch.object(recovery_https_install,'_command',side_effect=lose_reload):
            with self.assertRaisesRegex(OSError,'after removing'):
                self.actor.apply_builtin(*arguments)
        self.assertFalse(dropin.exists())
        baseline_actions = list(actions)
        self.crossed_edge_base = True
        with self.assertRaisesRegex(ValueError,'edge base bytes changed'):
            self.actor.apply_builtin(*arguments)
        self.crossed_edge_base = False
        self.foreign_edge_dropin = True
        with self.assertRaises(ValueError):
            self.actor.apply_builtin(*arguments)
        self.foreign_edge_dropin = False
        self.assertEqual(actions,baseline_actions)
        result = self.actor.apply_builtin(*arguments)
        self.assertEqual(result['phase'],'listener-edge-rolled-back')
        self.assertFalse(dropin.exists())
        self.assertTrue((journal/'rolled-back.json').exists())
        self.assertEqual(decode((journal/'rolled-back.json').read_bytes())['restoredEdge'],[713,'d'*32,130])
        self.assertIsNotNone(self.provision.guard.read())
        self.assertEqual(self.actor.apply_builtin(*arguments),result)
        self.assertEqual(actions.count(('restart',recovery_https_install.SERVICE)),2)

    def test_reported_active_waits_for_exact_tls_before_proc_and_credential_proof(self):
        arguments,journal,_plan,_boot,actions = self.paired_fixture()
        for fault,error in (('expired',ValueError),('timeout',TimeoutError),('wrong-leaf',ValueError),
                            ('crossed-invocation',ValueError),('missing-credentials',FileNotFoundError)):
            with self.subTest(fault=fault):
                self.edge_start_fault = fault
                with self.assertRaises(error):
                    self.actor.apply_builtin(*arguments)
                self.assertEqual(decode((journal/'intent.json').read_bytes())['phase'],'attaching')
                self.assertFalse((self.recovery/listener.PAIRED_FILE).exists())
                self.assertFalse((journal/'proof-1').exists())
                self.assertIsNotNone(self.provision.guard.read())
                self.edge_state['worker'] = self.expected_attached_edge
                self.edge_state['ready'] = False
        self.edge_start_fault = None
        self.assertEqual(self.actor.apply_builtin(*arguments)['phase'],'listener-verified')
        self.assertIsNone(self.provision.guard.read())
        self.assertEqual(actions.count(('restart',recovery_https_install.SERVICE)),1)

    def test_interrupted_observation_retries_after_expiry_without_replacing_attempt(self):
        arguments,journal,_plan,_boot,actions = self.paired_fixture()
        with mock.patch.object(listener,'_https_process',side_effect=OSError('fixture interrupted probe')):
            with self.assertRaisesRegex(OSError,'interrupted probe'):
                self.actor.apply_builtin(*arguments)
        first_arm = (journal/'proof-1'/'arm.json').read_bytes()
        with self.assertRaises(ValueError):
            self.actor.apply_builtin(*arguments)
        self.assertFalse((journal/'proof-2').exists())
        pause = listener.PROBE_TTL+4
        clock = self.owner_setup._clock
        self.owner_setup._clock = lambda: clock()+pause
        real_ns = time.monotonic_ns
        with mock.patch.object(listener.time,'monotonic_ns',side_effect=lambda:real_ns()+pause*1_000_000_000):
            result = self.actor.apply_builtin(*arguments)
            self.assertEqual(result['phase'],'listener-verified')
            self.assertEqual(decode((self.recovery/listener.PAIRED_FILE).read_bytes())['attempt'],2)
        self.assertEqual((journal/'proof-1'/'arm.json').read_bytes(),first_arm)
        self.assertFalse((journal/'proof-1'/'proof.json').exists())
        self.assertEqual(actions.count(('restart',recovery_https_install.SERVICE)),1)

    def test_failed_proxy_inspect_or_responder_list_cannot_verify_stop(self):
        docker = self.provision.docker
        self.assertEqual(listener._proxy_stopped(docker, self.provision.plan['scope']), self.proxy['Id'])
        for command in ('inspect-proxy', 'ps-responder'):
            with self.subTest(command=command):
                docker.exit_codes[command] = 1
                try:
                    with self.assertRaises(ValueError):
                        listener._proxy_stopped(docker, self.provision.plan['scope'])
                finally:
                    del docker.exit_codes[command]

    def test_review_refuses_crossed_worker_receipt_and_live_stock_ingress(self):
        params = self.prepare_source()
        with self.assertRaises(ValueError):
            self.actor.review(params[0], params[1], '0' * 64, params[3])
        self.proxy['State']['Running'] = True
        with self.assertRaises(ValueError):
            self.actor.review(*params)
        self.proxy['State']['Running'] = False
        self.responder = True
        with self.assertRaises(ValueError):
            self.actor.review(*params)
        self.assertFalse(self.recovery.exists())
        self.assertEqual(self.systemd_commands, [])

    def test_crossed_approval_has_no_effect(self):
        params = self.prepare_approval()
        with self.assertRaises(ValueError):
            self.actor.apply(*params[:-1], 'a' * 64)
        self.assertIsNone(self.provision.guard.read())
        self.assertFalse(self.recovery.exists())

    def test_exact_lost_systemd_start_reuses_same_owner(self):
        self.start_lost = True
        params = self.prepare_approval()
        with self.assertRaises(OSError):
            self.actor.apply(*params)
        self.assertIsNotNone(self.provision.guard.read())
        self.assertTrue(self.started)
        self.assertEqual(self.actor.apply(*params)['phase'], 'listener-verified')
        self.assertEqual(self.systemd_commands.count('start'), 1)

    def test_exact_interrupted_profile_write_can_reconcile_without_adopting_foreign_bytes(self):
        params = self.prepare_approval()
        original = listener._new_file
        interrupted = False

        def fail_environment(path, body, mode):
            nonlocal interrupted
            if path == self.environment and not interrupted:
                interrupted = True
                self.write_private(path.with_name('.recovery.env.pending'), body)
                raise OSError('Fixture power loss after exact environment stage')
            original(path, body, mode)

        with mock.patch.object(listener, '_new_file', side_effect=fail_environment), self.assertRaises(OSError):
            self.actor.apply(*params)
        pending = self.environment.with_name('.recovery.env.pending')
        target = pending.read_bytes()
        pending.write_bytes(target + b' ')
        with self.assertRaises(ValueError):
            self.actor.apply(*params)
        self.assertEqual(pending.read_bytes(), target + b' ')
        self.assertIsNotNone(self.provision.guard.read())
        self.assertEqual(self.systemd_commands, [])
        pending.write_bytes(target)
        self.assertEqual(self.actor.apply(*params)['phase'], 'listener-verified')
        self.assertEqual(self.systemd_commands, ['daemon-reload', 'start', 'enable'])

    def test_effective_unit_override_cannot_start_after_owned_config(self):
        params = self.prepare_approval()
        active = self.product._systemd
        self.product._systemd = lambda *args, **kwargs: {
            **active(*args, **kwargs), 'DropInPaths': '/unknown/extra.conf'}
        with self.assertRaises(ValueError):
            self.actor.apply(*params)
        self.assertEqual(self.systemd_commands, ['daemon-reload'])
        self.assertIsNotNone(self.provision.guard.read())
        self.assertFalse((self.recovery / 'recovery.sqlite3').exists())

    def test_unavailable_tls_keeps_owned_hold_without_disabling_same_listener(self):
        self.start(mock.patch.object(listener, 'PROBE_TTL', 0.2))
        self.disable_probe = True
        params = self.prepare_approval()
        with self.assertRaises(ssl.SSLError):
            self.actor.apply(*params)
        self.assertIsNotNone(self.provision.guard.read())
        self.assertFalse((self.recovery / listener.RECEIPT_FILE).exists())
        self.assertFalse(self.enabled)
        self.disable_probe = False
        threading.Event().wait(0.25)
        self.assertEqual(self.actor.apply(*params)['phase'], 'listener-verified')
        self.assertEqual(self.systemd_commands.count('start'), 1)

    def test_terminal_reply_loss_requires_exact_invocation_and_approval(self):
        self.fail_phase = 'complete'
        params = self.prepare_approval()
        with self.assertRaises(OSError):
            self.actor.apply(*params)
        self.assertIsNotNone(self.provision.guard.read())
        self.assertTrue(self.enabled)
        review, receipt = self.receipt_review()
        self.assertEqual(listener.read_setup_receipt(self.recovery, review), receipt)
        self.process['startTicks'] += 1
        with self.assertRaises(ValueError):
            self.actor.apply(*params)
        self.assertIsNotNone(self.provision.guard.read())
        self.process['startTicks'] -= 1
        self.assertEqual(self.actor.apply(*params)['phase'], 'listener-verified')
        self.assertIsNone(self.provision.guard.read())
        self.assertEqual(self.systemd_commands, ['daemon-reload', 'start', 'enable'])
        crossed = {**review, 'publisher': {**review['publisher'], 'receiptSha256': '0' * 64}}
        with self.assertRaises(ValueError):
            listener.read_setup_receipt(self.recovery, crossed)

    def test_trusted_tls_refuses_wrong_name_redirect_and_wrong_asset(self):
        self.start_tls()
        params = self.prepare_approval()
        self.actor.apply(*params)
        with self.assertRaises(ssl.SSLCertVerificationError):
            listener.signed_out_https(self.origin.replace('localhost', '127.0.0.1'), ASSETS, context=self.trusted_context)
        with self.assertRaises(ssl.SSLCertVerificationError):
            listener.signed_out_https(self.origin, ASSETS)
        self.alter_response = lambda path, status, headers, body: (302, [*headers, ('Location', self.origin)], body)
        with self.assertRaises(ValueError):
            self.tls_proof(None)
        self.alter_response = lambda path, status, headers, body: (status, headers,
            b'x' * len(body) if path.endswith('recovery.js') else body)
        with self.assertRaises(ValueError):
            self.tls_proof(None)

    def test_signed_out_proxy_replaying_old_cookie_cannot_finish_root_proof(self):
        self.start_tls()
        params = self.prepare_approval()
        self.alter_response = lambda path, status, headers, body: (status, [
            (key, value.replace(listener._binding_cookie(headers), 'A' * 43))
            if key.lower() == 'set-cookie' and value.startswith('__Host-orbis-sentinel-binding=') else (key, value)
            for key, value in headers], body)
        with self.assertRaises(bootstrap_control.RootBootstrapControlError):
            self.actor.apply(*params)
        self.assertIsNotNone(self.provision.guard.read())
        self.assertFalse((self.recovery / listener.RECEIPT_FILE).exists())

    def test_missing_terminal_or_crossed_receipt_refuses_C1_reader(self):
        params = self.prepare_approval()
        self.actor.apply(*params)
        review, receipt = self.receipt_review()
        path = self.journal / 'intent.json'
        original = path.read_bytes()
        value = decode(original)
        path.write_bytes(encoded({**value, 'phase': 'qualified'}))
        with self.assertRaises(ValueError):
            listener.read_setup_receipt(self.recovery, review)
        path.write_bytes(original)
        self.assertEqual(listener.read_setup_receipt(self.recovery, review), receipt)
        with self.assertRaises(ValueError):
            listener.read_setup_receipt(self.recovery, review, marker_sha='0' * 64)


class ListenerDispatchTests(unittest.TestCase):
    def test_only_explicit_fixed_operation_and_bounded_port_can_dispatch(self):
        args = ('--review-recovery-listener', '0' * 64, '--publisher-receipt-sha256', 'a' * 64,
                '--listener-worker-receipt-sha256', 'b' * 64, '--listener-loopback-port', '4443')
        with mock.patch.object(runtime, '_run_listener_install', return_value=0) as dispatch:
            self.assertEqual(runtime.main(args), 0)
            dispatch.assert_called_once_with('review', '0' * 64, 'a' * 64, 'b' * 64, 4443, None, None)
        for invalid in (args[:-1] + ('443',), args + ('--disk-path', '/'), args + ('--listener-review-sha256', 'd' * 64),
                        ('--listener-https-probe', '--listener-loopback-port', '4443')):
            with self.subTest(invalid=invalid), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                runtime.main(invalid)

    def test_backend_dispatch_requires_exact_origin_and_cannot_use_ordinary_apply(self):
        base = ('--prepare-recovery-listener-backend','0'*64,'--publisher-receipt-sha256','a'*64,
                '--listener-worker-receipt-sha256','b'*64,'--listener-loopback-port','4443',
                '--listener-review-sha256','c'*64,'--listener-approval-sha256','d'*64)
        origin = ('--listener-origin-operation','e'*64,'--listener-origin-receipt-sha256','f'*64)
        with mock.patch.object(runtime,'_run_listener_install',return_value=0) as fixed:
            self.assertEqual(runtime.main(base+origin),0)
            fixed.assert_called_once_with('prepare-backend','0'*64,'a'*64,'b'*64,4443,'c'*64,'d'*64,builtin=('e'*64,'f'*64))
        for args in (base,base+origin[:2],('--apply-recovery-listener',*base[1:],*origin),
                     ('--recovery-https-edge',*origin),('--listener-https-probe',*origin)):
            with self.subTest(args=args),redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
                runtime.main(args)

    def test_internal_https_probe_has_no_user_supplied_target(self):
        with mock.patch.object(listener, 'https_child', return_value={'known': 'fixture'}) as child, redirect_stdout(io.StringIO()):
            self.assertEqual(runtime.main(('--listener-https-probe',)), 0)
            child.assert_called_once_with()


if __name__ == '__main__':
    unittest.main()
