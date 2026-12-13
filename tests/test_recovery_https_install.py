"""Exact retained HTTPS certificate preparation, selection and rotation."""

from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
from dataclasses import asdict
import fcntl
import importlib.util
import io
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from orbis_sentinel import recovery_https_edge as edge, recovery_https_install as install, recovery_listener_install as listener, recovery_sessions, recovery_tailscale, recovery_tailscale_units, runtime
from orbis_sentinel.bootstrap_source import PrivateDirectory, decode, digest, encoded


SOURCE = Path(__file__).resolve().parents[1]
INSTALL = 'a' * 64
ROTATE = 'b' * 64
OTHER = 'c' * 64
HOSTNAME = 'independent.test'


class EdgeEffectiveProfileTests(unittest.TestCase):
    launcher = '/opt/orbis-sentinel/current/bin/orbis-sentinel'
    launch = f'/usr/bin/python3 -I {launcher} --recovery-https-edge'
    literal = '/usr/bin/python3 -I ${ORBIS_SENTINEL_EDGE_RUNTIME} --recovery-https-edge'
    recorded = ' ; start_time=[Sat 2026-11-21 01:02:03 UTC] ; stop_time=[n/a] ; pid=901 ; code=(null) ; status=0/0'
    cleared = ' ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0'

    @staticmethod
    def report(argv, metadata):
        return '{ path=/usr/bin/python3 ; argv[]=' + argv + ' ; ignore_errors=no' + metadata + ' }'

    def setUp(self):
        self.package = {'launcher':self.launcher}
        self.request = {'operationId':'f'*64,'profile':{'bind':'127.0.0.1','origin':'https://127.0.0.1:9443'}}
        public = SimpleNamespace(package=self.package,request=self.request)
        packet = {'schema':edge.PAIR_SCHEMA,
                  'operationId':'a'*64,'pairId':'b'*64,'installationId':'c'*64,'markerSha256':'d'*64,'pairSha256':'e'*64}
        self.attachment = install.EdgeAttachment(packet,public,SimpleNamespace(path=Path('/synthetic-edge-fixture')))
        self.service = {'LoadState':'loaded','ActiveState':'active','FragmentPath':str(install.UNIT_ROOT/install.SERVICE),
            'DropInPaths':str(self.attachment.dropin),'NeedDaemonReload':'no','DynamicUser':'yes',
            'User':'orbis-sentinel-https','Group':'orbis-sentinel-https','NoNewPrivileges':'yes',
            'CapabilityBoundingSet':'','ProtectHome':'yes','ProtectSystem':'strict','MainPID':'901','InvocationID':'a'*32,
            'ExecStart':self.report(self.literal,self.recorded)}
        self.socket = {'LoadState':'loaded','ActiveState':'active','FragmentPath':str(install.UNIT_ROOT/install.SOCKET),
            'DropInPaths':str(install.UNIT_ROOT/(install.SOCKET+'.d')/'10-installation.conf'),'NeedDaemonReload':'no',
            'Listen':'127.0.0.1:9443 (Stream)','Accept':'no','FileDescriptorName':'recovery-https'}
        self.system = install.EdgeSystem()
        patches = (
            mock.patch.object(self.system,'verify_files'),
            mock.patch.object(self.system,'show',side_effect=lambda name, _: (self.service if name==install.SERVICE else self.socket).copy()),
            mock.patch.object(self.attachment,'verify_files'),
            mock.patch.object(self.attachment,'loaded_credentials'),
            mock.patch.object(install,'_worker_identity',side_effect=lambda facts, _: (facts['MainPID'],facts['InvocationID'],'12345')),
            mock.patch.object(install,'socket_identity',return_value={'inode':912,'fd':3,'address':'127.0.0.1','port':9443}),
        )
        for fixture in patches:
            fixture.start()
            self.addCleanup(fixture.stop)

    def test_same_worker_and_approved_command_survive_exec_status_reset(self):
        before = self.attachment.observe(self.system)
        for argv, status in ((self.literal,self.cleared),(self.launch,self.recorded),(self.launch,self.cleared),
                            (self.launch,'')):
            with self.subTest(argv=argv,status=status):
                self.service['ExecStart'] = self.report(argv,status)
                self.assertEqual(self.attachment.observe(self.system),before)
        self.service['InvocationID'] = 'b'*32
        self.assertNotEqual(self.attachment.observe(self.system),before)
        self.attachment.loaded_credentials.assert_called_with(901,self.attachment)

    def test_selected_runtime_requires_the_effective_signed_edge_command(self):
        launcher = '/opt/orbis-sentinel/releases/2.0.0/bin/orbis-sentinel'
        runtime_path = self.attachment.dropin.with_name(install.RUNTIME_DROPIN)
        self.attachment.runtime = SimpleNamespace(launcher=launcher,edge_path=runtime_path)
        approved_paths = ' '.join((str(self.attachment.dropin),str(runtime_path)))
        command = f'/usr/bin/python3 -I {launcher} --recovery-https-edge'
        self.service['DropInPaths'] = approved_paths
        self.service['ExecStart'] = self.report(command,self.recorded)
        accepted = self.attachment.observe(self.system)
        install._worker_identity.assert_called_with(mock.ANY,launcher)
        self.service['ExecStart'] = self.report(command,self.cleared)
        self.assertEqual(self.attachment.observe(self.system),accepted)
        for field,value in (('ExecStart',self.report(self.literal,self.cleared)),
                            ('ExecStart',self.report(self.launch,self.cleared)),
                            ('DropInPaths',str(runtime_path)),
                            ('ProtectHome','no')):
            with self.subTest(field=field,value=value), mock.patch.dict(self.service,{field:value}):
                with self.assertRaises(ValueError):
                    self.attachment.observe(self.system)

    def test_loopback_attachment_retains_the_existing_reviewed_layout(self):
        for request in (install.LOCAL_REQUEST, install.TAILSCALE_REQUEST):
            public = SimpleNamespace(request={**self.request,'schema':request})
            for selected, schema in ((None,install.BUNDLED_ATTACH_SCHEMA),(install.ATTACH_SCHEMA,install.ATTACH_SCHEMA),
                                     (install.SELECTED_ATTACH_SCHEMA,install.SELECTED_ATTACH_SCHEMA),
                                     (install.BUNDLED_ATTACH_SCHEMA,install.BUNDLED_ATTACH_SCHEMA)):
                for filename in (install.ATTACHMENT,'.'+install.ATTACHMENT+'.pending'):
                    def read(_, name, *, optional):
                        self.assertTrue(optional)
                        return encoded({'schema':selected}) if selected and name == filename else None
                    with self.subTest(request=request, selected=selected,filename=filename), mock.patch.object(install,'_read',side_effect=read):
                        attachment = install.EdgeAttachment(self.attachment.packet,public,self.attachment.root)
                        self.assertEqual(attachment.value()['schema'],schema)
                        credential = attachment.root.path/'active'/install.SELECTED_ATTACH_CREDENTIAL
                        self.assertEqual(os.fsencode(credential) in attachment.bytes(),schema == install.SELECTED_ATTACH_SCHEMA)
                        self.assertEqual(os.fsencode(attachment.profile) in attachment.bytes(),schema == install.ATTACH_SCHEMA)
                        bundled = attachment.root.path/'active'/install.BACKEND_SELECTOR
                        for name in install.BACKEND_FILES:
                            self.assertEqual(os.fsencode(bundled/name) in attachment.bytes(),
                                             schema == install.BUNDLED_ATTACH_SCHEMA)
        with (mock.patch.object(install,'_read',return_value=encoded({'schema':install.SELECTED_ATTACH_SCHEMA})),
              self.assertRaises(ValueError)):
            install.EdgeAttachment(self.attachment.packet,public,self.attachment.root)

    def test_foreign_command_execution_policy_and_security_fields_are_refused(self):
        original = self.service.copy()
        for field, value in (
            ('ExecStart',self.report(self.launch+' --foreign',self.cleared)),
            ('ExecStart',self.report(self.launch.replace(self.launcher,'/tmp/foreign'),self.cleared)),
            ('ExecStart',self.report(self.launch,self.cleared).replace('ignore_errors=no','ignore_errors=yes')),
            ('ExecStart',self.report(self.launch,self.cleared).replace('path=/usr/bin/python3','path=/usr/bin/python')),
            ('ExecStart',self.report(self.launch,self.cleared+' ; foreign=yes')),
            ('NoNewPrivileges','no'),('ProtectSystem','no'),('DropInPaths','/tmp/foreign.conf'),
        ):
            with self.subTest(field=field,value=value):
                self.service = {**original,field:value}
                with self.assertRaises(ValueError):
                    self.attachment.observe(self.system)

    def test_rollback_gate_refuses_raw_plan_and_accepts_same_canonical_worker(self):
        observed = self.attachment.observe(self.system)
        legacy = {**observed,'effectiveSha256':digest(encoded(self.service))}
        self.assertNotEqual(legacy,observed)
        fake_pins = mock.MagicMock()
        fake_pins.directory.return_value = 12
        authorize = mock.Mock()
        with (mock.patch.object(install,'_read',return_value=encoded(self.attachment.value())),
              mock.patch.object(install,'_read_fixed',return_value=self.attachment.bytes()),
              mock.patch.object(install.publisher,'_Pins',return_value=fake_pins),
              mock.patch.object(install,'directory_entries',return_value=[install.ATTACH_DROPIN]),
              mock.patch.object(install.os,'unlink') as unlink):
            with self.assertRaises(ValueError):
                self.attachment.rollback(self.system,legacy,authorize)
            unlink.assert_not_called()
            authorize.assert_called_once_with()
            authorize.reset_mock()
            self.service['ExecStart'] = self.report(self.launch,self.cleared)
            unlink.side_effect = OSError('fixture reached the approved removal, before writing')
            with self.assertRaisesRegex(OSError,'approved removal'):
                self.attachment.rollback(self.system,observed,authorize)
            unlink.assert_called_once_with(self.attachment.dropin.name,dir_fd=12)
            self.assertEqual(authorize.call_count,2)


class SimulatedUnits:
    """Real generated/validated keys, controlled systemd state and served-leaf readback."""

    def __init__(self, root):
        self.root = root
        self.events = []
        self.configured = False
        self.started = False
        self.enabled = False
        self.serving = None
        self.lose_restart = False
        self.wrong_candidate = None
        self.lost_enable_reply = False
        self.expired = set()
        self.expired_checks = []

    def assert_vacant(self, request):
        if self.configured or self.started:
            raise ValueError('Fixture found an existing service')

    def verify_files(self, package, request):
        if not self.configured:
            raise ValueError('Fixture files not set')

    def configure(self, package, request):
        if not self.configured:
            self.events.append('configure')
        self.configured = True

    def _select(self):
        return (self.root / 'active').resolve().name

    def start(self, package, request):
        if not self.started:
            self.events.append('start')
            self.started = True
            self.serving = self._select()

    def prove(self, package, request, generation, *, retry=False):
        if self.serving in self.expired:
            raise ssl.SSLCertVerificationError('Fixture owned leaf expired')
        return self.presented(package, request)

    def prove_expired(self, package, request, generation, metadata):
        self.expired_checks.append(generation.path.name)
        if self.serving != generation.path.name or self.serving not in self.expired:
            raise ValueError('Fixture expired-custody proof crossed generation')
        return self.presented(package, request)

    def presented(self, package, request):
        self.verify_files(package, request)
        if not self.started or self.serving is None:
            raise OSError('Fixture endpoint absent')
        if self.serving == self.wrong_candidate:
            return '0' * 64
        chain = self.root / 'generations' / self.serving / 'chain.pem'
        return install._certificate_sha(chain.read_bytes())

    def restart(self, package, request):
        self.events.append('restart')
        self.serving = self._select()
        if self.lose_restart:
            self.lose_restart = False
            raise OSError('Fixture lost successful restart reply')

    def enable(self, package, request):
        if not self.enabled:
            self.events.append('enable')
            self.enabled = True
            if self.lost_enable_reply:
                self.lost_enable_reply = False
                raise OSError('Fixture lost successful enable reply')


class InstallerTests(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory(prefix='https-install-')
        self.addCleanup(area.cleanup)
        self.area = Path(area.name).resolve()
        self.state = self.area / 'edge'
        self.state.mkdir(mode=0o700)
        (self.state / 'operations').mkdir(mode=0o700)
        self.main = self.area / 'installation'
        self.main.mkdir(mode=0o700)
        self.main_identity = install._InstallationDirectory(self.main)
        self.addCleanup(self.main_identity.close)
        tool = shutil.which('openssl')
        if tool is None:
            self.skipTest('OpenSSL is required for certificate generation tests')
        self.start(mock.patch.object(install, 'SSL_TOOL', tool))
        self.start(mock.patch.object(install, 'STATE', self.state))
        self.start(mock.patch.object(recovery_sessions, '_OWNER_UID', os.getuid()))
        self.profile = {'schema': edge.PROFILE, 'origin': 'https://' + HOSTNAME + ':9443',
                        'bind': '192.168.50.2', 'allow': '192.168.50.0/24', 'upstreamPort': 9444}
        self.system = SimulatedUnits(self.state)
        self.package = {'launcher': '/fixed/selected/bin/orbis-sentinel',
                        'binding': {'version': '1.0.0', 'packageSha256': '3' * 64,
                                    'sourceCommit': '4' * 40, 'profileSha256': '5' * 64}}
        self.package_valid = True
        self.writer = install.EdgeInstall(self.check_package, self.system)

        @contextmanager
        def selection(**_):
            yield self.package, self.check_package
        self.start(mock.patch.object(self.writer, '_package', side_effect=selection))

    def start(self, patch):
        self.addCleanup(patch.stop)
        return patch.start()

    def check_package(self):
        if not self.package_valid:
            raise ValueError('Fixture selected package changed')

    @staticmethod
    def write(path, body):
        path.write_bytes(body)
        path.chmod(0o600)

    def draft(self, operation, *, previous=None, mode='local', **overrides):
        folder = self.state / 'operations' / operation
        folder.mkdir(mode=0o700)
        binding = {'root': str(self.main), 'context': 'default', 'daemon': 'installation-fixture'}
        request = {'schema': install.REQUEST, 'operationId': operation, **binding,
                   'installationId': digest(encoded({**binding, 'rootIdentity': self.main_identity.identity})),
                   'profile': self.profile, 'mode': mode, 'previous': previous,
                   'dashboardHosts': ['dashboard.test'], 'dashboardHttpsPorts': [443], **overrides}
        self.write(folder / 'request.json', encoded(request))
        return folder, request

    def approve(self, operation, folder, request):
        review = self.writer.review(operation)
        self.assertEqual(review['phase'], 'https-awaits-approval')
        self.assertFalse((folder / 'approval.json').exists())
        approved = encoded({'schema': install.APPROVAL, 'operationId': operation, 'installationId': request['installationId'],
                            'reviewSha256': review['reviewSha256'], 'approvalId': '6' * 64})
        self.write(folder / 'approval.json', approved)
        return operation, review['reviewSha256'], digest(approved)

    def initial(self):
        folder, request = self.draft(INSTALL)
        return self.approve(INSTALL, folder, request)

    def rotation(self, prior, operation=ROTATE, **kwargs):
        folder, request = self.draft(operation, previous={'generation': prior['operationId'],
            'receiptSha256': prior['receiptSha256']}, **kwargs)
        return self.approve(operation, folder, request)

    def test_recovery_review_resumes_large_activation_and_retains_its_exact_package(self):
        package_state = self.area / 'package-state'
        package_state.mkdir(mode=0o700)
        self.start(mock.patch.object(install.publisher, 'STATE', package_state))
        member = {'bytes': 1, 'sha256': 'e' * 64}
        files = {name: member for name in install.EDGE_PACKAGE_MEMBERS}
        files.update({f'src/orbis_sentinel/recovery_module_fixture_{index:03}.py': member for index in range(115)})
        installation = {'schema': 'orbis-sentinel.installation.v1', 'version': '1.0.0',
                        'sourceCommit': '4' * 40, 'sha256': '3' * 64, 'files': files}
        activation = 'f' * 32
        body = encoded({'schema': 'orbis-sentinel.activation.v1', 'id': activation, 'phase': 'complete',
                        'candidate': installation, 'previous': {**installation, 'version': '0.9.0'}, 'previousUnits': {}})
        evidence = {'activationId': activation, 'installation': installation,
                    'activationSha256': digest(body), 'admissionSha256': 'b' * 64}
        closure_body = encoded(evidence)
        self.assertGreater(len(body), 16384)
        self.assertGreater(len(closure_body), 16384)
        self.write(package_state / 'activation.json', body)
        pending = package_state / f'.result-{activation}.json.pending'
        self.write(pending, body)
        self.start(mock.patch.object(install.publisher, '_producer', return_value=evidence))
        binding = install._edge_package_binding(installation)
        self.package.update({'producer': evidence, 'binding': binding})
        folder, _ = self.draft(INSTALL)

        result = self.writer.review(INSTALL)
        self.assertEqual(result['phase'], 'https-awaits-approval')
        self.assertFalse(pending.exists())
        self.assertEqual((package_state / f'result-{activation}.json').read_bytes(), body)
        self.assertEqual(install._runtime_closure_path(binding).read_bytes(), closure_body)
        self.assertEqual(digest((folder / 'review.json').read_bytes()), result['reviewSha256'])
        self.assertEqual(self.writer.review(INSTALL), result)

    def test_pending_or_committed_backend_attachment_holds_ordinary_rotation(self):
        directory,request = self.draft(INSTALL)
        args = self.approve(INSTALL,directory,request)
        self.writer.apply(*args)
        for name in ('.'+install.ATTACHMENT+'.pending',install.ATTACHMENT):
            path = self.state/name
            self.write(path,b'protected attachment')
            with self.assertRaises(ValueError):
                self.writer.apply(*args)
            path.unlink()
        self.assertEqual((self.state/'active').readlink(),Path('generations')/INSTALL)

    def test_install_operation_creates_retained_chain_and_only_exports_the_verified_public_CA(self):
        params = self.initial()
        result = self.writer.apply(*params)
        self.assertEqual(self.writer.apply(*params), result)
        self.assertEqual(self.system.events, ['configure', 'start', 'enable'])
        self.assertFalse((self.state / 'writer-fence.json').exists())
        active = self.state / 'generations' / INSTALL
        export = self.writer.export_ca(INSTALL)
        self.assertEqual(export['origin'], self.profile['origin'])
        self.assertEqual(export['receiptSha256'], result['receiptSha256'])
        self.assertEqual(export['caCertificateSha256'], digest(ssl.PEM_cert_to_DER_cert(export['caCertificatePem'])))
        self.assertEqual(set(export), {'origin', 'caCertificatePem', 'caCertificateSha256', 'leafExpiresAtSec', 'receiptSha256'})
        self.assertGreater(export['leafExpiresAtSec'], time.time() + 86400)
        self.assertTrue(export['caCertificatePem'].startswith('-----BEGIN CERTIFICATE-----'))
        self.assertEqual(active.joinpath('trust.pem').read_text(), export['caCertificatePem'])
        for key in (active / 'key.pem', self.state / 'authority' / 'ca-key.pem'):
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)
            self.assertNotIn(key.read_text(), str(export))
        self.assertEqual(install._cert_context(type('Directory', (), {'path': active})(), 'local').verify_mode, ssl.CERT_REQUIRED)

        serving = edge.server_context(str(active / 'chain.pem'), str(active / 'key.pem'), HOSTNAME)
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            listener.settimeout(2)
            errors = []

            def handshake():
                try:
                    with listener.accept()[0] as client:
                        client.settimeout(2)
                        with serving.wrap_socket(client, server_side=True):
                            pass
                except Exception as error:
                    errors.append(error)

            server = threading.Thread(target=handshake)
            server.start()
            try:
                context = ssl.create_default_context(cadata=export['caCertificatePem'])
                live = {**self.profile, 'bind': '127.0.0.1', 'origin': f'https://{HOSTNAME}:{listener.getsockname()[1]}'}
                self.assertEqual(install._wire_fingerprint(live, context, time.monotonic() + 3),
                                 install._certificate_sha((active / 'chain.pem').read_bytes()))
            finally:
                server.join(3)
            self.assertFalse(server.is_alive())
            self.assertEqual(errors, [])

    def test_dedicated_host_refuses_declared_same_name_or_port_without_claiming_ingress_admission(self):
        folder, _ = self.draft(INSTALL, dashboardHosts=[HOSTNAME.upper() + '.'])
        with self.assertRaises(ValueError):
            self.writer.review(INSTALL)
        content = decode((folder / 'request.json').read_bytes())
        self.write(folder / 'request.json', encoded({**content, 'dashboardHosts': ['dashboard.test'], 'dashboardHttpsPorts': [9443]}))
        with self.assertRaises(ValueError):
            self.writer.review(INSTALL)
        self.assertFalse((folder / 'review.json').exists())
        self.assertFalse((self.state / 'authority').exists())

    def test_dynamic_systemd_principal_cannot_reuse_any_existing_UID_or_group(self):
        request = {'profile': self.profile}
        with mock.patch.object(install.pwd, 'getpwnam', return_value=object()) as user, self.assertRaises(ValueError):
            install.EdgeSystem().assert_vacant(request)
        user.assert_called_once_with(edge.PRINCIPAL)
        with (mock.patch.object(install.pwd, 'getpwnam', side_effect=KeyError),
              mock.patch.object(install.grp, 'getgrnam', return_value=object()) as group, self.assertRaises(ValueError)):
            install.EdgeSystem().assert_vacant(request)
        group.assert_called_once_with(edge.PRINCIPAL)

    def test_crossed_approval_and_substituted_physical_installation_have_no_effect(self):
        apply = self.initial()
        with self.assertRaises(ValueError):
            self.writer.apply(*apply[:-1], 'f' * 64)
        old = self.main.with_name('preserved')
        self.main.rename(old)
        self.main.mkdir(mode=0o700)
        with self.assertRaises(ValueError):
            self.writer.apply(*apply)
        self.assertFalse((self.state / 'authority').exists())
        self.assertEqual(self.system.events, [])

    def test_interrupted_generation_reuses_existing_private_material(self):
        params = self.initial()
        with mock.patch.object(install, '_issue', side_effect=OSError('Fixture interrupted certificate issue')):
            with self.assertRaises(OSError):
                self.writer.apply(*params)
        ca_path = self.state / 'authority' / 'ca-key.pem'
        leaf_path = self.state / 'generations' / INSTALL / 'key.pem'
        ca, leaf = ca_path.read_bytes(), leaf_path.read_bytes()
        self.draft(OTHER)
        with self.assertRaises(ValueError):
            self.writer.review(OTHER)
        with mock.patch.object(install, '_key', side_effect=AssertionError('Existing key was regenerated')):
            self.assertEqual(self.writer.apply(*params)['phase'], 'https-transport-verified')
        self.assertEqual((ca_path.read_bytes(), leaf_path.read_bytes()), (ca, leaf))

    def test_leaf_rotation_keeps_CA_and_previous_chain_bytes_and_never_restarts_socket(self):
        first = self.writer.apply(*self.initial())
        old = self.state / 'generations' / INSTALL
        exact = {file.name: file.read_bytes() for file in old.iterdir()}
        ca = self.writer.export_ca(INSTALL)
        updated = self.writer.apply(*self.rotation(first))
        self.assertEqual(updated['phase'], 'https-transport-verified')
        self.assertEqual(self.system.events, ['configure', 'start', 'enable', 'restart'])
        self.assertEqual({file.name: file.read_bytes() for file in old.iterdir()}, exact)
        export = self.writer.export_ca(ROTATE)
        self.assertEqual(export['caCertificateSha256'], ca['caCertificateSha256'])
        self.assertNotEqual((self.state / 'generations' / ROTATE / 'chain.pem').read_bytes(), exact['chain.pem'])
        with self.assertRaises(ValueError):
            self.writer.export_ca(INSTALL)

    def test_rotation_missing_prior_CA_key_does_not_generate_a_replacement(self):
        first = self.writer.apply(*self.initial())
        args = self.rotation(first)
        ca = self.state / 'authority' / 'ca-key.pem'
        archived = ca.with_name('existing-ca-key.pem')
        ca.rename(archived)
        with mock.patch.object(install, '_key', side_effect=AssertionError('Missing CA key was silently regenerated')):
            with self.assertRaises(FileNotFoundError):
                self.writer.apply(*args)
        self.assertTrue(archived.exists())
        self.assertFalse(ca.exists())
        self.assertEqual((self.state / 'active').resolve().name, INSTALL)

    def test_expired_owned_leaf_rotates_with_exact_custody_and_strict_successor_trust(self):
        first = self.writer.apply(*self.initial())
        args = self.rotation(first)
        meta = decode((self.state / 'generations' / INSTALL / 'facts.json').read_bytes())
        self.system.expired.add(INSTALL)
        with mock.patch.object(install, '_expired', side_effect=lambda facts: facts == meta):
            self.assertEqual(self.writer.apply(*args)['phase'], 'https-transport-verified')
        self.assertEqual(self.system.expired_checks, [INSTALL, INSTALL])
        self.assertEqual(self.system.serving, ROTATE)
        self.assertEqual(self.system.events.count('restart'), 1)

    def test_failed_rotation_to_wrong_leaf_can_restore_owned_expired_generation_without_a_ready_claim(self):
        first = self.writer.apply(*self.initial())
        args = self.rotation(first)
        meta = decode((self.state / 'generations' / INSTALL / 'facts.json').read_bytes())
        self.system.expired.add(INSTALL)
        self.system.wrong_candidate = ROTATE
        with mock.patch.object(install, '_expired', side_effect=lambda facts: facts == meta):
            result = self.writer.apply(*args)
            self.assertEqual(self.writer.apply(*args), result)
        self.assertEqual(result['phase'], 'https-rotation-rolled-back-expired')
        self.assertEqual(self.system.serving, INSTALL)
        self.assertFalse((self.state / 'operations' / ROTATE / 'complete.json').exists())
        self.assertFalse((self.state / 'writer-fence.json').exists())

    def test_rotation_cannot_rebind_to_a_different_selected_package(self):
        first = self.writer.apply(*self.initial())
        self.package['binding']['sourceCommit'] = '9' * 40
        with self.assertRaises(ValueError):
            self.rotation(first)
        self.assertEqual(self.system.serving, INSTALL)

    def test_failed_presented_leaf_restores_only_exact_previous_generation(self):
        first = self.writer.apply(*self.initial())
        apply = self.rotation(first)
        self.system.wrong_candidate = ROTATE
        result = self.writer.apply(*apply)
        self.assertEqual(result, {'phase': 'https-rotation-rolled-back', 'operationId': ROTATE, 'retainedGeneration': INSTALL})
        self.assertEqual(self.writer.apply(*apply), result)
        self.assertEqual((self.state / 'active').resolve().name, INSTALL)
        self.assertTrue((self.state / 'generations' / ROTATE / 'key.pem').is_file())
        self.assertEqual(self.system.events, ['configure', 'start', 'enable', 'restart', 'restart'])
        self.assertFalse((self.state / 'writer-fence.json').exists())

    def test_lost_restart_reply_observes_new_leaf_without_second_restart(self):
        first = self.writer.apply(*self.initial())
        args = self.rotation(first)
        self.system.lose_restart = True
        with self.assertRaises(OSError):
            self.writer.apply(*args)
        self.assertEqual(self.system.serving, ROTATE)
        self.assertTrue((self.state / 'writer-fence.json').exists())
        result = self.writer.apply(*args)
        self.assertEqual(result['phase'], 'https-transport-verified')
        self.assertEqual(self.system.events.count('restart'), 1)

    def test_lost_final_enabling_reply_preserves_proof_and_reconciles_same_request(self):
        params = self.initial()
        self.system.lost_enable_reply = True
        with self.assertRaises(OSError):
            self.writer.apply(*params)
        self.assertTrue((self.state / 'writer-fence.json').exists())
        self.assertEqual(self.writer.apply(*params)['phase'], 'https-transport-verified')
        self.assertEqual(self.system.events, ['configure', 'start', 'enable'])

    def test_crossed_pending_selector_cannot_be_promoted_or_replaced(self):
        params = self.initial()
        original = install._select

        def torn(root, generation, previous):
            os.symlink('generations/' + OTHER, '.active.pending', dir_fd=root.fd)
            raise OSError('Fixture unexpected staged selector')

        with mock.patch.object(install, '_select', side_effect=torn), self.assertRaises(OSError):
            self.writer.apply(*params)
        with self.assertRaises(ValueError):
            self.writer.apply(*params)
        self.assertEqual(os.readlink(self.state / '.active.pending'), 'generations/' + OTHER)
        self.assertFalse((self.state / 'active').exists())
        self.assertIs(install._select, original)
        self.assertEqual(self.system.events, ['configure'])

    def imported_fixture(self, folder, request, *, wrong_name=False, bad_key=False):
        foreign = self.area / 'fixture-issuer'
        foreign.mkdir(mode=0o700)
        material = self.area / 'fixture-material'
        material.mkdir(mode=0o700)
        with PrivateDirectory(foreign) as authority, PrivateDirectory(material) as directory:
            ca_request = {**request, 'profile': {**request['profile'],
                'origin': 'https://other.test:9443'} if wrong_name else request['profile']}
            trust = install._ca(authority, ca_request)
            self.write(material / 'key.pem', install._key())
            chain = install._issue(directory, authority, ca_request)
        self.write(folder / 'import-chain.pem', chain)
        self.write(folder / 'import-key.pem', install._key() if bad_key else (material / 'key.pem').read_bytes())
        self.ca_fixture = foreign / 'ca.pem'
        return trust, chain

    def fixture_trust(self):
        real_openssl = install._ssl

        def openssl(*args, **kwargs):
            if args[0] == 'verify' and '-CAfile' not in args:
                return real_openssl(*args[:-1], '-CAfile', str(self.ca_fixture), args[-1], **kwargs)
            return real_openssl(*args, **kwargs)
        return mock.patch.object(install, '_ssl', side_effect=openssl)

    def online_inputs(self, *, wrong_name=False, bad_key=False):
        inputs = self.area / 'online-inputs'
        inputs.mkdir(mode=0o700)
        value = {'schema': install.ONLINE_INPUT, 'dashboardHost': 'dashboard.test', 'bind': self.profile['bind'],
                 'allow': self.profile['allow'], 'listenPort': 9443, 'upstreamPort': 9444}
        config = install._online_profile(value)
        self.imported_fixture(inputs, {'profile': config, 'operationId': INSTALL, 'installationId': OTHER, 'previous': None},
                              wrong_name=wrong_name, bad_key=bad_key)
        (inputs / 'import-chain.pem').rename(inputs / 'chain.pem')
        (inputs / 'import-key.pem').rename(inputs / 'key.pem')
        self.write(inputs / 'provisioning.json', encoded(value))
        plan = {'root': str(self.main), 'context': 'default'}
        observed = {'installationRoot': list(self.main_identity.identity)}
        self.custody = self.start(mock.patch.object(install.publisher, '_selected_copy',
                                                  return_value=(plan, {}, observed)))
        self.site = self.start(mock.patch.object(install, '_online_site',
                                               return_value=('installation-fixture', ['dashboard.test'], [443])))
        self.resolver = self.start(mock.patch.object(install, '_require_recovery_dns'))
        return inputs, self.area / 'installer-selection', 'd' * 64

    def local_inputs(self):
        selection = self.area / 'installer-selection'
        selection.mkdir(mode=0o700)
        plan = {'root': str(self.main), 'context': 'default'}
        copied = {'installationRoot': list(self.main_identity.identity), 'inventory': {}}
        self.custody = self.start(mock.patch.object(install.publisher, '_selected_copy', return_value=(plan, {}, copied)))
        inventory = mock.Mock(bootstrap_executions=())

        @contextmanager
        def open_inventory(files):
            self.assertEqual(files, {})
            yield inventory

        self.start(mock.patch.object(install.CollectorExecutionInventory, 'open_installed', side_effect=open_inventory))
        self.observed = mock.Mock()
        self.observed.local_daemon.return_value = 'installation-fixture'
        host, product = mock.Mock(), mock.Mock()
        self.product = product
        product.OriginObservations.return_value = self.observed
        self.start(mock.patch.object(install._ByteModules, 'load', side_effect=lambda name, _: (
            host if name == 'orbis-host.py' else product)))
        self.online = self.start(mock.patch.object(install, '_online_site', side_effect=AssertionError('Proxy consulted')))
        self.resolver = self.start(mock.patch.object(install, '_require_recovery_dns', side_effect=AssertionError('DNS consulted')))
        return selection, 'b' * 64

    def guided_tailscale_inputs(self):
        selection, copy_sha = self.local_inputs()
        inputs = self.area / 'tailnet-inputs'
        inputs.mkdir(mode=0o700)
        value = {
            'schema': install.TAILSCALE_INPUT, 'origin': 'https://recovery.example.ts.net:9443',
            'tailnet': 'example.test', 'nodeId': 'nFixture', 'tag': 'tag:recovery', 'relayPort': 9445,
        }
        self.write(inputs / 'provisioning.json', encoded(value))
        units = recovery_tailscale_units
        self.package['launcher'] = '/opt/orbis-sentinel/releases/1.0.0/bin/orbis-sentinel'
        self.package['relayTemplates'] = {name: (SOURCE / 'packaging/systemd' / name).read_bytes()
                                         for name in (*units.NAMES, units.BOOT)}
        state = {'Running': True, 'Paused': False, 'Restarting': False}
        main = {'Id': 'main', 'State': state}
        proxy = {'Id': 'proxy', 'State': state,
                 'HostConfig': {'PortBindings': {
                     '80/tcp': [{'HostIp': '192.168.50.9', 'HostPort': '8080'}],
                     '443/tcp': [{'HostIp': '192.168.50.9', 'HostPort': '8443'}],
                 }}}
        self.observed.named.side_effect = {'runtipi': main, 'runtipi-reverse-proxy': proxy}.__getitem__
        self.observed.inspect.side_effect = {'main': main, 'proxy': proxy}.__getitem__
        self.observed._running_facts.side_effect = lambda item: item
        self.product._origin_common_ports.return_value = {'http': 8080, 'https': 8443}
        self.product._origin_dashboard_hosts.return_value = ['dashboard.test', 'orbis.local']
        return inputs, selection, copy_sha, value

    def test_guided_tailscale_prepares_exact_native_review_and_preserves_existing_transport(self):
        inputs, selection, copy_sha, value = self.guided_tailscale_inputs()
        config, node = install._tailscale_input(value)
        material = self.area / 'fixture-import'
        material.mkdir(mode=0o700)
        _, chain = self.imported_fixture(material, {'schema': install.TAILSCALE_REQUEST, 'profile': config,
                                                   'operationId': INSTALL, 'installationId': OTHER, 'previous': None})
        pair = (material / 'import-key.pem').read_bytes() + chain
        with (mock.patch.object(recovery_tailscale, 'verify_transport_binding') as check,
              mock.patch.object(recovery_tailscale, 'request_recovery_certificate', return_value=pair) as fetch,
              self.fixture_trust()):
            review = self.writer.prepare_tailscale(inputs, selection, copy_sha)
            self.assertEqual(self.writer.prepare_tailscale(inputs, selection, copy_sha), review)
            fetch.assert_called_once_with(node, config)
            check.assert_called_with(node, config)
            self.assertEqual(review['phase'], 'https-awaits-approval')
            folder = self.state / 'operations' / review['operationId']
            request = decode((folder / 'request.json').read_bytes())
            self.assertTrue(request['nativeCertificate'])
            self.assertTrue(request['boot'])
            self.assertEqual(request['dashboardHosts'], ['dashboard.test', 'orbis.local'])
            self.assertEqual(request['dashboardHttpsPorts'], [8443])
            self.assertEqual(self.product._origin_common_ports.call_args.args[2], '192.168.50.9')
            self.assertEqual(request['installationId'], digest(encoded({
                'root': str(self.main), 'context': 'default', 'daemon': 'installation-fixture',
                'rootIdentity': self.main_identity.identity})))
            self.assertFalse((folder / 'approval.json').exists())
            self.assertFalse((self.state / 'active').exists())
            self.assertEqual(self.system.events, [])
            self.custody.side_effect = ValueError('fixture changed installation custody')
            with self.assertRaisesRegex(ValueError, 'changed installation custody'):
                self.writer.prepare_tailscale(inputs, selection, copy_sha)
            self.writer.apply(*self.initial())
            self.assertEqual(self.writer.prepare_tailscale(inputs, selection, copy_sha), {'phase': 'https-existing-configuration'})
            self.assertEqual((self.state / 'active').readlink(), Path('generations') / INSTALL)
            fetch.assert_called_once()
        self.online.assert_not_called()
        self.resolver.assert_not_called()

    def test_guided_tailscale_reuses_the_verified_edge_without_issuing_a_new_certificate(self):
        inputs, selection, copy_sha, value = self.guided_tailscale_inputs()
        config, _ = install._tailscale_input(value)
        material = self.area / 'fixture-import'
        material.mkdir(mode=0o700)
        _, chain = self.imported_fixture(material, {'schema': install.TAILSCALE_REQUEST, 'profile': config,
                                                   'operationId': INSTALL, 'installationId': OTHER, 'previous': None})
        pair = (material / 'import-key.pem').read_bytes() + chain
        with (mock.patch.object(recovery_tailscale, 'verify_transport_binding') as check,
              mock.patch.object(recovery_tailscale, 'request_recovery_certificate', return_value=pair) as fetch,
              self.fixture_trust()):
            review = self.writer.prepare_tailscale(inputs, selection, copy_sha)
            operation = review['operationId']
            folder = self.state / 'operations' / operation
            request = decode((folder / 'request.json').read_bytes())
            applied = self.writer.apply(*self.approve(operation, folder, request))
            check.side_effect = ValueError('Tailscale is stopped')
            self.assertEqual(self.writer.prepare_tailscale(inputs, selection, copy_sha),
                             {**applied, 'phase': 'https-transport-configured'})
            self.assertEqual(self.system.events, ['configure', 'start', 'enable'])
            fetch.assert_called_once()
            self.write(self.state / install.ATTACHMENT, b'{}')
            self.assertEqual(self.writer.prepare_tailscale(inputs, selection, copy_sha),
                             {'phase': 'https-existing-configuration'})

    def test_guided_tailscale_refuses_dashboard_collisions_and_changed_provisioning(self):
        inputs, selection, copy_sha, value = self.guided_tailscale_inputs()
        with mock.patch.object(recovery_tailscale, 'request_recovery_certificate') as fetch:
            for ports in ({'http': 9445, 'https': 8443}, {'http': 8080, 'https': 9443}):
                self.product._origin_common_ports.return_value = ports
                with self.assertRaises(ValueError):
                    self.writer.prepare_tailscale(inputs, selection, copy_sha)
            self.assertEqual(list((self.state / 'operations').iterdir()), [])
            fetch.assert_not_called()
        self.product._origin_common_ports.return_value = {'http': 8080, 'https': 8443}
        config, _ = install._tailscale_input(value)
        material = self.area / 'fixture-import'
        material.mkdir(mode=0o700)
        _, chain = self.imported_fixture(material, {'schema': install.TAILSCALE_REQUEST, 'profile': config,
                                                   'operationId': INSTALL, 'installationId': OTHER, 'previous': None})
        pair = (material / 'import-key.pem').read_bytes() + chain

        def changed(*_):
            self.write(inputs / 'provisioning.json', encoded({**value, 'tag': 'tag:other'}))
            return pair

        with (mock.patch.object(recovery_tailscale, 'verify_transport_binding'),
              mock.patch.object(recovery_tailscale, 'request_recovery_certificate', side_effect=changed),
              self.fixture_trust()):
            with self.assertRaises(ValueError):
                self.writer.prepare_tailscale(inputs, selection, copy_sha)
        [retained] = list((self.state / 'operations').iterdir())
        self.assertFalse((retained / install.NATIVE_CERTIFICATE_PAIR).exists())
        self.assertFalse((retained / 'review.json').exists())
        self.assertEqual(self.system.events, [])

    def test_installer_activates_local_transport_and_resumes_after_lost_enable_reply(self):
        selection, copy_sha = self.local_inputs()
        self.system.lost_enable_reply = True
        with self.assertRaisesRegex(OSError, 'lost successful enable'):
            self.writer.activate_local(selection, copy_sha)
        operation = (self.state / 'active').resolve().name
        folder = self.state / 'operations' / operation
        approval = (folder / 'approval.json').read_bytes()
        self.assertEqual(os.stat(folder / 'approval.json').st_mode & 0o777, 0o600)
        self.assertTrue((self.state / 'writer-fence.json').exists())
        self.assertFalse((folder / 'complete.json').exists())

        result = self.writer.activate_local(selection, copy_sha)
        self.assertEqual(result, {'phase': 'https-transport-configured', 'operationId': operation,
                                  'receiptSha256': digest((folder / 'complete.json').read_bytes())})
        self.assertFalse((self.state / 'writer-fence.json').exists())
        self.assertEqual((folder / 'approval.json').read_bytes(), approval)
        self.assertEqual(self.writer.activate_local(selection, copy_sha), result)
        self.assertEqual(self.system.events, ['configure', 'start', 'enable'])
        ca = self.writer.export_ca(operation)
        self.assertEqual(ca['origin'], edge.LOCAL_ORIGIN)
        install._local_ca_scope(ca['caCertificatePem'].encode('ascii'))
        self.online.assert_not_called()
        self.resolver.assert_not_called()

    def test_installer_default_local_activation_preserves_an_existing_foreign_transport(self):
        selection, copy_sha = self.local_inputs()
        pending = self.writer.prepare_local(selection, copy_sha)
        draft = self.state / 'operations' / pending['operationId']
        request = decode((draft / 'request.json').read_bytes())
        self.approve(pending['operationId'], draft, request)
        folder, request = self.draft(INSTALL)
        self.writer.apply(*self.approve(INSTALL, folder, request))
        active = self.state / 'active'
        self.assertEqual(active.resolve().name, INSTALL)
        certificate = (active / 'chain.pem').read_bytes()
        self.assertEqual(self.writer.activate_local(selection, copy_sha), {'phase': 'https-existing-configuration'})
        self.assertEqual(active.resolve().name, INSTALL)
        self.assertEqual((active / 'chain.pem').read_bytes(), certificate)
        self.assertEqual(set((self.state / 'operations').iterdir()), {draft, folder})
        self.assertEqual(self.system.events, ['configure', 'start', 'enable'])

    def test_local_ca_export_uses_approved_transport_after_runtime_upgrade(self):
        operation = self.writer.activate_local(*self.local_inputs())['operationId']
        original = self.writer.export_ca(operation)
        retained = self.package
        current = {**retained, 'binding': {**retained['binding'], 'version': '1.0.1', 'sourceCommit': '9' * 40}}

        @contextmanager
        def selection(*, recovery_binding=None):
            if recovery_binding == retained['binding']:
                yield retained, self.check_package
            elif recovery_binding is None:
                yield current, self.check_package
            else:
                raise ValueError('No verified runtime for the selected binding')

        with mock.patch.object(self.writer, '_package', side_effect=selection) as verified:
            self.assertEqual(self.writer.export_ca(operation), original)
        verified.assert_called_once_with(recovery_binding=retained['binding'])
        folder = self.state / 'operations' / operation
        approval = decode((folder / 'approval.json').read_bytes())
        self.write(folder / 'approval.json', encoded({**approval, 'reviewSha256': OTHER}))
        with mock.patch.object(self.writer, '_package', side_effect=selection), self.assertRaises(ValueError):
            self.writer.export_ca(operation)
        self.assertEqual(self.system.events, ['configure', 'start', 'enable'])

    def test_unpaired_local_transport_resumes_after_a_compatible_signed_upgrade(self):
        args = self.local_inputs()
        receipt = self.writer.activate_local(*args)
        operation = receipt['operationId']
        approval = self.state / 'operations' / operation / 'approval.json'
        original = approval.read_bytes()
        members = install.LOCAL_ENROLLMENT_MEMBERS
        inventory = {name: {'bytes': 10, 'sha256': 'a' * 64} for name in members}
        retained = {**self.package, 'producer': {'installation': {'files': inventory}}}
        current = {
            **retained,
            'binding': {**retained['binding'], 'version': '1.0.1', 'packageSha256': OTHER},
        }

        @contextmanager
        def select(*, recovery_binding=None):
            if recovery_binding == retained['binding']:
                yield retained, self.check_package
            elif recovery_binding is None:
                yield current, self.check_package
            else:
                raise ValueError('Unverified package')

        with mock.patch.object(self.writer, '_package', side_effect=select):
            self.assertEqual(self.writer.activate_local(*args), receipt)
            self.assertEqual(approval.read_bytes(), original)
            self.assertEqual((self.state / 'active').resolve().name, operation)
            incompatible = {**inventory, members[2]: {'bytes': 10, 'sha256': 'b' * 64}}
            current['producer'] = {'installation': {'files': incompatible}}
            with self.assertRaises(ValueError):
                self.writer.activate_local(*args)

        self.assertEqual(self.system.events, ['configure', 'start', 'enable'])

    def test_default_local_activation_refuses_changed_installer_custody_or_review(self):
        selection, copy_sha = self.local_inputs()
        review = self.writer.prepare_local(selection, copy_sha)
        folder = self.state / 'operations' / review['operationId']
        self.observed.local_daemon.return_value = 'changed-installation'
        with self.assertRaises(ValueError):
            self.writer.activate_local(selection, copy_sha)
        self.observed.local_daemon.return_value = 'installation-fixture'
        self.write(folder / 'review.json', encoded({'different': True}))
        with self.assertRaises(ValueError):
            self.writer.activate_local(selection, copy_sha)
        self.assertFalse((folder / 'approval.json').exists())
        self.assertEqual(self.system.events, [])

    def test_local_signed_preparation_and_apply_replay_without_a_provider_or_proxy(self):
        args = self.local_inputs()
        review = self.writer.prepare_local(*args)
        self.assertEqual(self.writer.prepare_local(*args), review)
        self.assertEqual(review['phase'], 'https-awaits-approval')
        operation = review['operationId']
        folder = self.state / 'operations' / operation
        request = decode((folder / 'request.json').read_bytes())
        self.assertEqual(request['schema'], install.LOCAL_REQUEST)
        self.assertEqual(request['profile'], install._local_profile())
        self.assertEqual(os.stat(folder / 'review.json').st_mode & 0o777, 0o600)
        self.assertEqual(self.system.events, [])
        self.assertFalse((folder / 'approval.json').exists())
        self.assertFalse((self.state / 'authority').exists())
        with self.assertRaises((OSError, ValueError)):
            self.writer.apply(operation, review['reviewSha256'], OTHER)
        approved = self.approve(operation, folder, request)
        self.observed.local_daemon.return_value = 'crossed-fixture'
        with self.assertRaises(ValueError):
            self.writer.apply(*approved)
        self.assertEqual(self.system.events, [])
        self.observed.local_daemon.return_value = 'installation-fixture'
        result = self.writer.apply(*approved)
        self.assertEqual(result['phase'], 'https-transport-verified')
        self.assertEqual(decode((folder / 'complete.json').read_bytes())['scope'], 'https-transport-only')
        self.assertEqual(self.writer.prepare_local(*args), {**result, 'phase': 'https-transport-configured'})
        self.assertEqual(self.system.events, ['configure', 'start', 'enable'])
        with mock.patch.object(self.observed, 'local_daemon', side_effect=OSError('Fixture Docker offline')):
            ca = self.writer.export_ca(operation)
        self.assertEqual(ca['origin'], edge.LOCAL_ORIGIN)
        self.assertEqual(ca['receiptSha256'], result['receiptSha256'])
        install._local_ca_scope(ca['caCertificatePem'].encode('ascii'))
        generation = self.state / 'generations' / operation
        context = ssl.create_default_context(cadata=ca['caCertificatePem'])
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(context.get_ca_certs()[0]['subject'], ((('commonName', 'Orbis Recovery localhost'),),))
        self.assertEqual(install._certificate_sha((generation / 'trust.pem').read_bytes()), ca['caCertificateSha256'])
        self.assertNotIn('PRIVATE KEY', ca['caCertificatePem'])
        self.online.assert_not_called()
        self.resolver.assert_not_called()

        served = edge.server_context(str(generation / 'chain.pem'), str(generation / 'key.pem'), 'localhost')
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as acceptor:
            acceptor.bind((edge.LOCAL_BIND, 0))
            acceptor.listen(2)
            acceptor.settimeout(2)

            def serve_once():
                with acceptor.accept()[0] as accepted:
                    accepted.settimeout(2)
                    try:
                        with served.wrap_socket(accepted, server_side=True) as secured:
                            secured.sendall(b'verified')
                    except ssl.SSLError:
                        pass

            for client in (context, ssl.create_default_context()):
                worker = threading.Thread(target=serve_once)
                worker.start()
                try:
                    with socket.create_connection(acceptor.getsockname(), timeout=2) as connection:
                        if client is context:
                            with client.wrap_socket(connection, server_hostname='localhost') as secured:
                                self.assertEqual(secured.recv(8), b'verified')
                        else:
                            with self.assertRaises(ssl.SSLCertVerificationError):
                                client.wrap_socket(connection, server_hostname='localhost')
                finally:
                    worker.join(3)
                    self.assertFalse(worker.is_alive())

        external = self.area / 'outside-scope'
        external.mkdir(mode=0o700)
        with PrivateDirectory(self.state / 'authority') as authority, PrivateDirectory(external) as candidate:
            self.write(candidate.path / 'key.pem', install._key())
            wrong = {**request, 'profile': {**request['profile'], 'origin': 'https://unrelated.example:9443'}}
            wrong_chain = install._issue(candidate, authority, wrong)
            self.write(candidate.path / 'chain.pem', wrong_chain)
            with self.assertRaises(ValueError):
                install._validate_pair(candidate, 'unrelated.example', 'local', wrong_chain, ca['caCertificatePem'].encode('ascii'))

    def test_local_preparation_preserves_an_existing_configured_recovery_generation(self):
        result = self.writer.apply(*self.initial())
        selector = (self.state / 'active').readlink()
        stages = set((self.state / 'operations').iterdir())
        self.assertEqual(self.writer.prepare_local(*self.local_inputs()), {'phase': 'https-existing-configuration'})
        self.assertEqual((self.state / 'active').readlink(), selector)
        self.assertEqual(set((self.state / 'operations').iterdir()), stages)
        self.assertEqual(self.system.events, ['configure', 'start', 'enable'])
        self.assertEqual(self.writer.export_ca(result['operationId'])['origin'], self.profile['origin'])

    def local_predecessor(self, *, renewed=False, origin=edge.LOCAL_ORIGIN):
        installed = self.writer.activate_local(*self.local_inputs())
        generation = installed['operationId']
        operation = self.state / 'operations' / generation
        request = decode((operation / 'request.json').read_bytes())
        facts = decode((operation / 'complete.json').read_bytes())
        anchor = {'generation': generation, 'receiptSha256': installed['receiptSha256'],
                  'profileSha256': facts['profileSha256'], 'certificateSha256': facts['certificateSha256']}
        marker = {'operationId': OTHER, 'installationId': request['installationId']}
        folder = self.state / install.ATTACHMENTS / OTHER
        folder.mkdir(mode=0o700, parents=True)
        folder.parent.chmod(0o700)
        self.write(folder / 'public.json', encoded(anchor))
        self.write(folder / 'edge.json', encoded({'origin': origin}))
        self.write(self.state / install.ATTACHMENT, encoded(marker))
        reference = anchor
        if renewed:
            reference = self.stage_predecessor_renewal(request, anchor)
            self.renewed_attachment = self.start(mock.patch.object(install, '_validate_attached_selection',
                                                                   return_value=True))

        self.probe = self.start(mock.patch.object(install, '_wire_fingerprint',
                                                  return_value=reference['certificateSha256']))
        self.plan = {'main': {'id': '3' * 64}, 'workerReceiptSha256': '4' * 64, 'markerSha256': '8' * 64}
        self.intent = {'pairSha256': '9' * 64}
        self.listener_check = mock.Mock()
        self.start(mock.patch.object(install, '_held_private_listener',
                                      return_value=nullcontext((self.plan, self.intent, self.listener_check))))
        self.attachment = self.start(mock.patch.object(install, 'EdgeAttachment')).return_value
        self.attachment.value.return_value = marker
        self.attachment.observe.return_value = {'socket': {'address': edge.LOCAL_BIND, 'port': 9443}}
        self.worker = self.start(mock.patch.object(listener, '_observe_root_listener',
                                                   return_value=({'pid': 125}, {'port': 9444})))
        self.start(mock.patch.object(install.publisher, '_root'))
        self.start(mock.patch.object(install.EdgeInstall, '_package', side_effect=self.writer._package))
        self.observed.local_daemon.reset_mock()
        return anchor, reference

    def stage_predecessor_renewal(self, old, anchor):
        previous = {key: anchor[key] for key in ('generation', 'receiptSha256')}
        day = int(time.time() // 86400)
        operation = install._local_operation(old['provisioning'], previous, day)
        request = {**old, 'operationId': operation, 'previous': previous, 'renewalDay': day}
        folder = self.state / 'operations' / operation
        folder.mkdir(mode=0o700)
        generation = self.state / 'generations' / operation
        generation.mkdir(mode=0o700)
        body = encoded(request)
        review = encoded({'schema': install.REVIEW, 'requestSha256': digest(body), 'package': self.package['binding']})
        approval = encoded({'schema': install.APPROVAL, 'operationId': operation,
                            'installationId': request['installationId'], 'reviewSha256': digest(review),
                            'approvalId': '6' * 64})
        intent = install._binding(request, (review, approval))
        ssl_command = install._ssl

        def extend_leaf(*args, **kwargs):
            if '-days' in args:
                field = args.index('-days') + 1
                args = (*args[:field], '91', *args[field + 1:])
            return ssl_command(*args, **kwargs)

        with (PrivateDirectory(self.state) as root, PrivateDirectory(generation) as candidate,
              mock.patch.object(install, '_ssl', side_effect=extend_leaf)):
            prior = (old['operationId'], old, decode((self.state / 'generations' / old['operationId']
                                                      / 'facts.json').read_bytes()))
            facts = self.writer._generate(root, candidate, request, {}, prior)
        receipt = encoded(install._result(intent, request, facts))
        for name, data in (('request.json', body), ('review.json', review), ('approval.json', approval),
                           ('intent.json', encoded(intent)), ('complete.json', receipt),
                           ('credential-generation.json', encoded(facts))):
            self.write(folder / name, data)
        (self.state / 'active').unlink()
        (self.state / 'active').symlink_to('generations/' + operation)
        return {**anchor, 'generation': operation, 'receiptSha256': digest(receipt),
                'certificateSha256': facts['certificateSha256']}

    def predecessor_snapshot(self):
        return {str(path.relative_to(self.state)): (path.lstat().st_mode,
                str(path.readlink()) if path.is_symlink() else path.read_bytes() if path.is_file() else None)
                for path in self.state.rglob('*')}

    def test_inspects_original_local_tls_and_worker_without_writing_or_preparing(self):
        anchor, _ = self.local_predecessor()
        before = self.predecessor_snapshot()
        events = list(self.system.events)
        proof = asdict(self.writer.inspect_local_predecessor())
        self.assertEqual(proof['anchor_generation'], anchor['generation'])
        self.assertEqual(proof['active_generation'], anchor['generation'])
        self.assertEqual(proof['active_receipt_sha256'], anchor['receiptSha256'])
        self.assertEqual(proof['certificate_sha256'], anchor['certificateSha256'])
        self.assertEqual(proof['main_sha256'], digest(encoded(self.plan['main'])))
        self.assertEqual(proof['setup_sha256'], self.plan['markerSha256'])
        self.assertEqual(proof['primary_pair_sha256'], self.intent['pairSha256'])
        self.assertTrue(all(install.hash_value(value) for value in proof.values()))
        self.probe.assert_called_once()
        self.observed.local_daemon.assert_not_called()
        self.assertEqual(self.system.events, events)
        self.assertEqual(self.predecessor_snapshot(), before)

    def test_inspects_renewed_local_binding_and_retains_original_anchor(self):
        anchor, selected = self.local_predecessor(renewed=True)
        (self.state / install.LOCAL_RENEWAL).mkdir(mode=0o700)
        before = self.predecessor_snapshot()
        proof = self.writer.inspect_local_predecessor()
        self.renewed_attachment.assert_called_once()
        self.assertEqual(self.renewed_attachment.call_args.args[3], {anchor['generation'], selected['generation']})
        self.assertEqual(proof.anchor_generation, anchor['generation'])
        self.assertEqual(proof.anchor_receipt_sha256, anchor['receiptSha256'])
        self.assertEqual(proof.active_generation, selected['generation'])
        self.assertEqual(proof.active_receipt_sha256, selected['receiptSha256'])
        self.assertEqual(proof.certificate_sha256, selected['certificateSha256'])
        self.assertEqual(proof.setup_sha256, self.plan['markerSha256'])
        self.assertEqual(proof.primary_pair_sha256, self.intent['pairSha256'])
        self.assertEqual(self.predecessor_snapshot(), before)

    def test_secondary_broker_can_read_original_custody_without_opening_local_tls(self):
        anchor, _ = self.local_predecessor()
        before = self.predecessor_snapshot()
        self.probe.side_effect = AssertionError('The Unix broker must not make a TCP connection')
        proof = self.writer.inspect_local_startup_owner()
        self.assertEqual(proof.anchor_receipt_sha256, anchor['receiptSha256'])
        self.assertEqual(proof.primary_pair_sha256, self.intent['pairSha256'])
        self.probe.assert_not_called()
        self.assertEqual(self.predecessor_snapshot(), before)

    def test_predecessor_refuses_pending_and_locked_writer_without_modification(self):
        self.local_predecessor()
        journal = self.state / install.LOCAL_RENEWAL
        journal.mkdir(mode=0o700)
        with PrivateDirectory(journal) as writer:
            fcntl.flock(writer.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.writer.inspect_local_predecessor()
        for relative in ('writer-fence.json', '.writer-fence.json.pending', '.active.pending',
                         '.' + install.ATTACHMENT + '.pending', '.' + install.RUNTIME_ADOPTION + '.pending',
                         install.LOCAL_RENEWAL + '/candidate.json'):
            with self.subTest(relative=relative):
                staged = self.state / relative
                self.write(staged, b'preserved evidence')
                before = self.predecessor_snapshot()
                with self.assertRaises(ValueError):
                    self.writer.inspect_local_predecessor()
                self.assertEqual(self.predecessor_snapshot(), before)
                staged.unlink()
        self.probe.assert_not_called()

    def test_predecessor_refuses_changed_worker_or_certificate_or_listener_receipt(self):
        self.local_predecessor()
        before = self.predecessor_snapshot()
        self.worker.side_effect = [({'pid': 125}, {}), ({'pid': 126}, {})]
        with self.assertRaises(ValueError):
            self.writer.inspect_local_predecessor()
        self.worker.side_effect = None
        with mock.patch.object(self.probe, 'return_value', '5' * 64), self.assertRaises(ValueError):
            self.writer.inspect_local_predecessor()
        self.listener_check.side_effect = ValueError('Fixture listener evidence changed')
        with self.assertRaises(ValueError):
            self.writer.inspect_local_predecessor()
        self.assertEqual(self.predecessor_snapshot(), before)

    def test_predecessor_refuses_crossed_original_approval_anchor(self):
        anchor, _ = self.local_predecessor()
        reference = self.state / install.ATTACHMENTS / OTHER / 'public.json'
        self.write(reference, encoded({**anchor, 'receiptSha256': '6' * 64}))
        before = self.predecessor_snapshot()
        with self.assertRaises(ValueError):
            self.writer.inspect_local_predecessor()
        self.probe.assert_not_called()
        self.assertEqual(self.predecessor_snapshot(), before)

    def test_predecessor_refuses_different_primary_origin(self):
        self.local_predecessor(origin='https://sentinel.example.ts.net:9443')
        before = self.predecessor_snapshot()
        with self.assertRaises(ValueError):
            self.writer.inspect_local_predecessor()
        self.probe.assert_not_called()
        self.assertEqual(self.predecessor_snapshot(), before)

    def test_local_scope_refuses_any_other_listener_and_crossed_selected_copy(self):
        args = self.local_inputs()
        self.observed.local_daemon.side_effect = ['fixture-daemon-a', 'fixture-daemon-b']
        with self.assertRaises(ValueError):
            self.writer.prepare_local(*args)
        self.assertEqual(list((self.state / 'operations').iterdir()), [])
        self.observed.local_daemon.side_effect = None
        result = self.writer.prepare_local(*args)
        operation = result['operationId']
        request = decode((self.state / 'operations' / operation / 'request.json').read_bytes())
        profile = request['profile']
        for change in ({'origin': 'https://localhost:9445'}, {'bind': '127.0.0.2'},
                       {'allow': '10.0.0.0/8'}, {'upstreamPort': 9445}, {'origin': 'https://recovery.example:9443'}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                install._check_request({**request, 'profile': {**profile, **change}}, operation)
        self.custody.side_effect = ValueError('Selected Host copy changed')
        with self.assertRaisesRegex(ValueError, 'Host copy changed'):
            self.writer.review(operation)
        self.assertEqual(self.system.events, [])

    def test_online_preparation_holds_listener_until_exact_root_approval(self):
        args = self.online_inputs()
        with self.fixture_trust():
            review = self.writer.prepare_online(*args)
            self.assertEqual(self.writer.prepare_online(*args), review)
        operation = review['operationId']
        folder = self.state / 'operations' / operation
        request = decode((folder / 'request.json').read_bytes())
        self.assertEqual(request['schema'], install.ONLINE_REQUEST)
        self.assertEqual(request['profile']['origin'], 'https://recovery.dashboard.test:9443')
        self.assertEqual(request['provisioning']['hostCopySha256'], args[-1])
        self.assertEqual(review['phase'], 'https-awaits-approval')
        self.assertFalse((folder / 'approval.json').exists())
        self.assertEqual(self.system.events, [])
        self.assertEqual((folder / 'import-key.pem').stat().st_mode & 0o777, 0o600)
        self.assertFalse(any(self.state.glob('.online-tls-*')))
        approved = self.approve(operation, folder, request)
        self.custody.side_effect = ValueError('Fixture lost exact installed copy')
        with self.assertRaisesRegex(ValueError, 'exact installed copy'):
            self.writer.apply(*approved)
        self.assertEqual(self.system.events, [])
        self.custody.side_effect = None
        with self.fixture_trust():
            result = self.writer.apply(*approved)
        self.assertEqual(result['phase'], 'https-transport-verified')
        self.assertEqual(self.system.events, ['configure', 'start', 'enable'])
        self.assertEqual(decode((folder / 'complete.json').read_bytes())['scope'], 'https-transport-only')
        with self.fixture_trust():
            replay = self.writer.prepare_online(args[0], args[1].with_name('next-release'), 'f' * 64)
        self.assertEqual(replay, {**result, 'phase': 'https-transport-configured'})
        self.assertEqual(list((self.state / 'operations').iterdir()), [folder])
        self.assertEqual(self.system.events, ['configure', 'start', 'enable'])

    def test_online_preparation_refuses_wrong_dns_and_untrusted_leaf(self):
        args = self.online_inputs()
        self.resolver.side_effect = ValueError('Fixture has no matching DNS answer')
        with self.assertRaisesRegex(ValueError, 'matching DNS'):
            self.writer.prepare_online(*args)
        self.site.assert_not_called()
        self.resolver.side_effect = None
        with self.assertRaises(ValueError):
            self.writer.prepare_online(*args)
        self.assertEqual(list((self.state / 'operations').iterdir()), [])
        self.assertFalse(any(self.state.glob('.online-tls-*')))
        self.assertEqual(self.system.events, [])

    def test_online_preparation_rejects_a_dashboard_leaf_even_with_trusted_chain(self):
        args = self.online_inputs(wrong_name=True)
        with self.fixture_trust(), self.assertRaises(ValueError):
            self.writer.prepare_online(*args)
        self.assertEqual(list((self.state / 'operations').iterdir()), [])
        self.assertEqual(self.system.events, [])

    def test_explicit_import_binds_only_approved_leaf_and_private_key(self):
        folder, request = self.draft(INSTALL, mode='import')
        trust, chain = self.imported_fixture(folder, request)
        params = self.approve(INSTALL, folder, request)
        source = folder / 'import-chain.pem'
        source.write_bytes(chain + trust)
        with self.assertRaises(ValueError):
            self.writer.apply(*params)
        source.write_bytes(chain)
        with self.fixture_trust():
            result = self.writer.apply(*params)
        self.assertEqual(result['phase'], 'https-transport-verified')
        receipt = decode((folder / 'complete.json').read_bytes())
        self.assertEqual(receipt['scope'], 'https-transport-only')
        self.assertFalse((self.state / 'authority').exists())
        self.assertEqual((self.state / 'generations' / INSTALL / 'chain.pem').read_bytes(), chain)
        with self.assertRaises(ValueError):
            self.writer.export_ca(INSTALL)

    def test_tailscale_import_requires_its_exact_dedicated_route_and_keeps_local_tls_only_receipt(self):
        profile = {**self.profile, 'origin': 'https://recovery.example.ts.net:9443',
                   'bind': '127.0.0.2', 'allow': '127.0.0.0/8'}
        binding = {'tailnet': 'example.test', 'nodeId': 'nFixture', 'tag': 'tag:recovery', 'relayPort': 9445}
        self.package['launcher'] = '/opt/orbis-sentinel/releases/1.0.0/bin/orbis-sentinel'
        self.package['relayTemplates'] = {name: (SOURCE / 'packaging/systemd' / name).read_bytes()
                                         for name in recovery_tailscale_units.NAMES}
        folder, request = self.draft(INSTALL, schema=install.TAILSCALE_REQUEST, mode='import',
                                     profile=profile, tailscale=binding)
        _, chain = self.imported_fixture(folder, request)
        for change in ({'schema': install.REQUEST}, {'mode': 'local'},
                       {'profile': {**profile, 'bind': '127.0.0.1'}},
                       {'profile': {**profile, 'origin': 'https://recovery.dashboard.test:9443'}},
                       {'tailscale': {**binding, 'relayPort': 9444}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                install._check_request({**request, **change}, INSTALL)
        with mock.patch.object(recovery_tailscale, 'verify_transport_binding') as observed:
            args = self.approve(INSTALL, folder, request)
            observed.assert_called_once_with(binding, profile)
            plan_file = folder / recovery_tailscale_units.PLAN_FILE
            plan_body = plan_file.read_bytes()
            self.assertEqual(plan_file.stat().st_mode & 0o777, 0o600)
            review = decode((folder / 'review.json').read_bytes())
            self.assertEqual(review['tailscaleRelayUnitsSha256'], digest(plan_body))
            self.assertEqual(decode(plan_body)['listen'], '127.0.0.1:9445')
            self.assertNotIn(b'127.0.0.2:9443', plan_body)
            self.write(plan_file, plan_body.replace(b'127.0.0.1:9445', b'0.0.0.0:9445'))
            with self.assertRaises(ValueError):
                self.writer.apply(*args)
            self.assertEqual(self.system.events, [])
            self.write(plan_file, plan_body)
            observed.side_effect = ValueError('Fixture Tailscale daemon unavailable')
            with self.assertRaisesRegex(ValueError, 'daemon unavailable'):
                self.writer.apply(*args)
            self.assertEqual(self.system.events, [])
            observed.side_effect = None
            with self.fixture_trust():
                result = self.writer.apply(*args)
            self.assertEqual(result['phase'], 'https-transport-verified')
            self.assertEqual(self.system.events, ['configure', 'start', 'enable'])
            observed.assert_called_with(binding, profile)
        receipt = decode((folder / 'complete.json').read_bytes())
        self.assertEqual(receipt['scope'], 'https-transport-only')
        self.assertEqual((self.state / 'generations' / INSTALL / 'chain.pem').read_bytes(), chain)
        self.assertEqual(install.verify_listener_route(request, profile['origin'], 9444),
                         edge.TAILSCALE_INGRESS)
        for crossed in ({'schema': install.REQUEST}, {'profile': {**profile, 'bind': '127.0.0.1'}},
                        {'tailscale': {**binding, 'relayPort': 9444}}):
            with self.subTest(crossed=crossed), self.assertRaises(ValueError):
                install.verify_listener_route({**request, **crossed}, profile['origin'], 9444)

    def test_tailscale_boot_requires_explicit_v3_approval_of_exact_service_and_dependency(self):
        profile = {**self.profile, 'origin': 'https://recovery.example.ts.net:9443',
                   'bind': '127.0.0.2', 'allow': '127.0.0.0/8'}
        binding = {'tailnet': 'example.test', 'nodeId': 'nFixture', 'tag': 'tag:recovery', 'relayPort': 9445}
        units = recovery_tailscale_units
        self.package['launcher'] = '/opt/orbis-sentinel/releases/1.0.0/bin/orbis-sentinel'
        self.package['relayTemplates'] = {name: (SOURCE / 'packaging/systemd' / name).read_bytes()
                                         for name in (*units.NAMES, units.BOOT)}
        folder, request = self.draft(INSTALL, schema=install.TAILSCALE_REQUEST, mode='import',
                                     profile=profile, tailscale=binding, boot=True)
        self.imported_fixture(folder, request)
        for invalid in (False, 1, 'true', None):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                install._check_request({**request, 'boot': invalid}, INSTALL)
        with self.assertRaises(ValueError):
            install._check_request({**request, 'schema': install.REQUEST}, INSTALL)
        with mock.patch.object(recovery_tailscale, 'verify_transport_binding') as observed:
            args = self.approve(INSTALL, folder, request)
            plan_file = folder / units.PLAN_FILE
            plan_body = plan_file.read_bytes()
            review = decode((folder / 'review.json').read_bytes())
            self.assertEqual(review['tailscaleRelayUnitsSha256'], digest(plan_body))
            self.assertEqual(decode(plan_body)['boot']['wants'], f'{units.BOOT_WANTS}/{units.BOOT}')
            self.assertIn('--revalidate-recovery-tailscale-boot', decode(plan_body)['boot']['unit'])
            self.write(plan_file, plan_body.replace(b'multi-user.target.wants', b'sockets.target.wants'))
            with self.assertRaises(ValueError):
                self.writer.apply(*args)
            self.assertEqual(self.system.events, [])
            self.write(plan_file, plan_body)
            with self.fixture_trust():
                self.assertEqual(self.writer.apply(*args)['phase'], 'https-transport-verified')
            observed.assert_called_with(binding, profile)
        self.assertEqual(self.system.events, ['configure', 'start', 'enable'])
        self.assertEqual(decode((folder / 'complete.json').read_bytes())['scope'], 'https-transport-only')

    def native_certificate_draft(self, operation=INSTALL, *, previous=None, boot=False):
        profile = {**self.profile, 'origin': 'https://recovery.example.ts.net:9443',
                   'bind': '127.0.0.2', 'allow': '127.0.0.0/8'}
        binding = {'tailnet': 'example.test', 'nodeId': 'nFixture', 'tag': 'tag:recovery', 'relayPort': 9445}
        self.package['launcher'] = '/opt/orbis-sentinel/releases/1.0.0/bin/orbis-sentinel'
        self.package['relayTemplates'] = {name: (SOURCE / 'packaging/systemd' / name).read_bytes()
                                         for name in recovery_tailscale_units.NAMES}
        if boot:
            name = recovery_tailscale_units.BOOT
            self.package['relayTemplates'][name] = (SOURCE / 'packaging/systemd' / name).read_bytes()
        return self.draft(operation, schema=install.TAILSCALE_REQUEST, mode='import', profile=profile, previous=previous,
                          tailscale=binding, nativeCertificate=True, **({'boot': True} if boot else {}))

    def test_native_certificate_is_reviewed_once_and_never_refetched_on_apply(self):
        folder, request = self.native_certificate_draft()
        inputs = self.area / 'fixture-inputs'
        inputs.mkdir(mode=0o700)
        _, chain = self.imported_fixture(inputs, request)
        key = (inputs / 'import-key.pem').read_bytes()
        combined = key + chain
        retained = folder / install.NATIVE_CERTIFICATE_PAIR
        with (mock.patch.object(recovery_tailscale, 'verify_transport_binding'),
              mock.patch.object(recovery_tailscale, 'request_recovery_certificate', return_value=combined) as fetch,
              self.fixture_trust()):
            with self.assertRaises(FileNotFoundError):
                self.writer.apply(INSTALL, '7' * 64, '8' * 64)
            fetch.assert_not_called()
            approved = self.approve(INSTALL, folder, request)
            self.assertEqual(self.writer.review(INSTALL)['reviewSha256'], approved[1])
            fetch.assert_called_once_with(request['tailscale'], request['profile'])
            self.assertEqual(retained.read_bytes(), combined)
            self.assertEqual(retained.stat().st_mode & 0o777, 0o600)
            review = decode((folder / 'review.json').read_bytes())
            self.assertEqual(review['imports'], {'import-chain.pem': digest(chain), 'import-key.pem': digest(key)})
            self.assertNotIn(key, (folder / 'review.json').read_bytes())
            self.assertEqual(self.system.events, [])
            retained.unlink()
            with self.assertRaises(FileNotFoundError):
                self.writer.review(INSTALL)
            self.write(retained, combined)
            self.assertEqual(self.writer.apply(*approved)['phase'], 'https-transport-verified')
            fetch.assert_called_once()
        self.assertEqual(self.system.events, ['configure', 'start', 'enable'])
        self.assertEqual((self.state / 'generations' / INSTALL / 'chain.pem').read_bytes(), chain)
        self.assertFalse(any(self.state.glob('.native-tls-*')))

    def test_native_certificate_refuses_wrong_hostname_and_retains_existing_local_transport(self):
        folder, request = self.native_certificate_draft(OTHER)
        inputs = self.area / 'fixture-inputs'
        inputs.mkdir(mode=0o700)
        _, chain = self.imported_fixture(inputs, request, wrong_name=True)
        key = (inputs / 'import-key.pem').read_bytes()
        with (mock.patch.object(recovery_tailscale, 'verify_transport_binding'),
              mock.patch.object(recovery_tailscale, 'request_recovery_certificate', return_value=key + chain) as fetch,
              self.fixture_trust()):
            with self.assertRaises(ValueError):
                self.writer.review(OTHER)
            self.assertFalse((folder / install.NATIVE_CERTIFICATE_PAIR).exists())
            self.assertFalse((folder / 'review.json').exists())
            self.assertEqual(self.system.events, [])
            fetch.assert_called_once()
            self.writer.apply(*self.initial())
            with self.assertRaises(ValueError):
                self.writer.review(OTHER)
            fetch.assert_called_once()
            self.assertEqual((self.state / 'active').readlink(), Path('generations') / INSTALL)

    def test_native_certificate_renewal_waits_for_a_new_later_expiring_leaf(self):
        folder, request = self.native_certificate_draft()
        inputs = self.area / 'fixture-inputs'
        inputs.mkdir(mode=0o700)
        _, chain = self.imported_fixture(inputs, request)
        key = (inputs / 'import-key.pem').read_bytes()
        with (mock.patch.object(recovery_tailscale, 'verify_transport_binding'),
              mock.patch.object(recovery_tailscale, 'request_recovery_certificate', return_value=key + chain) as fetch,
              mock.patch.object(install.EdgeInstall, '_package', side_effect=self.writer._package),
              self.fixture_trust()):
            prior = self.writer.apply(*self.approve(INSTALL, folder, request))
            prior_folder = folder
            old = decode((folder / 'complete.json').read_bytes())
            anchor = {'generation': INSTALL, 'receiptSha256': prior['receiptSha256'],
                      'profileSha256': old['profileSha256'], 'certificateSha256': old['certificateSha256']}
            with install.held_tailscale_public_edge(anchor, request['installationId'], self.check_package) as retained:
                self.assertEqual(retained.reference, anchor)
            folder, successor = self.native_certificate_draft(ROTATE, previous={
                'generation': INSTALL, 'receiptSha256': prior['receiptSha256']})
            with self.assertRaisesRegex(ValueError, 'has not been renewed'):
                self.writer.review(ROTATE)
            self.assertFalse((folder / install.NATIVE_CERTIFICATE_PAIR).exists())
            self.assertEqual((self.state / 'active').readlink(), Path('generations') / INSTALL)

            renewed = self.area / 'renewed-fixture'
            renewed.mkdir(mode=0o700)
            self.write(renewed / 'key.pem', key)
            openssl = install._ssl

            def extended_leaf(*args, **kwargs):
                if '-days' in args:
                    days = args.index('-days') + 1
                    args = (*args[:days], '91', *args[days + 1:])
                return openssl(*args, **kwargs)

            with (PrivateDirectory(self.ca_fixture.parent) as authority, PrivateDirectory(renewed) as material,
                  mock.patch.object(install, '_ssl', side_effect=extended_leaf)):
                next_chain = install._issue(material, authority, successor)
            fetch.return_value = key + next_chain
            new = self.writer.apply(*self.approve(ROTATE, folder, successor))
            self.assertEqual(new['phase'], 'https-transport-verified')
            self.assertEqual((self.state / 'active').readlink(), Path('generations') / ROTATE)
            self.assertEqual((self.state / 'generations' / INSTALL / 'chain.pem').read_bytes(), chain)
            self.assertEqual((self.state / 'generations' / ROTATE / 'chain.pem').read_bytes(), next_chain)
            self.assertEqual(fetch.call_count, 3)
            with self.assertRaises(ValueError), install.held_public_edge(anchor, request['installationId'], self.check_package):
                pass
            after_old_expiry = old['leafExpiresAtSec'] + 1
            with mock.patch.object(install.time, 'time', return_value=after_old_expiry):
                with install.held_tailscale_public_edge(anchor, request['installationId'], self.check_package) as retained:
                    self.assertEqual(retained.reference['generation'], ROTATE)
                    self.assertEqual(retained.reference['receiptSha256'], new['receiptSha256'])
                    self.assertEqual(retained.facts['certificateSha256'], install._certificate_sha(next_chain))
                for field in ('receiptSha256', 'profileSha256', 'certificateSha256'):
                    crossed = {**anchor, field: '9' * 64}
                    with self.subTest(field=field), self.assertRaises(ValueError):
                        with install.held_tailscale_public_edge(crossed, request['installationId'], self.check_package):
                            pass
            approval = prior_folder / 'approval.json'
            previous_approval = approval.read_bytes()
            try:
                with self.assertRaises(ValueError), install.held_tailscale_public_edge(
                        anchor, request['installationId'], self.check_package):
                    self.write(approval, encoded({**decode(previous_approval), 'approvalId': '8' * 64}))
            finally:
                self.write(approval, previous_approval)

    def test_import_refuses_wrong_san_before_any_socket(self):
        folder, request = self.draft(INSTALL, mode='import')
        self.imported_fixture(folder, request, wrong_name=True, bad_key=True)
        params = self.approve(INSTALL, folder, request)
        with self.fixture_trust(), self.assertRaises(ValueError):
            self.writer.apply(*params)
        self.assertEqual(self.system.events, [])
        self.assertTrue((self.state / 'writer-fence.json').exists())

    def test_attached_renewal_replays_lost_restart_and_restores_a_rejected_successor(self):
        first_folder, request = self.native_certificate_draft(boot=True)
        inputs = self.area/'fixtures'
        inputs.mkdir(mode=0o700)
        _, first_chain = self.imported_fixture(inputs, request)
        key = (inputs/'import-key.pem').read_bytes()
        units = self.area/'units'
        units.mkdir(mode=0o700)
        setup_path = self.area/'setup.json'
        operation = '8'*64
        pair = 'a'*64
        setup = {'schema':listener.BUILTIN_MARKER,'operationId':operation,'installationId':request['installationId'],
                 'origin':request['profile']['origin'],'configSha256':'1'*64,
                 'transport':{'mode':'retained-mtls','pairId':pair}}
        self.write(setup_path,encoded(setup))
        openssl = install._ssl
        command = install._command
        worker = [100,'1'*32,1000]
        fail_generation = None
        fail_certificate = None
        restart_reply_lost = False

        def next_chain(path, selected, days):
            path.mkdir(mode=0o700)
            self.write(path/'key.pem',key)
            def validity(*args, **kwargs):
                if '-days' in args:
                    field = args.index('-days')+1
                    args = (*args[:field],str(days),*args[field+1:])
                return openssl(*args, **kwargs)
            with (PrivateDirectory(self.ca_fixture.parent) as authority,PrivateDirectory(path) as material,
                  mock.patch.object(install,'_ssl',side_effect=validity)):
                return install._issue(material,authority,selected)

        def observed(attachment, system):
            attachment.verify_files()
            if attachment.public.request['operationId'] != system.serving:
                raise ValueError('Systemd still presents the prior generation')
            return {'pid':worker[0],'invocationId':worker[1],'startTicks':worker[2]}

        def owner(attachment):
            observed(attachment,self.system)
            if self.system.serving == fail_generation or attachment.public.facts['certificateSha256'] == fail_certificate:
                raise ValueError('Backend rejected the owner proof')

        def restart():
            self.system.restart(self.package,request)
            worker[:] = [worker[0]+1,f'{worker[0]+1:032x}',worker[2]+100]

        def activate(attachment, system, prior, guard):
            nonlocal restart_reply_lost
            guard()
            if worker == prior:
                restart()
                if restart_reply_lost:
                    restart_reply_lost = False
                    raise OSError('Fixture lost the attached restart reply')
            return observed(attachment,system)

        def system_command(tool, *args, **kwargs):
            if tool == install.SYSTEMCTL:
                self.assertEqual(args,('restart',install.SERVICE))
                restart()
                return b''
            return command(tool,*args,**kwargs)

        with (mock.patch.object(install,'UNIT_ROOT',units),mock.patch.object(listener,'SETUP_CONFIG',setup_path),
              mock.patch.object(recovery_tailscale,'verify_transport_binding') as daemon,
              mock.patch.object(recovery_tailscale,'request_recovery_certificate',return_value=key+first_chain) as provider,
              mock.patch.object(install.EdgeInstall,'_package',side_effect=self.writer._package),
              self.fixture_trust()):
            initial = self.writer.apply(*self.approve(INSTALL,first_folder,request))
            facts = decode((first_folder/'complete.json').read_bytes())
            anchor = {'generation':INSTALL,'receiptSha256':initial['receiptSha256'],
                      'profileSha256':facts['profileSha256'],'certificateSha256':facts['certificateSha256']}
            packet = {'schema':edge.PAIR_SCHEMA,
                      'operationId':operation,'installationId':request['installationId'],'pairId':pair,
                      'markerSha256':digest(encoded(setup)),'pairSha256':'b'*64,
                      'profileSha256':anchor['profileSha256'],'publicLeafSha256':anchor['certificateSha256'],
                      'origin':request['profile']['origin'],'listenPort':9444}
            with (PrivateDirectory(self.state) as root,
                  install.held_public_edge(anchor,request['installationId'],self.check_package) as original):
                with mock.patch.object(install,'_read',side_effect=lambda folder,name,**kwargs:
                    encoded({'schema':install.SELECTED_ATTACH_SCHEMA}) if name == install.ATTACHMENT else None):
                    attachment = install.EdgeAttachment(packet,original,root)
                attachment.directory.mkdir(mode=0o700,parents=True)
                attachment.directory.parent.chmod(0o700)
                attachment.dropin.parent.mkdir(mode=0o755)
                self.write(attachment.profile,encoded(packet))
                self.write(attachment.directory/'public.json',encoded(anchor))
                self.write(attachment.selected_generation/install.SELECTED_ATTACH_CREDENTIAL,encoded(packet))
                self.write(self.state/install.ATTACHMENT,encoded(attachment.value()))
                attachment.dropin.write_bytes(attachment.bytes())
                attachment.dropin.chmod(0o644)
                attachment.verify_files()
            marker = (self.state/install.ATTACHMENT).read_bytes()
            original_receipt = (first_folder/'complete.json').read_bytes()
            with (mock.patch.object(install.EdgeAttachment,'observe',autospec=True,side_effect=observed),
                  mock.patch.object(install.EdgeAttachment,'prove_owner',autospec=True,side_effect=owner),
                  mock.patch.object(install.EdgeAttachment,'activate',autospec=True,side_effect=activate),
                  mock.patch.object(install,'_command',side_effect=system_command),
                  mock.patch.object(self.system,'loaded',create=True)):
                second_folder, second = self.native_certificate_draft(ROTATE,boot=True,previous={
                    'generation':INSTALL,'receiptSha256':initial['receiptSha256']})
                second_pair = key+next_chain(self.area/'second',second,91)
                provider.return_value = second_pair
                params = self.approve(ROTATE,second_folder,second)
                restart_reply_lost = True
                with self.assertRaisesRegex(OSError,'lost the attached restart'):
                    self.writer.apply(*params)
                self.assertFalse((second_folder/'complete.json').exists())
                self.assertTrue((self.state/'writer-fence.json').is_file())
                with self.assertRaises(ValueError), install.held_tailscale_public_edge(anchor,request['installationId'],self.check_package):
                    pass
                daemon.side_effect = OSError('Provider disconnected during recovery')
                rotated = self.writer.apply(*params)
                self.assertEqual(self.writer.apply(*params),rotated)
                self.assertEqual(self.system.events.count('restart'),1)
                self.assertFalse((self.state/'writer-fence.json').exists())
                completion = second_folder/install.ATTACHED_RENEWAL
                original_completion = completion.read_bytes()
                with install.held_tailscale_public_edge(anchor,request['installationId'],self.check_package) as current:
                    self.assertEqual(current.reference['generation'],ROTATE)
                self.write(completion,encoded({**decode(original_completion),'credentialSha256':'0'*64}))
                with self.assertRaises(ValueError), install.held_tailscale_public_edge(anchor,request['installationId'],self.check_package):
                    pass
                self.write(completion,original_completion)
                daemon.side_effect = None
                third_folder, third = self.native_certificate_draft(OTHER,boot=True,previous={
                    'generation':ROTATE,'receiptSha256':rotated['receiptSha256']})
                provider.return_value = key+next_chain(self.area/'third',third,92)
                params = self.approve(OTHER,third_folder,third)
                fail_generation = OTHER
                rolled_back = self.writer.apply(*params)
                self.assertEqual(self.writer.apply(*params),rolled_back)
                self.assertEqual(rolled_back['phase'],'https-rotation-rolled-back')
                self.assertEqual(self.system.serving,ROTATE)
                self.assertEqual(self.system.events.count('restart'),3)
                self.assertFalse((third_folder/install.ATTACHED_RENEWAL).exists())
                self.assertFalse((self.state/'writer-fence.json').exists())
                self.assertEqual(self.writer.renew_tailscale()['phase'], 'https-renewal-not-due')
                self.assertEqual(provider.call_count,3)
                journal = self.state/'automatic-renewal'/'candidate.json'
                with mock.patch.object(install,'RENEWAL_WINDOW_SECONDS',92*24*60*60):
                    provider.return_value = second_pair
                    self.assertEqual(self.writer.renew_tailscale()['phase'], 'https-renewal-waiting-for-provider')
                    provider.side_effect = OSError('Fixture Tailscale daemon is unavailable')
                    with self.assertRaisesRegex(OSError,'daemon is unavailable'):
                        self.writer.renew_tailscale()
                    self.assertEqual(self.system.serving,ROTATE)
                    self.assertFalse(journal.exists())
                    provider.side_effect = None
                    provider.return_value = key+next_chain(self.area/'automatic',third,93)
                    restart_reply_lost = True
                    with self.assertRaisesRegex(OSError,'lost the attached restart'):
                        self.writer.renew_tailscale()
                    automatic = decode(journal.read_bytes())['operationId']
                    self.assertEqual(self.system.serving,automatic)
                    daemon.side_effect = OSError('Provider disconnected during recovery')
                    result = self.writer.renew_tailscale()
                    self.assertEqual(result['phase'], 'https-transport-verified')
                    self.assertEqual(result['operationId'], automatic)
                    self.assertFalse(journal.exists())
                    self.assertEqual(self.system.events.count('restart'),4)
                    with install.held_tailscale_public_edge(anchor,request['installationId'],self.check_package) as current:
                        self.assertEqual(current.reference['generation'],automatic)
                    daemon.side_effect = None
                    retried_chain = next_chain(self.area/'automatic-retry',third,99)
                    provider.return_value = key+retried_chain
                    fail_certificate = install._certificate_sha(retried_chain)
                    day_start = int(time.time()) // 86_400 * 86_400
                    with (mock.patch.object(install,'RENEWAL_WINDOW_SECONDS',99*86_400),
                          mock.patch.object(install.time,'time',return_value=day_start+86_395) as clock):
                        rejected = self.writer.renew_tailscale()
                        self.assertEqual(rejected['phase'],'https-rotation-rolled-back')
                        self.assertEqual(self.system.serving,automatic)
                        self.assertEqual(self.system.events.count('restart'),6)
                        self.assertFalse(journal.exists())
                        rejected_record = self.state/'operations'/rejected['operationId']/'rolled-back.json'
                        recorded_rollback = rejected_record.read_bytes()
                        fail_certificate = None
                        self.assertEqual(self.writer.renew_tailscale(),rejected)
                        self.assertEqual(self.system.events.count('restart'),6)
                        clock.return_value = day_start+86_405
                        retried = self.writer.renew_tailscale()
                        self.assertEqual(retried['phase'],'https-transport-verified')
                        self.assertNotEqual(retried['operationId'],rejected['operationId'])
                        self.assertEqual(self.system.serving,retried['operationId'])
                        self.assertEqual(self.system.events.count('restart'),7)
                        self.assertEqual(rejected_record.read_bytes(),recorded_rollback)
                        self.assertFalse(journal.exists())
                        with install.held_tailscale_public_edge(anchor,request['installationId'],self.check_package) as current:
                            self.assertEqual(current.reference['generation'],retried['operationId'])
            self.assertEqual((self.state/install.ATTACHMENT).read_bytes(),marker)
            self.assertEqual((first_folder/'complete.json').read_bytes(),original_receipt)
            self.assertEqual(provider.call_count,9)

    def test_import_refuses_matching_san_with_wrong_private_key(self):
        folder, request = self.draft(INSTALL, mode='import')
        self.imported_fixture(folder, request, bad_key=True)
        params = self.approve(INSTALL, folder, request)
        with self.fixture_trust(), self.assertRaises(ValueError):
            self.writer.apply(*params)
        self.assertEqual(self.system.events, [])
        self.assertTrue((self.state / 'writer-fence.json').exists())

    def test_import_refuses_locally_untrusted_issuer_without_explicit_fixture_CA(self):
        folder, request = self.draft(INSTALL, mode='import')
        self.imported_fixture(folder, request)
        params = self.approve(INSTALL, folder, request)
        with self.assertRaises(ValueError):
            self.writer.apply(*params)
        self.assertEqual(self.system.events, [])

    def test_CA_with_exact_SAN_and_serverAuth_is_rejected_before_edge_key_custody(self):
        folder, request = self.draft(INSTALL, mode='import')
        key = folder / 'import-key.pem'
        self.write(key, install._key())
        certificate = install._ssl('req', '-new', '-x509', '-key', str(key), '-subj', '/CN=' + HOSTNAME, '-days', '5',
            '-addext', 'subjectAltName=DNS:' + HOSTNAME, '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
            '-addext', 'keyUsage=critical,digitalSignature,keyCertSign,cRLSign', '-addext', 'extendedKeyUsage=serverAuth')
        self.write(folder / 'import-chain.pem', certificate)
        params = self.approve(INSTALL, folder, request)
        with self.assertRaises(ValueError):
            self.writer.apply(*params)
        self.assertFalse((self.state / 'generations' / INSTALL / 'key.pem').exists())
        self.assertEqual(self.system.events, [])


class PackageAndDispatchTests(unittest.TestCase):
    def test_owned_TLS_probe_shares_one_connect_and_handshake_deadline(self):
        clock, timeouts = [100.0], []
        connection = mock.MagicMock()
        connection.__enter__.return_value = connection
        connection.settimeout.side_effect = timeouts.append
        connection.connect.side_effect = lambda _: clock.__setitem__(0, 102.4)
        context = mock.MagicMock()
        context.wrap_socket.return_value.__enter__.return_value.getpeercert.return_value = b'certificate'
        config = {'origin': 'https://independent.test:9443', 'bind': '192.168.50.2'}
        with (mock.patch.object(install.socket, 'socket', return_value=connection),
              mock.patch.object(install.time, 'monotonic', side_effect=lambda: clock[0])):
            self.assertEqual(install._wire_fingerprint(config, context, 103.0), digest(b'certificate'))
        self.assertEqual(timeouts[0], 3.0)
        self.assertAlmostEqual(timeouts[1], 0.6)
        context.wrap_socket.assert_called_once_with(connection, server_hostname=HOSTNAME)

    def test_TLS_observation_retry_never_starts_an_attempt_after_its_deadline(self):
        clock = [100.0]
        system = install.EdgeSystem()
        calls = []

        def failed(config, context, deadline):
            calls.append(deadline)
            clock[0] = 107.95
            raise ConnectionRefusedError()

        with (mock.patch.object(system, 'loaded', return_value={'ActiveState': 'inactive'}),
              mock.patch.object(install, '_wire_fingerprint', side_effect=failed),
              mock.patch.object(install.time, 'monotonic', side_effect=lambda: clock[0]),
              mock.patch.object(install.time, 'sleep', side_effect=lambda delay: clock.__setitem__(0, clock[0] + delay))):
            with self.assertRaises(TimeoutError):
                system._prove({'launcher': '/fixed'}, {'profile': {}}, object(), True)
        self.assertEqual(calls, [103.0])

    def test_units_keep_credentials_outside_recovery_and_only_fixed_socket_is_enabled(self):
        service = (SOURCE / 'packaging/systemd' / install.SERVICE).read_text()
        listener = (SOURCE / 'packaging/systemd' / install.SOCKET).read_text()
        self.assertIn('DynamicUser=yes', service)
        self.assertIn('CapabilityBoundingSet=\n', service)
        self.assertIn('RestrictAddressFamilies=AF_INET', service)
        self.assertIn('LoadCredential=edge-key:/var/lib/orbis-sentinel/recovery-https/active/key.pem', service)
        self.assertIn('Require', service)
        self.assertNotIn('ReadWritePaths=', service)
        self.assertNotIn('WantedBy=', service)
        self.assertIn('FileDescriptorName=recovery-https', listener)
        self.assertNotIn('ListenStream=', listener)

    def test_build_and_stage_publish_the_complete_contract_and_not_private_material(self):
        def module(name):
            spec = importlib.util.spec_from_file_location(name, SOURCE / 'packaging' / (name + '.py'))
            result = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(result)
            return result
        build, stage = module('build_release'), module('stage_release')
        with tempfile.TemporaryDirectory(prefix='https-package-') as temporary:
            out = Path(temporary).resolve()
            result = build.build_release(SOURCE, out)
            with Path(result['artifact']).open('rb') as handle:
                files, manifest, initializer, native_https = stage._scan(handle)
            self.assertTrue(native_https)
            stage._manifest(files, manifest, initializer, result['version'], runtime_https=native_https)
            self.assertEqual(set(manifest['files']).intersection(build.RECOVERY_HTTPS_MEMBERS), build.RECOVERY_HTTPS_MEMBERS)
            candidate = 'packaging/systemd/' + install.SOCKET
            changed = {**manifest, 'files': {k: v for k, v in manifest['files'].items() if k != candidate}}
            with self.assertRaises(stage.StageError):
                stage._manifest({k:v for k,v in files.items() if k != candidate}, changed, initializer, result['version'],
                                runtime_https=native_https)
            absent = {**manifest, 'files': {key: value for key, value in manifest['files'].items()
                                           if key not in build.RECOVERY_HTTPS_MEMBERS}}
            with self.assertRaises(stage.StageError):
                stage._manifest({key: value for key, value in files.items() if key not in build.RECOVERY_HTTPS_MEMBERS},
                                absent, initializer, result['version'], runtime_https=native_https)
            self.assertFalse(any(name.endswith('.pem') or 'HANDOFF' in name for name in files))
            self.assertTrue(build.RECOVERY_MAINTENANCE_COMMANDS <= native_https)
            for omitted in build.RECOVERY_MAINTENANCE_MEMBERS:
                partial = {key:value for key,value in manifest['files'].items() if key != omitted}
                with self.assertRaisesRegex(stage.StageError,'incomplete recovery certificate maintenance'):
                    stage._manifest({key:value for key,value in files.items() if key != omitted},
                                    {**manifest,'files':partial},initializer,result['version'],runtime_https=native_https)

            small = out / 'small-source'
            for name in (*('bin/' + item for item in build.ENTRYPOINTS), 'LICENSE', 'src/orbis_sentinel/__init__.py',
                         'src/orbis_sentinel/runtime.py', 'packaging/systemd/orbis-sentinel.service',
                         'packaging/systemd/orbis-sentinel.socket'):
                to = small / name
                to.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(SOURCE / name, to)
            (small / 'web').mkdir()
            (small / 'packaging/sysusers.d').mkdir()
            with self.assertRaisesRegex(ValueError, 'runtime requires'):
                build.build_release(small, out / 'incomplete')

    def test_runtime_fixed_commands_cannot_supply_tls_target_or_pass_wrong_approval(self):
        with mock.patch.object(runtime, '_run_https_install', return_value=0) as run:
            self.assertEqual(runtime.main(('--export-recovery-https-ca', INSTALL)), 0)
            run.assert_called_once_with('export-ca', INSTALL, None, None)
        with redirect_stderr(io.StringIO()):
            for args in (('--recovery-https-edge', '--disk-path', '/'),
                         ('--apply-recovery-https', INSTALL, '--https-review-sha256', ROTATE),
                         ('--review-recovery-https', INSTALL, '--publisher-receipt-sha256', OTHER)):
                with self.subTest(args=args), self.assertRaises(SystemExit):
                    runtime.main(args)
        with mock.patch.object(edge, 'main', return_value=0) as serve, redirect_stdout(io.StringIO()):
            self.assertEqual(runtime.main(('--recovery-https-edge',)), 0)
            serve.assert_called_once_with()

    def test_runtime_renewal_only_accepts_fixed_protected_inputs_and_reports_rollback(self):
        command = '--renew-tailscale-recovery-https'
        writer, verify = mock.Mock(), mock.Mock()
        with (mock.patch.object(runtime, '_held_recovery_writer') as held,
              redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as error):
            held.return_value.__enter__.return_value = writer, verify
            writer.run.return_value = {'phase': 'https-renewal-not-due'}
            self.assertEqual(runtime.main((command,)), 0)
            held.assert_called_once_with('recovery_https_install', retained_transport=True)
            writer.run.assert_called_once_with('renew-tailscale', None, None, None, verify_package=verify)
            self.assertEqual(decode(output.getvalue())['phase'], 'https-renewal-not-due')
            writer.run.return_value = {'phase': 'https-rotation-rolled-back'}
            self.assertEqual(runtime.main((command,)), 1)
            writer.run.side_effect = OSError('private address belongs in protected diagnostics')
            self.assertEqual(runtime.main((command,)), 1)
            self.assertIn('device key', error.getvalue())
            self.assertNotIn('private address', error.getvalue())
            with self.assertRaises(SystemExit):
                runtime.main((command, '--https-approval-sha256', ROTATE))

    def test_runtime_local_renewal_selects_the_retained_local_writer(self):
        command = '--renew-local-recovery-https'
        writer, verify = mock.Mock(), mock.Mock()
        with (mock.patch.object(runtime, '_held_recovery_writer') as held, redirect_stdout(io.StringIO()) as output,
              redirect_stderr(io.StringIO())):
            held.return_value.__enter__.return_value = writer, verify
            writer.run.return_value = {'phase': 'https-renewal-not-due'}
            self.assertEqual(runtime.main((command,)), 0)
            self.assertEqual(decode(output.getvalue()), writer.run.return_value)
            held.assert_called_once_with('recovery_https_install', retained_transport=True, local_renewal=True)
            writer.run.assert_called_once_with('renew-local', None, None, None, verify_package=verify)
            with self.assertRaises(SystemExit):
                runtime.main((command, '--installer-selection', '/private/foreign'))

    def test_runtime_layout_migration_uses_the_verified_current_writer(self):
        command = '--migrate-recovery-credential-layout'
        writer,verify = mock.Mock(),mock.Mock()
        with (mock.patch.object(runtime,'_held_recovery_writer',return_value=nullcontext((writer,verify))) as held,
              redirect_stdout(io.StringIO()),redirect_stderr(io.StringIO())):
            writer.run.return_value = {'phase':'layout-rolled-back'}
            self.assertEqual(runtime.main((command,)),1)
            held.assert_called_once_with('recovery_https_install')
            writer.run.assert_called_once_with('migrate-layout',None,None,None,verify_package=verify)
            with self.assertRaises(SystemExit):
                runtime.main((command,'--https-approval-sha256',ROTATE))
            with self.assertRaises(SystemExit):
                runtime.main((command,'--host-copy-sha256',ROTATE))

    def test_runtime_adoption_uses_only_the_verified_installed_writer(self):
        command = '--adopt-recovery-runtime'
        writer,verify = mock.Mock(),mock.Mock()
        with (mock.patch.object(runtime,'_held_recovery_writer',return_value=nullcontext((writer,verify))) as held,
              redirect_stdout(io.StringIO()),redirect_stderr(io.StringIO())):
            writer.run.return_value = {'phase':'runtime-verified'}
            self.assertEqual(runtime.main((command,)),0)
            held.assert_called_once_with('recovery_https_install')
            writer.run.assert_called_once_with('adopt-runtime',None,None,None,verify_package=verify)
            with self.assertRaises(SystemExit):
                runtime.main((command,'--installer-selection','/private/foreign'))

    def test_runtime_private_renewal_uses_fixed_retained_inputs(self):
        command = '--renew-private-recovery-tls'
        writer, verify = mock.Mock(), mock.Mock()
        with (mock.patch.object(runtime,'_held_recovery_writer') as held,redirect_stdout(io.StringIO()),
              redirect_stderr(io.StringIO())):
            held.return_value.__enter__.return_value = writer,verify
            writer.run.return_value = {'phase':'private-renewal-rolled-back'}
            self.assertEqual(runtime.main((command,)),1)
            held.assert_called_once_with('recovery_https_install',retained_transport=True,private_renewal=True)
            writer.run.assert_called_once_with('renew-private',None,None,None,verify_package=verify)
            with self.assertRaises(SystemExit):
                runtime.main((command,'--https-approval-sha256',ROTATE))
            with self.assertRaises(SystemExit):
                runtime.main((command,'--renew-local-recovery-https'))

    def test_runtime_maintenance_dispatch_and_publication_hook_use_fixed_retained_package(self):
        maintainer,verify = mock.Mock(),mock.Mock()
        with (mock.patch.object(runtime,'_held_recovery_writer') as held,redirect_stdout(io.StringIO()),
              redirect_stderr(io.StringIO()) as error):
            held.return_value.__enter__.return_value = maintainer,verify
            maintainer.run.return_value = {'phase':'maintenance-renewal-pending'}
            self.assertEqual(runtime.main(('--maintain-recovery-certificates',)),1)
            held.assert_called_once_with('recovery_https_install',retained_transport=True,maintenance=True)
            maintainer.run.assert_called_once_with('maintain-certificates',None,None,None,verify_package=verify)
            with self.assertRaises(SystemExit):
                runtime.main(('--enable-recovery-certificate-maintenance','--host-copy-sha256',ROTATE))
            maintainer.run.reset_mock()
            runtime._schedule_after_publication()
            maintainer.run.assert_called_once_with('schedule-maintenance',None,None,None,verify_package=verify)
            self.assertIn('Recovery is published. Certificate maintenance needs attention.',error.getvalue())
        published = {'phase':'paired-published','operationId':INSTALL,'publicationSha256':OTHER}
        with (mock.patch.object(runtime,'_held_recovery_writer',return_value=nullcontext((maintainer,verify))),
              mock.patch.object(runtime,'_schedule_after_publication') as schedule,
              redirect_stdout(io.StringIO()) as output):
            maintainer.run.return_value = published
            self.assertEqual(runtime._run_host_activation('release-activation',INSTALL,ROTATE,OTHER,
                             request=None,packet=INSTALL,approval=OTHER),0)
            schedule.assert_called_once_with()
            self.assertEqual(decode(output.getvalue()),published)

    def test_maintenance_resumes_local_public_first_and_leaves_tailnet_public_to_legacy_timer(self):
        with tempfile.TemporaryDirectory(prefix='maintenance-pending-') as folder:
            root = Path(folder).resolve()
            (root/install.ATTACHMENT).write_bytes(b'fixture')
            runner = install.EdgeInstall(lambda:None)
            fixture = {'schema':install.BUNDLED_ATTACH_SCHEMA}
            with (mock.patch.object(install,'STATE',root),
                  mock.patch.object(recovery_sessions,'_OWNER_UID',os.getuid()),
                  mock.patch.object(install,'_maintenance_route') as route):
                calls = mock.Mock()
                runner.renew_local = calls.local
                runner.renew_private = calls.private
                calls.local.return_value = {'phase':'https-transport-verified'}
                calls.private.return_value = {'phase':'private-renewal-not-due'}
                route.return_value = fixture,install.LOCAL_REQUEST,True,False,install.BUNDLED_ATTACH_SCHEMA
                self.assertEqual(runner.maintain_certificates()['phase'],'maintenance-complete')
                self.assertEqual(calls.mock_calls,[mock.call.local(),mock.call.private()])
                calls.reset_mock()
                route.return_value = fixture,install.TAILSCALE_REQUEST,False,True,install.BUNDLED_ATTACH_SCHEMA
                self.assertEqual(runner.maintain_certificates()['phase'],'maintenance-renewal-pending')
                self.assertEqual(calls.mock_calls,[])
                route.return_value = fixture,install.TAILSCALE_REQUEST,False,False,install.BUNDLED_ATTACH_SCHEMA
                self.assertEqual(runner.maintain_certificates()['phase'],'maintenance-complete')
                self.assertEqual(calls.mock_calls,[mock.call.private()])
                calls.reset_mock()
                route.return_value = ({'schema':install.SELECTED_ATTACH_SCHEMA},install.LOCAL_REQUEST,False,False,
                                      install.SELECTED_ATTACH_SCHEMA)
                self.assertEqual(runner.maintain_certificates()['phase'],'maintenance-complete')
                self.assertEqual(calls.mock_calls,[mock.call.local()])

    def test_timer_selector_launches_the_physical_installed_package(self):
        temporary = tempfile.TemporaryDirectory(prefix='renewal-launcher-')
        self.addCleanup(temporary.cleanup)
        area = Path(temporary.name).resolve()
        release = area / 'releases' / '1.0.0'
        launch = release / 'bin' / 'orbis-sentinel'
        runtime_module = release / 'src' / 'orbis_sentinel' / 'runtime.py'
        for path in (launch, runtime_module):
            path.parent.mkdir(parents=True)
        shutil.copyfile(SOURCE / 'bin' / 'orbis-sentinel', launch)
        runtime_module.write_text(
            'import json, sys\n'
            'def main():\n'
            '    print(json.dumps({"argv": sys.argv, "isolated": sys.flags.isolated, "noCache": sys.dont_write_bytecode}))\n',
            encoding='utf-8',
        )
        current = area / 'current'
        current.symlink_to(release, target_is_directory=True)
        command = '--renew-tailscale-recovery-https'
        observed = subprocess.run(
            [sys.executable, '-I', '-B', str(current/'bin'/'orbis-sentinel'), command],
            capture_output=True, timeout=5, check=True)
        self.assertEqual(decode(observed.stdout), {
            'argv': [str(launch), command], 'isolated': 1, 'noCache': True,
        })

    def test_runtime_requires_explicit_protected_preparation_inputs(self):
        for flag, action in (('--prepare-recovery-https', 'prepare-online'),
                             ('--prepare-tailscale-recovery-https', 'prepare-tailscale')):
            command = (flag, '/private/inputs', '--installer-selection', '/private/selection',
                       '--host-copy-sha256', INSTALL)
            with mock.patch.object(runtime, '_run_https_install', return_value=0) as run:
                self.assertEqual(runtime.main(command), 0)
                run.assert_called_once_with(action, '/private/inputs', None, None,
                                            selection='/private/selection', copy_sha=INSTALL)
            with redirect_stderr(io.StringIO()):
                for args in (command[:-2], (*command, '--https-approval-sha256', OTHER),
                             (*command, '--observer-socket', '/private/socket')):
                    with self.subTest(args=args), self.assertRaises(SystemExit):
                        runtime.main(args)

    def test_runtime_local_setup_accepts_only_installer_selection_and_copy(self):
        for action in ('prepare-local', 'activate-local'):
            flag = f'--{action}-recovery-https'
            command = (flag, '--installer-selection', '/private/selection', '--host-copy-sha256', INSTALL)
            with mock.patch.object(runtime, '_run_https_install', return_value=0) as run:
                self.assertEqual(runtime.main(command), 0)
                run.assert_called_once_with(action, None, None, None, selection='/private/selection', copy_sha=INSTALL)
            with redirect_stderr(io.StringIO()):
                for args in (command[:-2], (*command, '--https-approval-sha256', OTHER),
                             (*command, '--listener-loopback-port', '9999'),
                             (flag, '--prepare-recovery-https', '/private/inputs')):
                    with self.subTest(args=args), self.assertRaises(SystemExit):
                        runtime.main(args)

    def test_dns_proof_refuses_missing_or_multiple_addresses(self):
        profile = {'origin': 'https://recovery.dashboard.test:9443', 'bind': '192.168.50.2'}
        with mock.patch.object(install, '_command', return_value=b'192.168.50.2\n') as resolve:
            install._require_recovery_dns(profile)
            self.assertEqual(resolve.call_args.args[-1], 'recovery.dashboard.test.')
        for answer in (b'', b'192.168.50.3\n', b'192.168.50.2\n2001:db8::1\n'):
            with self.subTest(answer=answer), mock.patch.object(install, '_command', return_value=answer), self.assertRaises(ValueError):
                install._require_recovery_dns(profile)


if __name__ == '__main__':
    unittest.main()
