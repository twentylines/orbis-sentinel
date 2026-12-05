"""Exercise the actual four-file actuator under the protected promotion journal."""

from contextlib import contextmanager, redirect_stdout
import http.client
from io import StringIO
import json
from pathlib import Path
import socket
import sys
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from orbis_sentinel import recovery_backend_tls as tls, recovery_gateway as gateway
from orbis_sentinel import recovery_secondary_admission as admission, recovery_secondary_install as native
from orbis_sentinel import recovery_secondary_listener as listener, recovery_secondary_startup as startup
from orbis_sentinel import recovery_secondary_pre_cas_broker as broker, recovery_secondary_promotion as promotion
from orbis_sentinel import recovery_secondary_policy as policy
from orbis_sentinel import recovery_secondary_maintenance as maintenance, recovery_tailscale as tailscale, runtime
from orbis_sentinel import recovery_secondary_tls_health as tls_health
from orbis_sentinel.bootstrap_source import digest, encoded
from orbis_sentinel.recovery_secondary_https_namespace import NAME, namespace
import test_recovery_secondary_pre_cas_broker as fixtures
import test_recovery_secondary_backend as backend_fixtures


@unittest.skipUnless(sys.platform in ('linux', 'darwin'), 'Kernel Unix peer PID unavailable')
class NativeActuatorTests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.PreCasBrokerTests('test_joined_cas_requires_fresh_tls_and_real_mutual_tls_under_exclusive_lock')
        if self._testMethodName == 'test_actual_signed_out_https_and_local_session_survive_committed_actuator':
            class LiveBackend(backend_fixtures.SecondaryBackendTests):
                def setUp(self):
                    super().setUp()
                    self.paired, self.setup = self.prepare_live_backend()

            with patch.object(backend_fixtures, 'SecondaryBackendTests', LiveBackend):
                fixture.setUp()
        else:
            fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture = fixture
        self.source = fixture.source
        self.original = fixture.current
        self.target = promotion.Deployment(**fixture.review['successor'])
        self.source_fixture = fixture.fixture.fixture
        self.unit_root = self.source_fixture.unit_root
        self.service = self.unit_root / namespace(NAME).service
        self.active = True
        self.events = []
        self.manager = SimpleNamespace(locate_units=lambda _: None, state=self.state, stop=self.stop, reload=self.reload)
        self.stable = {Path(name): (Path(name).stat().st_ino, Path(name).read_bytes())
                       for name in self.source_fixture.natives[self.original.operation][0]['files']
                       if Path(name) != self.service}
        boot = self.unit_root / native.BOOT
        self.stable[boot] = boot.stat().st_ino, boot.read_bytes()
        self.mutable = {path: path.read_bytes() for path in (
            self.service, self.source_fixture.install / native.INTENT, self.source_fixture.install / native.BOOT_INTENT,
            fixture.pointer)}

    def state(self, name):
        return {'LoadState': 'loaded', 'FragmentPath': str(self.unit_root / name), 'DropInPaths': '',
                'ActiveState': 'active' if self.active and name == self.service.name else 'inactive',
                'NeedDaemonReload': 'no'}

    def stop(self, name):
        self.assertEqual(name, self.service.name)
        self.events.append(('stop', name))
        self.active = False

    def reload(self):
        self.events.append(('reload',))

    def worker(self, review, verify):
        selected = admission._canonical(self.fixture.pointer.read_bytes())['operationId']
        self.fixture.current = self.original if selected == self.original.operation else self.target
        return self.fixture.journal_worker(review, verify)

    def apply(self):
        with patch.object(tls_health, 'observe_tls_health', return_value=self.fixture.review['successor']['certificate_sha256']):
            return promotion.prepare_proved_secondary_promotion(self.target.operation, self.fixture.expected,
                package=self.source_fixture.package, verify_package=lambda: True, verify_forward=lambda: True,
                inspect_primary_scope=lambda: (self.source.primary, self.source_fixture.scope),
                policy_bytes=self.source.effective_policy._configuration, hold_worker=self.worker,
                promote=True, healthy_incumbent=lambda _: True, native_system=self.manager)

    def assert_stable(self):
        self.assertEqual({path: (path.stat().st_ino, path.read_bytes()) for path in self.stable}, self.stable)

    def test_actual_exact_replacements_commit_and_ordinary_pair_opens(self):
        result = self.apply()
        self.assertEqual(result.phase, 'committed')
        self.assertTrue(all(path.read_bytes() != old for path, old in self.mutable.items()))
        self.assertEqual(admission.active_pair_generation(), self.source.fixture.pair.pair_id)
        self.assert_stable()
        self.assertEqual(self.events, [('stop', self.service.name), ('reload',)])
        self.assertEqual(self.apply(), result)
        self.assertEqual(self.events, [('stop', self.service.name), ('reload',)])

    def run_installed(self, *, change_policy=False, review_sha=None):
        primary = SimpleNamespace(inspect_local_startup_owner=lambda: self.source.primary,
                                  inspect_local_startup_scope=lambda: (self.source.primary, self.source_fixture.scope))
        root = self.source.state / 'policy-root'
        root.mkdir(mode=0o700)
        config = self.source.effective_policy
        self.source.write(root / 'verification.json', config._configuration)
        self.source.write(root / 'policy-token', b'synthetic-placeholder')
        startup_checks, live_policy_checks, resumes = [], [], []

        @contextmanager
        def packages():
            yield primary, self.source_fixture.package, lambda: True

        def current_policy(*_):
            with admission.PrivateDirectory(admission.STORE) as store:
                selected = promotion._link(store, 'active')[0]
                live_policy_checks.append(selected)
                return '0' * 64 if change_policy and selected == self.target.operation else config.policy_sha256

        def resume(package, verify, *, resume, host_scope):
            self.assertTrue(resume)
            self.assertEqual(package, self.source_fixture.package)
            self.assertEqual(host_scope, self.source_fixture.scope)
            with admission._hold_selected() as (transport, _, check):
                resumes.append(transport.admission.receipt_sha256)
                verify()
                check()

        @contextmanager
        def current_route(**_):
            with (startup._held_startup_selection() as (selected, launch, review, _, verify),
                  admission._hold_selected() as (transport, _, verify_admission)):
                expected = {side.operation: side.admission_sha256 for side in (self.original, self.target)}
                self.assertEqual(expected[selected['operationId']], transport.admission.receipt_sha256)
                startup_checks.append(selected['operationId'])
                staged = SimpleNamespace(certificate_sha256=launch['publicCertificateSha256'])
                yield selected, review, staged, None, None, None
                verify()
                verify_admission()

        checks = promotion.prepare_proved_secondary_promotion
        with (patch.object(maintenance, '_hold_runtime', packages), patch.object(maintenance.relay, 'INPUTS', root),
              patch.object(startup, '_hold_secondary_startup', current_route),
              patch.object(native, 'install_secondary_native', side_effect=resume),
              patch.object(native, '_signed_out_secondary') as signed_out, patch.object(tailscale, 'SOCKET_DIR', root),
              patch.object(tailscale, '_policy_credential', return_value=lambda: 'synthetic-read-only'),
              patch.object(tailscale, '_observe_node', return_value=(True, ('100.64.0.2',), 'synthetic-node')),
              patch.object(tailscale, '_verify_control_node'),
              patch.object(tailscale, '_node_observation_sha256', return_value=config.node_sha256),
              patch.object(tailscale, '_verify_active_policy', side_effect=current_policy),
              patch.object(tls_health, 'observe_tls_health', return_value=self.target.certificate_sha256),
              patch.object(promotion, 'prepare_proved_secondary_promotion', side_effect=lambda *args, **kwargs:
                           checks(*args, **kwargs, hold_worker=self.worker, native_system=self.manager)),
              redirect_stdout(StringIO()) as out):
            result = runtime.main(['--promote-secondary-certificate-successor', self.target.operation,
                                   self.fixture.expected if review_sha is None else review_sha])
        return result, out.getvalue(), signed_out.call_count, startup_checks, live_policy_checks, resumes

    def test_installed_command_rechecks_provider_inside_cas_and_normal_path_after_lease(self):
        status, output, ordinary, startup_checks, policy_checks, resumes = self.run_installed()
        self.assertEqual((status, json.loads(output), ordinary, startup_checks),
                         (0, {'phase': 'committed', 'reviewSha256': self.fixture.expected}, 1,
                          [self.target.operation]))
        self.assertIn(self.original.operation, policy_checks)
        self.assertIn(self.target.operation, policy_checks)
        self.assertEqual(resumes, [self.target.admission_sha256])
        self.assert_stable()

    def test_installed_command_rolls_back_when_post_cas_provider_revision_changes(self):
        status, output, ordinary, startup_checks, policy_checks, resumes = self.run_installed(change_policy=True)
        self.assertEqual((status, json.loads(output), ordinary, startup_checks),
                         (1, {'phase': 'rolled-back', 'reviewSha256': self.fixture.expected}, 1,
                          [self.original.operation]))
        self.assertIn(self.target.operation, policy_checks)
        self.assertEqual(resumes, [self.original.admission_sha256])
        self.assertEqual({path: path.read_bytes() for path in self.mutable}, self.mutable)
        self.assert_stable()

    def test_installed_command_refuses_mismatched_approval_before_provider_or_write(self):
        self.assertEqual(self.run_installed(review_sha='0' * 64), (1, '', 0, [], [], []))
        self.assertEqual({path: path.read_bytes() for path in self.mutable}, self.mutable)
        self.assertEqual(self.events, [])

    def test_existing_cadence_queues_only_the_exact_loaded_fixed_service(self):
        templates = Path(__file__).parents[1] / 'packaging' / 'systemd'
        package = {**self.source_fixture.package, maintenance.TEMPLATE: (templates / maintenance.UNIT).read_bytes()}
        self.assertFalse(maintenance.request_maintenance({}, lambda: self.fail('Legacy route requested a new service')))
        maintenance.schedule_owner(package, lambda: True, system=self.manager)
        installed = self.unit_root / maintenance.UNIT
        self.assertIn(maintenance.COMMAND.encode(), installed.read_bytes())
        self.assertEqual(list(self.unit_root.glob('*secondary-certificate-maintenance.timer')), [])
        with patch.object(native.retained, '_command') as command:
            self.assertTrue(maintenance.request_maintenance(package, lambda: True, system=self.manager))
            command.assert_called_once_with(native.retained.SYSTEMCTL, 'start', '--no-block', maintenance.UNIT)
            command.reset_mock()
            installed.write_bytes(b'Foreign native unit\n')
            with self.assertRaises(ValueError):
                maintenance.request_maintenance(package, lambda: True, system=self.manager)
            command.assert_not_called()
        self.assertEqual(installed.read_bytes(), b'Foreign native unit\n')

    def test_existing_cadence_resumes_durable_intent_before_requesting_another_certificate(self):
        replace = native.retained._replace_layout_file
        receipt = self.source_fixture.install / native.INTENT

        def interrupt(staged, current, *options):
            if current == receipt:
                raise fixtures.InterruptedPublication
            return replace(staged, current, *options)

        with (patch.object(native.retained, '_replace_layout_file', side_effect=interrupt),
              self.assertRaises(fixtures.InterruptedPublication)):
            self.apply()
        self.assertEqual(maintenance._interrupted_promotion(), (self.target.operation, self.fixture.expected))
        local = SimpleNamespace(_package=lambda: source())

        @contextmanager
        def source():
            yield self.source_fixture.package, lambda: True

        @contextmanager
        def runtime_package():
            yield local, self.source_fixture.package, lambda: True

        with (patch.object(maintenance, '_hold_runtime', runtime_package),
              patch.object(maintenance, '_verify_owner') as owner,
              patch.object(maintenance, '_capable', return_value=True),
              patch.object(startup, 'stage_secondary_public_renewal') as stage,
              patch.object(maintenance, 'promote_approved', return_value={'phase': 'committed'}) as promote):
            self.assertEqual(maintenance.maintain_approved(), {'phase': 'committed'})
            owner.assert_called_once()
            stage.assert_not_called()
            promote.assert_called_once_with(self.target.operation, self.fixture.expected)
        self.assertEqual(self.apply().phase, 'committed')
        self.assertIsNone(maintenance._interrupted_promotion())

    def test_interruption_between_files_recovers_the_exact_intent(self):
        replace = native.retained._replace_layout_file
        native_receipt = self.source_fixture.install / native.INTENT

        def interrupt(staged, current, *options):
            if current == native_receipt:
                raise fixtures.InterruptedPublication
            return replace(staged, current, *options)

        with (patch.object(native.retained, '_replace_layout_file', side_effect=interrupt),
              self.assertRaises(fixtures.InterruptedPublication)):
            self.apply()
        self.assertNotEqual(self.service.read_bytes(), self.mutable[self.service])
        self.assertEqual(self.fixture.pointer.read_bytes(), self.mutable[self.fixture.pointer])
        self.assertEqual(self.fixture.fixture.held.lstat().st_ino, self.fixture.old_admission_inode)
        self.assertEqual(self.apply().phase, 'committed')
        self.assertFalse(native_receipt.with_name('.' + native_receipt.name + '.renewal-stage').exists())
        self.assert_stable()

    def test_wrong_post_cas_pair_restores_exact_prior_files(self):
        with patch.object(broker, 'verify_renewal_pair_tls', return_value=False):
            result = self.apply()
        self.assertEqual(result.phase, 'rolled-back')
        self.assertEqual({path: path.read_bytes() for path in self.mutable}, self.mutable)
        self.assertEqual(self.fixture.fixture.held.readlink(), self.fixture.old_admission)
        self.assert_stable()
        self.assertFalse(any(path.with_name('.' + path.name + '.renewal-stage').exists() for path in self.mutable))

    def test_unrelated_runtime_file_change_refuses_before_touching_any_owner(self):
        fixed = next(iter(self.stable))
        fixed.write_bytes(b'unrelated foreign edit')
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual(fixed.read_bytes(), b'unrelated foreign edit')
        self.assertEqual({path: path.read_bytes() for path in self.mutable}, self.mutable)
        self.assertEqual(self.events, [])

    def test_effective_policy_projects_exact_committed_edge_only(self):
        configuration = self.source.effective_policy._configuration
        pair = self.source.fixture.pair.pair_sha256
        with patch.object(tls_health, 'observe_tls_health', return_value=self.target.certificate_sha256):
            self.fixture.prepare(self.fixture.journal_worker)
        review = (self.fixture.fixture.admission_directory / 'review.json').read_bytes()
        with self.assertRaises((ValueError, OSError)), policy.hold_reviewed_configuration(configuration, review, pair):
            self.fail('An uncommitted successor gained effective policy')

        self.assertEqual(self.apply().phase, 'committed')
        current = admission._canonical(review)
        with policy.hold_reviewed_configuration(configuration, review, pair) as (effective, _, _, verify):
            self.assertEqual(digest(encoded(effective)), current['policyConfigurationSha256'])
            self.assertEqual(effective['edge']['certificateSha256'], self.target.certificate_sha256)
            initial = admission._canonical(configuration)
            self.assertEqual({key: value for key, value in effective.items() if key != 'edge'},
                             {key: value for key, value in initial.items() if key != 'edge'})
            verify()

        altered = {**initial, 'edge': effective['edge']}
        with self.assertRaises(ValueError), policy.hold_reviewed_configuration(encoded(altered), review, pair):
            self.fail('A modified original stage was accepted')
        administrator = next(iter(initial['administratorIds']))
        altered = {**initial, 'administratorIds': {**initial['administratorIds'], administrator: 98765}}
        with self.assertRaises(ValueError), policy.hold_reviewed_configuration(encoded(altered), review, pair):
            self.fail('An altered administrator scope was accepted')

    def test_actual_signed_out_https_and_local_session_survive_committed_actuator(self):
        backend = self.source.fixture
        paired, setup = backend.paired, backend.setup
        configuration = self.source.effective_policy._configuration

        @contextmanager
        def current():
            with startup._held_startup_selection() as (_, launch, _, review, verify_launch):
                with policy.hold_reviewed_configuration(configuration, review, launch['backendPairSha256']) as (
                        _, _, _, verify_policy):
                    def observe():
                        verify_launch()
                        verify_policy()
                        return admission.CurrentSecondaryProvision(review, launch['backendPairSha256'])

                    yield observe

        paired.store.close()
        paired.store = paired.open(lambda: admission.hold_active(current))
        local = paired.login()
        self.assertEqual(self.apply().phase, 'committed')
        selected, receipt = admission.active_pair_selection()
        with listener.SecondaryRecoveryHTTPServer(sessions=paired.store, setup=setup, verify_current=current,
                generation=selected, selection_sha256=receipt, status=lambda: None,
                key_verification=threading.BoundedSemaphore(1)) as server:
            thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01})
            thread.start()
            try:
                with socket.create_connection(('127.0.0.1', backend.port), timeout=4) as raw:
                    with backend.client().wrap_socket(raw, server_hostname=tls.backend_server_name(selected)) as wire:
                        request = http.client.HTTPConnection('127.0.0.1', backend.port, timeout=4)
                        request.sock = wire
                        request.request('GET', gateway.API + '/session', headers={'Host': backend.lease.origin.removeprefix('https://')})
                        result = request.getresponse()
                        self.assertEqual((result.status, result.read()), (200, b'{"authenticated":false}'))
                self.assertEqual(paired.check_session(local)['method'], 'recovery-key')
            finally:
                server.shutdown()
                thread.join()
