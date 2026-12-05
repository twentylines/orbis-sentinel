"""Verify the native comparison using actual protected journal and rendered file bytes."""

from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from orbis_sentinel import recovery_secondary_admission as admission
from orbis_sentinel import recovery_secondary_broker as broker
from orbis_sentinel import recovery_secondary_install as native
from orbis_sentinel import recovery_secondary_promotion as promotion
from orbis_sentinel import recovery_secondary_startup as startup
from orbis_sentinel import recovery_secondary_units as units
from orbis_sentinel import recovery_tailscale_units as relay_units
from orbis_sentinel.bootstrap_source import digest, encoded
from orbis_sentinel.recovery_secondary_https_namespace import NAME, namespace
import secondary_promotion_fixtures as observation
import test_recovery_secondary_promotion as journal_fixture


class NativePromotionObservationTests(unittest.TestCase):
    def setUp(self):
        fixture = journal_fixture.PromotionJournalTests('test_healthy_promotion_commits_exact_pointer_and_replays_without_native_effects')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture = fixture
        self.source = fixture.source
        self.unit_root = self.source.state / 'unit-files'
        self.install = self.source.state / 'native-install'
        for path in (self.unit_root, self.install, self.unit_root / relay_units.BOOT_WANTS):
            path.mkdir(mode=0o700)
        for module, name, value in ((native.retained, 'UNIT_ROOT', self.unit_root),
                                    (units, 'UNIT_DIRECTORY', str(self.unit_root)),
                                    (broker, 'UNIT_DIRECTORY', str(self.unit_root))):
            patcher = patch.object(module, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        templates = Path(__file__).resolve().parents[1] / 'packaging/systemd'
        launcher = '/opt/orbis-sentinel/releases/' + self.source.package['version'] + '/bin/orbis-sentinel'
        self.package = {'binding': self.source.package, 'launcher': launcher,
                        'units': {name: (templates / name).read_bytes() for name in units.PRIMARY_TEMPLATES},
                        'relayTemplates': {name: (templates / name).read_bytes()
                                           for name in (*relay_units.NAMES, relay_units.BOOT)}}
        self.scope = '2' * 64
        self.records = {}
        self.natives = {}
        previous, successor = (self.render(side) for side in (fixture.review.previous, fixture.review.successor))
        self.review = replace(fixture.review, previous=previous, successor=successor)
        self.manager = Mock()
        self.manager.state.return_value = {'LoadState': 'loaded', 'NeedDaemonReload': 'no', 'DropInPaths': '',
                                           'FragmentPath': str(self.unit_root / native.BOOT)}
        self.edge_system = Mock()
        self.edge_system.show.side_effect = self.unit_properties
        self.running = False

    def write(self, path, body, mode=0o600):
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(body)
        path.chmod(mode)

    def render(self, deployment):
        state = self.source.state
        authorizations = state / 'launch-authorizations'
        directory = self.source.lease.directory.parent / deployment.operation
        approval_bytes, review_bytes = (directory / 'approval.json').read_bytes(), (directory / 'review.json').read_bytes()
        approval, _ = admission._approval_parts(deployment.operation, review_bytes, approval_bytes, digest(approval_bytes))
        observation_review = native.retained._canonical(review_bytes)
        first_launch = native.retained._canonical(
            (authorizations / (self.fixture.review.previous.operation + '.json')).read_bytes())
        launch = {**first_launch, 'operationId': deployment.operation, 'approvalSha256': approval.approval_sha256,
                  'reviewSha256': digest(review_bytes), 'publicGeneration': deployment.generation,
                  'publicStageSha256': deployment.stage_sha256, 'publicCertificateSha256': deployment.certificate_sha256}
        body = encoded(launch)
        envelope = encoded({'fixture': deployment.operation})
        selection = {'schema': startup.SELECTION, 'operationId': deployment.operation,
                     'approvalSha256': approval.approval_sha256, 'launchSha256': digest(body),
                     'packageBinding': self.source.package, 'envelopeSha256': digest(envelope)}
        edge = startup._plan(self.package, launch, selection, observation_review['tailscaleProfile'])
        selection['unitPlanSha256'] = digest(encoded(edge))
        plan = native._native_plan(self.package, selection, launch, observation_review, host_scope=self.scope)
        boot, boot_record = native._boot_plan(self.package, selection, host_scope=self.scope)
        self.write(authorizations / (deployment.operation + '.json'), body)
        for name, path in edge['credentialSources'].items():
            self.write(Path(path), envelope if name == 'secondary-backend-envelope' else name.encode())
        self.records[deployment.operation] = selection, edge
        self.natives[deployment.operation] = plan, boot, boot_record
        return replace(deployment, launch_sha256=digest(body), native_sha256=digest(encoded(plan)))

    def install_exact(self, deployment):
        plan, boot, boot_record = self.natives[deployment.operation]
        self.current = deployment
        self.write(self.source.state / 'launch-authorizations' / startup.SELECTION_FILE,
                   encoded(self.records[deployment.operation][0]))
        for filename, file in plan['files'].items():
            self.write(Path(filename), file['body'].encode(), 0o644)
        boot_file = self.unit_root / native.BOOT
        self.write(boot_file, boot, 0o644)
        link = self.unit_root / relay_units.BOOT_WANTS / native.BOOT
        if not link.is_symlink():
            link.symlink_to(boot_file)
        self.write(self.install / native.INTENT, encoded(
            {'schema': native.SCHEMA, 'operationId': deployment.operation, 'planSha256': deployment.native_sha256}))
        self.write(self.install / native.BOOT_INTENT, boot_record)

    def unit_properties(self, name, properties):
        _, edge = self.records[self.current.operation]
        ns = namespace(NAME)
        if name == ns.service:
            result = {**edge['expectedService'], 'ActiveState': 'active' if self.running else 'failed',
                      'MainPID': '321' if self.running else '0'}
        else:
            self.assertEqual(name, ns.socket)
            result = {**edge['expectedSocket'], 'ActiveState': 'active'}
        return {name: result[name] for name in properties}

    def observe(self):
        return observation.observe_native_promotion(
            self.review, digest(self.review.body()), package=self.package, verify_package=lambda: True,
            verify_authority=lambda: True, inspect_primary_scope=lambda: (self.source.primary, self.scope),
            policy_bytes=self.source.effective_policy._configuration, system=self.manager,
            observation_system=self.edge_system)

    def test_compares_both_signed_plans_under_one_admission_and_refuses_mixed_files(self):
        self.install_exact(self.review.previous)
        self.assertEqual(self.observe(), self.review.previous)
        self.install_exact(self.review.successor)
        self.assertEqual(self.observe(), self.review.successor)
        plan = self.natives[self.review.previous.operation][0]
        service = self.unit_root / namespace(NAME).service
        self.write(service, plan['files'][str(service)]['body'].encode(), 0o644)
        with self.assertRaises(ValueError):
            self.observe()

    def test_running_observation_requires_the_matching_loaded_credential_bundle(self):
        self.install_exact(self.review.previous)
        self.running = True

        @contextmanager
        def process(*_args, **_kw):
            yield SimpleNamespace(identity=SimpleNamespace(main_pid=321))

        with (patch.object(observation, '_hold_native_secondary_process', process),
              patch.object(observation, '_loaded_credentials') as loaded):
            self.assertEqual(self.observe(), self.review.previous)
            path, expected = loaded.call_args.args
            self.assertEqual(path, Path('/proc/321/root/run/credentials') / namespace(NAME).service)
            self.assertEqual(expected['secondary-backend-envelope'],
                             self.records[self.review.previous.operation][0]['envelopeSha256'])
            loaded.side_effect = ValueError('Running credentials do not match the selected bundle')
            with self.assertRaises(ValueError):
                self.observe()

    def test_readonly_loaded_files_are_checked_by_bytes_and_never_follow_links(self):
        directory = self.source.state / 'loaded-credentials'
        profile = directory / 'secondary-edge-profile'
        expected = {profile.name: digest(b'approved exact fixture bytes')}
        self.write(profile, b'approved exact fixture bytes')
        with patch.object(observation.os, 'fstatvfs', return_value=SimpleNamespace(f_flag=observation.os.ST_RDONLY)):
            observation._loaded_credentials(directory, expected)
            self.write(profile, b'changed content')
            with self.assertRaises(ValueError):
                observation._loaded_credentials(directory, expected)
            profile.unlink()
            profile.symlink_to(self.source.old / 'profile.json')
            with self.assertRaises(OSError):
                observation._loaded_credentials(directory, expected)

    def test_real_journal_restores_byte_matched_inactive_old_plan_after_expiry(self):
        self.install_exact(self.review.previous)
        fixture = self.fixture
        fixture.review = self.review
        fixture.expected = digest(self.review.body())
        fixture.owner.current = self.review.previous
        fixture.owner.observe = self.observe
        fixture.owner.after_switch = self.install_exact
        expiry = native.retained._certificate_expiry(self.source.old_chain)
        now = [expiry - 1]

        def health(target):
            if (target == self.review.successor
                    and fixture.active_operation() == self.review.successor.operation):
                now[0] = expiry
                return False
            return True

        fixture.owner.health = health
        with patch.object(promotion, 'time', side_effect=lambda: now[0]):
            result = fixture.apply()
            self.assertEqual(result.phase, 'rolled-back-unavailable')
            self.assertEqual(fixture.apply(), result)
        self.assertEqual(fixture.active_operation(), self.review.previous.operation)
        self.assertEqual(self.observe(), self.review.previous)
        self.assertEqual(fixture.owner.effects, [self.review.successor.operation, self.review.previous.operation])
