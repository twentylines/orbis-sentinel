"""Verify the secondary unit watcher refuses cross-wired and replaced services."""

from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from orbis_sentinel import recovery_secondary_https_activation as activation
from orbis_sentinel import recovery_secondary_https_namespace as secondary
from orbis_sentinel import recovery_secondary_units as units
from orbis_sentinel.bootstrap_source import digest, encoded
from orbis_sentinel.recovery_https_edge import PROFILE, TAILSCALE_BIND


class SecondaryHttpsActivationTests(unittest.TestCase):
    launcher = '/opt/orbis-sentinel/releases/0.1.0-dev.34/bin/orbis-sentinel'

    def setUp(self):
        names = secondary.namespace(secondary.NAME)
        current = {'schema': PROFILE, 'origin': 'https://recovery.example.ts.net:9443', 'bind': TAILSCALE_BIND,
                   'allow': '127.0.0.0/8', 'upstreamPort': 19444}
        self.staged = secondary.StagedSecondaryHttps(names, 'a' * 64, 'b' * 64, current['origin'], current['upstreamPort'],
            'c' * 64, digest(encoded(current)), 'd' * 64, 'e' * 64, 2_000_000_000,
            public_trust_verified=True, _check=Mock())
        source = Path(__file__).resolve().parents[1] / 'packaging' / 'systemd'
        self.templates = {name: (source / name).read_bytes() for name in units.PRIMARY_TEMPLATES}
        self.profile = encoded(current)
        self.configure_plan()
        self.process = (262144, 61208, 61208, (61208,))
        self.inherited = {'inode': 123, 'fd': 3, 'address': TAILSCALE_BIND, 'port': 9443}
        self.verify_files = Mock()
        self.system = SimpleNamespace(show=lambda name, properties:
            dict({names.service: self.service, names.socket: self.socket}[name]))
        for change in (patch.object(activation.publisher, '_root'), patch.object(activation.publisher, '_tls'),
                       patch.object(activation.retained, 'boot_identity', return_value='1' * 64),
                       patch.object(activation.retained, '_read_fixed', side_effect=lambda _, path, mode:
                                    self.installed[str(path)] if mode == 0o644 else None)):
            change.start()
            self.addCleanup(change.stop)
        wire = patch.object(activation.retained, '_wire_fingerprint', return_value=self.staged.certificate_sha256)
        identity = patch.object(activation, '_observe_process',
                                side_effect=lambda *_a: (self.process, self.inherited.copy()))
        self.wire = wire.start()
        self.addCleanup(wire.stop)
        self.identity = identity.start()
        self.addCleanup(identity.stop)

    def configure_plan(self, *, broker=False):
        names = self.staged.namespace
        self.plan = units.plan(self.templates, names, self.launcher, 'f' * 64, self.profile,
                               self.staged.generation, '1' * 64, '2' * 64, proof_broker=broker)
        self.plan_sha = digest(encoded(self.plan))
        self.installed = {path: item['body'].encode('ascii') for path, item in self.plan['files'].items()}
        self.socket = {**self.plan['expectedSocket'], 'ActiveState': 'active'}
        argv = ' '.join(self.plan['execStart'])
        self.service = {**self.plan['expectedService'], 'ActiveState': 'active',
                        'ExecStart': f'{{ path=/usr/bin/python3 ; argv[]={argv} ; ignore_errors=no }}',
                        'MainPID': '1919', 'InvocationID': 'a' * 32,
                        'ControlGroup': '/system.slice/' + names.service}
    def hold(self, stage=None, plan=None):
        return activation.hold_secondary_https_activation(self.staged if stage is None else stage,
            self.plan if plan is None else plan, self.plan_sha, self.verify_files, system=self.system)

    def test_live_proof_is_bound_to_the_public_leaf_and_inherited_fd(self):
        with self.hold() as witness:
            witness.verify()
            self.assertEqual(witness.certificate_sha256, self.staged.certificate_sha256)
            self.assertEqual(witness.generation, self.staged.generation)
            self.assertEqual(witness.unit_plan_sha256, self.plan_sha)
            self.assertEqual(len(witness.observation_sha256), 64)
        self.identity.assert_called_with('1919', self.plan['execStart'], self.staged.namespace.principal,
                                         self.service['ControlGroup'], TAILSCALE_BIND, 9443)
        self.wire.assert_called_once()
        with self.assertRaises(ValueError):
            witness.verify()

    def test_staged_only_or_unverified_launcher_cannot_request_the_live_probe(self):
        altered = deepcopy(self.plan)
        altered['package']['launcher'] = '/tmp/orbis-sentinel'
        for stage, plan in ((replace(self.staged, public_trust_verified=False), self.plan), (self.staged, altered)):
            with self.subTest(launcher=plan['package']['launcher']), self.assertRaises(ValueError), self.hold(stage, plan):
                self.fail('Unverified activation was observed')
        self.wire.assert_not_called()

    def test_installed_unit_file_drift_does_not_inherit_a_verified_plan(self):
        target = self.service['FragmentPath']
        self.installed[target] += b'# unexpectedly edited\n'
        with self.assertRaises(ValueError), self.hold():
            self.fail('Edited secondary unit was accepted')
        self.wire.assert_not_called()

    def test_wrong_leaf_or_primary_descriptor_is_refused(self):
        self.wire.return_value = 'f' * 64
        with self.assertRaises(ValueError), self.hold():
            self.fail('Foreign wire certificate was accepted')
        self.wire.reset_mock()
        self.socket['FileDescriptorName'] = 'recovery-https'
        with self.assertRaises(ValueError), self.hold():
            self.fail('Primary socket was accepted')
        self.wire.assert_not_called()

    def test_replaced_pid_socket_and_service_security_are_refused(self):
        for facts, key, changed in ((self.service, 'MainPID', '1920'), (self.inherited, 'inode', 456),
                                    (self.service, 'InvocationID', 'b' * 32),
                                    (self.service, 'ControlGroup', '/elsewhere/' + self.staged.namespace.service),
                                    (self.service, 'ProtectSystem', 'no')):
            with self.subTest(key=key):
                original = facts[key]
                with self.assertRaises(ValueError), self.hold() as witness:
                    facts[key] = changed
                    witness.verify()
                facts[key] = original

    def test_process_witness_is_available_before_tls_and_expires(self):
        with activation.hold_secondary_https_process(self.staged, self.plan, self.plan_sha, self.verify_files,
                                                     system=self.system) as witness:
            identity = witness.identity
            self.assertEqual((identity.main_pid, identity.uid, identity.gid), (1919, 61208, 61208))
            self.assertEqual(identity.invocation_id, self.service['InvocationID'])
            self.assertEqual((identity.start_time_ticks, identity.supplementary_gids), (262144, (61208,)))
            self.assertEqual((identity.listener_fd, identity.listener_inode), (3, 123))
            witness.verify()
        self.wire.assert_not_called()
        with self.assertRaises(ValueError):
            witness.verify()

    def test_unchanged_manager_pid_does_not_allow_a_different_process_birth(self):
        with self.assertRaises(ValueError), activation.hold_secondary_https_process(
                self.staged, self.plan, self.plan_sha, self.verify_files, system=self.system) as witness:
            self.process = (262145, 61208, 61208, (61208,))
            witness.verify()
        self.wire.assert_not_called()

    def test_broker_plan_requires_exact_manager_and_process_group(self):
        self.configure_plan(broker=True)
        with patch.object(activation.proof, 'broker_group_id', return_value=936):
            self.process = (262144, 61208, 61208, (936, 61208))
            with self.hold() as witness:
                witness.verify()
            for groups in ((61208,), (936, 937, 61208)):
                with self.subTest(groups=groups), self.assertRaises(ValueError):
                    self.process = (262144, 61208, 61208, groups)
                    with self.hold():
                        self.fail('Unexpected effective supplementary groups were accepted')
            self.process = (262144, 61208, 61208, (936, 61208))
            self.service['SupplementaryGroups'] += ' foreign'
            with self.assertRaises(ValueError), self.hold():
                self.fail('Unexpected manager supplementary group was accepted')

    def test_default_adapter_queries_exact_secondary_manager_units(self):
        with patch.object(activation.retained.EdgeSystem, '_show', side_effect=self.system.show) as show:
            with activation.hold_secondary_https_process(
                    self.staged, self.plan, self.plan_sha, self.verify_files):
                pass
            self.assertEqual({call.args[0] for call in show.call_args_list},
                             {self.staged.namespace.service, self.staged.namespace.socket})
            show.reset_mock()
            for name in (activation.retained.SERVICE, activation.retained.SOCKET, 'unknown.service'):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    activation.SecondaryHttpsSystem().show(name, ('MainPID',))
            show.assert_not_called()


class SecondaryProcessFieldsTests(unittest.TestCase):
    status = (b'Pid:\t1919\nUid:\t61208\t61208\t61208\t61208\nGid:\t61209\t61209\t61209\t61209\n'
              b'Groups:\t61209 936 \nNoNewPrivs:\t1\n'
              + b''.join(label + b':\t' + b'0' * 16 + b'\n'
                         for label in (b'CapInh', b'CapPrm', b'CapEff', b'CapBnd', b'CapAmb')))
    process_stat = b'1919 (name ) with parenthesis) S ' + b'0 ' * 18 + b'262144 0 0\n'
    group = '/system.slice/orbis-sentinel-recovery-secondary-https.service'

    def test_reads_linux_identity_and_checks_the_systemd_cgroup(self):
        for prefix in (b'0::', b'1:name=systemd:'):
            with self.subTest(prefix=prefix):
                self.assertEqual(activation._process_fields(
                    1919, self.status, self.process_stat, prefix + self.group.encode('ascii') + b'\n', self.group),
                    (262144, 61208, 61209, (936, 61209)))

    def test_refuses_changed_credentials_privileges_process_and_cgroup(self):
        cgroups = b'0::' + self.group.encode('ascii') + b'\n'
        for status, stat, control in (
                (self.status.replace(b'61208\t61208', b'61208\t0', 1), self.process_stat, cgroups),
                (self.status.replace(b'NoNewPrivs:\t1', b'NoNewPrivs:\t0'), self.process_stat, cgroups),
                (self.status.replace(b'CapEff:\t0', b'CapEff:\t1'), self.process_stat, cgroups),
                (self.status + b'Pid:\t1919\n', self.process_stat, cgroups),
                (self.status, self.process_stat.replace(b') S ', b') Z '), cgroups),
                (self.status, self.process_stat, b'0::/system.slice/foreign.service\n')):
            with self.subTest(status=status, stat=stat, cgroups=control), self.assertRaises(ValueError):
                activation._process_fields(1919, status, stat, control, self.group)
