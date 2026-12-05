"""Verify the isolated TLS health unit plan without starting a service."""

from dataclasses import replace
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from orbis_sentinel import recovery_secondary_health_units as units, recovery_secondary_pre_cas_broker as broker
from orbis_sentinel import recovery_secondary_units as templates
from orbis_sentinel.bootstrap_source import digest
from orbis_sentinel.recovery_secondary_promotion import Deployment, PromotionReview
from orbis_sentinel.recovery_secondary_tls_health import HEALTH_PORT
import test_recovery_secondary_pre_cas_broker as fixtures


class HealthUnitTests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.PreCasBrokerTests('test_actual_separately_supervised_process_receives_the_exact_identity_only_once')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.package = fixture.fixture.fixture.package
        body = dict(fixture.review)
        body.pop('schema')
        for side in ('previous', 'successor'):
            body[side] = Deployment(**body[side])
        self.review = PromotionReview(**body)
        self.expected = fixture.expected
        self.directory = fixture.source.state / 'isolated-health-test'
        self.directory.mkdir(mode=0o755)
        directory = patch.object(units, 'UNIT_ROOT', self.directory)
        directory.start()
        self.addCleanup(directory.stop)

    def test_signs_only_distinct_loopback_service_and_public_certificate(self):
        profile = units.plan(self.package, self.review, self.expected, os.getpid())
        self.assertEqual(set(profile['files']), {str(self.directory / name) for name in (units.SOCKET, units.HEALTH_SERVICE)})
        socket = templates._profile(profile['files'][str(self.directory / units.SOCKET)])
        self.assertEqual(set(socket), {'Unit', 'Socket'})
        self.assertEqual(socket['Socket']['Service'], [units.HEALTH_SERVICE])
        self.assertEqual(socket['Socket']['ListenStream'], [f'127.0.0.2:{HEALTH_PORT}'])
        self.assertEqual(socket['Socket']['ReusePort'], ['no'])
        self.assertEqual(socket['Socket']['IPAddressAllow'], ['127.0.0.0/8'])
        service = templates._profile(profile['files'][str(self.directory / units.HEALTH_SERVICE)])
        self.assertEqual(set(service), {'Unit', 'Service'})
        self.assertEqual(service['Unit']['Requires'], [units.SOCKET])
        self.assertEqual(service['Service']['ExecStart'], [' '.join(profile['execStart'])])
        self.assertEqual(service['Service']['SocketBindDeny'], ['any'])
        self.assertEqual(service['Service']['CapabilityBoundingSet'], [''])
        self.assertEqual(service['Service']['SystemCallFilter'], ['@system-service'])
        self.assertEqual(service['Service']['UnsetEnvironment'], ['MEMORY_PRESSURE_WATCH MEMORY_PRESSURE_WRITE'])
        self.assertEqual(service['Service']['Restart'], ['no'])
        self.assertEqual(service['Service']['BindReadOnlyPaths'], [units.CREDENTIALS + ' ' + units.AUTHORITY_DIRECTORY])
        contents = service['Service']['LoadCredential']
        self.assertEqual({entry.split(':')[0] for entry in contents}, {'secondary-edge-chain', 'secondary-edge-key'})
        self.assertTrue(all(self.review.successor.generation in entry for entry in contents))
        self.assertEqual(profile['reviewSha256'], self.expected)

    def test_foreign_package_review_port_and_root_pid_refuse(self):
        with self.assertRaises(ValueError):
            units.plan(self.package, self.review, '4' * 64, os.getpid())
        with self.assertRaises(ValueError):
            units.plan(self.package, self.review, self.expected, True)
        tampered = {key: body + b'# extra\n' for key, body in self.package['units'].items()}
        with self.assertRaises(ValueError):
            units.plan({**self.package, 'units': tampered}, self.review, self.expected, os.getpid())
        collision = replace(self.review, origin=f'https://recovery.example.ts.net:{HEALTH_PORT}')
        with self.assertRaises(ValueError):
            units.plan(self.package, collision, digest(collision.body()), os.getpid())

    def test_loaded_bytes_and_exact_manager_target_are_held_on_each_read(self):
        profile = units.plan(self.package, self.review, self.expected, os.getpid())
        for name, body in profile['files'].items():
            path = Path(name)
            path.write_bytes(body)
            path.chmod(0o644)
        facts = profile['expected']

        def show(unit, fields):
            self.assertEqual(set(fields), set(facts[unit]))
            return facts[unit].copy()

        with units.hold_loaded_health_units(self.package, self.review, self.expected, lambda: None, show=show) as verify:
            self.assertTrue(verify())
            with patch.dict(facts[units.SOCKET], Triggers='orbis-sentinel-recovery-secondary-https.service'):
                with self.assertRaises(ValueError):
                    verify()
        with self.assertRaises(ValueError):
            with units.hold_loaded_health_units(self.package, self.review, self.expected, lambda: None, show=show) as verify:
                (self.directory / units.SOCKET).write_bytes(b'foreign socket')
                verify()

    def test_loaded_process_combines_exact_files_manager_and_listener(self):
        profile = units.plan(self.package, self.review, self.expected, os.getpid())
        for name, body in profile['files'].items():
            path = Path(name)
            path.write_bytes(body)
            path.chmod(0o644)
        group = '/system.slice/' + units.HEALTH_SERVICE
        facts = profile['expected']
        facts[units.HEALTH_SERVICE].update(broker.HEALTH_PROFILE, MainPID='321', InvocationID='a' * 32, ControlGroup=group)
        listener = {'inode': 37, 'fd': 3, 'address': '127.0.0.2', 'port': HEALTH_PORT}

        def show(unit, fields):
            return {field: facts[unit][field] for field in fields}

        with (patch.object(broker, 'boot_identity', return_value='b' * 64),
              patch.object(broker, '_observe_process', return_value=((23, 62000, 62000, (62000,)), listener)) as read,
              units.hold_loaded_health_process(self.package, self.review, self.expected, lambda: None,
                                               show=show) as process):
            process.verify()
            self.assertEqual(process.identity.listener_inode, 37)
            read.assert_called_with('321', profile['execStart'], units.HEALTH_PRINCIPAL, group, '127.0.0.2', HEALTH_PORT)
            with patch.dict(listener, port=9443), self.assertRaises(ValueError):
                process.verify()
