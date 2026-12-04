"""Pure exact-template compiler: no systemd, filesystem mutation or activation."""

from dataclasses import replace
from pathlib import Path
import unittest
from unittest.mock import patch

from orbis_sentinel import recovery_secondary_units as units, recovery_secondary_credentials as credentials
from orbis_sentinel.recovery_secondary_https_namespace import NAME, namespace
from orbis_sentinel.bootstrap_source import digest, encoded


class SecondaryUnitPlanTests(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[1]
        self.templates = {name: (root/'packaging/systemd'/name).read_bytes() for name in units.PRIMARY_TEMPLATES}
        self.ns = namespace(NAME)
        self.profile = {'schema': 'orbis.sentinel-recovery-https-edge.v1',
                        'origin': 'https://recovery.example.ts.net:9443', 'bind': '127.0.0.2',
                        'allow': '127.0.0.0/8', 'upstreamPort': 19444}
        self.values = {'templates': self.templates, 'selected_namespace': self.ns,
                       'launcher': '/opt/orbis-sentinel/releases/0.1.0-dev.33/bin/orbis-sentinel',
                       'package_sha256': 'a'*64, 'reviewed_profile': encoded(self.profile),
                       'public_generation': 'b'*64, 'backend_generation': 'c'*64, 'envelope_sha256': 'd'*64}

    def plan(self, **changes):
        return units.plan(**(self.values | changes))

    def test_exact_file_unit_and_credential_contract_with_no_activation(self):
        plan = self.plan()
        self.assertEqual(len(plan['files']), 3)
        self.assertEqual(set(plan['credentialSources']), set(credentials.CREDENTIALS))
        expected_bundle = str(self.ns.state/'credential-bundles'/('d'*64))
        self.assertTrue(all(path == expected_bundle + '/' + name for name, path in plan['credentialSources'].items()))
        self.assertEqual(plan['expectedService']['DropInPaths'], '')
        self.assertEqual(plan['expectedSocket']['DropInPaths'], '/etc/systemd/system/' + self.ns.socket + '.d/10-installation.conf')
        self.assertEqual(plan['expectedSocket']['Listen'], '127.0.0.2:9443 (Stream)')
        self.assertEqual(plan['execStart'], ['/usr/bin/python3', '-I', '-B', self.values['launcher'], units.DISPATCH])
        self.assertFalse(plan['activationAuthorized'])
        self.assertFalse(plan['automaticStart'])
        for path, artifact in plan['files'].items():
            self.assertTrue(path.startswith('/etc/systemd/system/orbis-sentinel-recovery-secondary-https.'))
            self.assertEqual(artifact['mode'], 0o644)
            self.assertEqual(artifact['sha256'], digest(artifact['body'].encode('ascii')))

    def test_primary_hardening_and_protected_paths_are_preserved(self):
        plan = self.plan()
        body = plan['files'][plan['expectedService']['FragmentPath']]['body']
        profile = units._profile(body.encode())['Service']
        original = units._profile(self.templates['orbis-sentinel-recovery-https.service'])['Service']
        for name in ('DynamicUser', 'UMask', 'NoNewPrivileges', 'ProtectSystem', 'ProtectHome', 'PrivateTmp',
                     'PrivateDevices', 'ProtectKernelTunables', 'ProtectKernelModules', 'ProtectKernelLogs',
                     'ProtectControlGroups', 'ProtectHostname', 'ProtectClock', 'ProtectProc', 'SocketBindDeny',
                     'IPAddressDeny', 'IPAddressAllow', 'CapabilityBoundingSet', 'RestrictSUIDSGID', 'RestrictRealtime',
                     'LockPersonality', 'MemoryDenyWriteExecute', 'MemoryMax', 'TasksMax'):
            with self.subTest(name=name):
                self.assertEqual(profile[name], original[name])
        self.assertTrue(profile['InaccessiblePaths'][0].startswith(original['InaccessiblePaths'][0]))
        self.assertNotIn('EnvironmentFile', profile)
        self.assertEqual(profile['RestrictAddressFamilies'], ['AF_INET'])
        self.assertEqual(profile['TemporaryFileSystem'], ['/run:ro /var:ro'])
        self.assertEqual(profile['BindReadOnlyPaths'], [credentials.DIRECTORY])
        self.assertNotIn('SupplementaryGroups', profile)
        self.assertEqual(plan['expectedService']['SupplementaryGroups'], '')

    def test_unix_broker_requires_explicit_boolean_and_fixed_readonly_directory(self):
        plan = self.plan(proof_broker=True)
        body = plan['files'][plan['expectedService']['FragmentPath']]['body']
        profile = units._profile(body.encode())['Service']
        directory = '/run/orbis-sentinel-secondary-proof'
        group = 'orbis-sentinel-secondary-proof'
        self.assertEqual(profile['RestrictAddressFamilies'], ['AF_INET AF_UNIX'])
        self.assertEqual(profile['BindReadOnlyPaths'], [credentials.DIRECTORY + ' ' + directory])
        self.assertEqual(profile['SupplementaryGroups'], [group])
        self.assertEqual(plan['expectedService']['SupplementaryGroups'], group)
        self.assertEqual(plan['proofBroker'], {'path': directory + '/current.sock', 'directory': directory, 'group': group})
        for value in (1, '/tmp/foreign.sock', None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.plan(proof_broker=value)

    def test_templates_cannot_relax_or_inject_into_signed_defaults(self):
        for name in self.templates:
            changed = dict(self.templates)
            changed[name] += b'\n# unreviewed change\n'
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.plan(templates=changed)
        changed = dict(self.templates)
        changed['orbis-sentinel-recovery-https.service'] = changed['orbis-sentinel-recovery-https.service'].replace(b'ProtectSystem=strict', b'ProtectSystem=no')
        with self.assertRaises(ValueError):
            self.plan(templates=changed)

    def test_foreign_or_modified_namespace_is_refused(self):
        for changed in (None, 'primary', replace(self.ns, name='primary'),
                        replace(self.ns, state=Path('/var/lib/orbis-sentinel/recovery-https')),
                        replace(self.ns, service='foreign.service'), replace(self.ns, principal='root')):
            with self.subTest(namespace=changed), self.assertRaises(ValueError):
                self.plan(selected_namespace=changed)

    def test_launcher_is_literal_version_pinned_and_not_a_path_or_command_alias(self):
        for changed in ('/opt/orbis-sentinel/current/bin/orbis-sentinel', '/tmp/orbis-sentinel',
                        self.values['launcher'] + ' --extra', self.values['launcher'] + '\nExecStart=/bin/true',
                        '${RUNTIME}', '/opt/orbis-sentinel/releases/1.0.0/../bin/orbis-sentinel'):
            with self.subTest(launcher=changed), self.assertRaises(ValueError):
                self.plan(launcher=changed)

    def test_profile_is_exact_secondary_loopback_and_backend_remains_distinct(self):
        for changed in ({'bind': '0.0.0.0'}, {'bind': '127.0.0.1'}, {'allow': '0.0.0.0/0'},
                        {'upstreamPort': 9444}, {'upstreamPort': 9443},
                        {'origin': 'https://localhost:9443'}, {'origin': 'https://public.example:9443'}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.plan(reviewed_profile=encoded(self.profile | changed))

    def test_hashes_and_separate_generations_are_required(self):
        for name in ('package_sha256', 'public_generation', 'backend_generation', 'envelope_sha256'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.plan(**{name: 'bad'})
        with self.assertRaises(ValueError):
            self.plan(backend_generation=self.values['public_generation'])

    def test_units_have_no_application_provider_or_dns_dependencies(self):
        for broker in (False, True):
            plan = self.plan(proof_broker=broker)
            service = units._profile(plan['files'][plan['expectedService']['FragmentPath']]['body'].encode())
            self.assertEqual(service['Unit']['Requires'], [self.ns.socket])
            self.assertEqual(service['Unit']['After'], [self.ns.socket])
            for values in service['Unit'].values():
                self.assertFalse(any(name in ' '.join(values).lower() for name in ('docker', 'tailscaled', 'proxy', 'dns', 'orbis-host')))
            self.assertFalse(any('/active/' in path or 'recovery-https.env' in path for path in plan['credentialSources'].values()))

    def test_compilation_performs_no_filesystem_network_or_systemd_operation(self):
        with patch('os.open', side_effect=AssertionError('File opened')), \
             patch('subprocess.run', side_effect=AssertionError('Process started')), \
             patch('socket.socket', side_effect=AssertionError('Socket opened')):
            result = self.plan(proof_broker=True)
        self.assertEqual(result['profileSha256'], digest(encoded(self.profile)))


if __name__ == '__main__':
    unittest.main()
