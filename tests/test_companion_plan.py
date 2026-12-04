from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from orbis_sentinel import recovery_tailscale_companion_plan as companion


class CompanionPlanTests(unittest.TestCase):
    def setUp(self):
        self.binary = {'path': '/usr/sbin/tailscaled', 'sha256': 'a' * 64,
                       'bytes': 8192, 'elfMachine': 183}
        self.plan = companion.plan(self.binary, 'b' * 64)

    def vacant(self):
        return {'unit': None, 'receipt': None, 'state': None, 'runtime': None,
                'dropIns': [], 'active': False, 'unitNamespaceClean': True}

    def owned(self):
        return {'unit': {'uid': 0, 'mode': 0o644, 'regular': True,
                         'body': self.plan['files'][companion.UNIT]},
                'receipt': {'uid': 0, 'mode': 0o600, 'regular': True,
                            'body': companion.encoded(companion.ownership_record(self.plan)).decode()},
                'state': {'uid': 0, 'mode': 0o700, 'directory': True},
                'runtime': {'uid': 0, 'mode': 0o700, 'directory': True},
                'dropIns': [], 'active': True, 'unitNamespaceClean': True}

    def test_independent_fixed_daemon_without_provider_actions(self):
        unit = self.plan['files'][companion.UNIT]
        self.assertIn('--tun=userspace-networking', unit)
        self.assertIn('--socket=/run/orbis-sentinel-tailscale/tailscaled.sock', unit)
        self.assertIn('--state=/var/lib/orbis-sentinel/tailscale-companion/tailscaled.state', unit)
        self.assertIn('--port=0', unit)
        self.assertIn('--statedir=/var/lib/orbis-sentinel/tailscale-companion', unit)
        self.assertIn('\nRestart=no\n', unit)
        self.assertNotIn('[Install]', unit)
        self.assertEqual(set(self.plan['files']), {companion.UNIT})
        for forbidden in ('tailscaled.service', '/var/lib/tailscale/', '/run/tailscale/',
                          'ExecStartPost=', ' serve ', ' funnel ', ' up ', '--auth-key',
                          '--socks5-server', '--outbound-http-proxy-listen', 'ListenStream='):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, unit)
        self.assertEqual(self.plan['authentication'], 'explicit-provider-consent-required')

    def test_exact_binding_changes_with_installation_or_binary(self):
        before = companion.ownership_record(self.plan)
        for candidate in (companion.plan(self.binary, 'c' * 64),
                          companion.plan({**self.binary, 'sha256': 'd' * 64}, 'b' * 64)):
            self.assertNotEqual(before['planSha256'], companion.ownership_record(candidate)['planSha256'])

    def test_mutated_plan_cannot_be_blessed(self):
        for field, changed in (('sourceCommit', 'c' * 40), ('socket', '/run/tailscale/tailscaled.sock'),
                               ('authentication', 'automatic')):
            with self.subTest(field=field), self.assertRaises(ValueError):
                companion.ownership_record({**self.plan, field: changed})

    def test_rejects_template_injection_or_relaxed_sandbox(self):
        for changed in (companion.TEMPLATE.replace(b'User=root', b'User=nobody'),
                        companion.TEMPLATE + b'ExecStartPost=/usr/bin/false\n',
                        companion.TEMPLATE.replace(b'--absent--', b'x') + b'# extra\n',
                        companion.TEMPLATE.replace(b'PrivateDevices=yes', b'PrivateDevices=no')):
            with self.subTest(template=changed[-45:]), self.assertRaises(ValueError):
                companion.plan(self.binary, 'b' * 64, template=changed)

    def test_rejects_arbitrary_binary_and_bad_pins(self):
        for changed in ({**self.binary, 'path': '/tmp/tailscaled'},
                        {**self.binary, 'path': '/usr/sbin/tailscaled --bad'},
                        {**self.binary, 'sha256': 'bad'}, {**self.binary, 'bytes': True},
                        {**self.binary, 'elfMachine': 40}):
            with self.subTest(binary=changed), self.assertRaises(ValueError):
                companion.plan(changed, 'b' * 64)

    def test_vacant_and_exact_owned_replay(self):
        self.assertEqual(companion.inspect_existing(self.plan, self.vacant()), 'vacant')
        self.assertEqual(companion.inspect_existing(self.plan, self.owned()), 'owned-replay')
        stopped = {**self.owned(), 'active': False, 'runtime': None}
        self.assertEqual(companion.inspect_existing(self.plan, stopped), 'owned-replay')

    def test_all_partial_states_are_refused(self):
        observation = self.owned()
        for name in ('unit', 'receipt', 'state', 'runtime'):
            with self.subTest(missing=name), self.assertRaises(ValueError):
                companion.inspect_existing(self.plan, {**observation, name: None})
        for name in ('unit', 'receipt', 'state', 'runtime'):
            partial = self.vacant()
            partial[name] = observation[name]
            with self.subTest(only=name), self.assertRaises(ValueError):
                companion.inspect_existing(self.plan, partial)

    def test_foreign_units_dropins_namespace_and_directory_modes_refused(self):
        candidates = []
        for field, key, value in (('unit', 'body', '[Service]\nExecStart=/usr/bin/false\n'),
                                  ('unit', 'uid', 1000), ('receipt', 'mode', 0o644),
                                  ('state', 'mode', 0o755), ('runtime', 'directory', False)):
            observation = self.owned()
            observation[field][key] = value
            candidates.append(observation)
        candidates.extend(({**self.owned(), 'dropIns': ['foreign.conf']},
                           {**self.owned(), 'unitNamespaceClean': False}))
        for index, observation in enumerate(candidates):
            with self.subTest(index=index), self.assertRaises(ValueError):
                companion.inspect_existing(self.plan, observation)

    def test_same_unit_from_other_installation_or_binary_is_foreign(self):
        for candidate in (companion.plan(self.binary, 'c' * 64),
                          companion.plan({**self.binary, 'sha256': 'd' * 64}, 'b' * 64)):
            with self.assertRaises(ValueError):
                companion.inspect_existing(candidate, self.owned())

    def test_binary_observer_refuses_unapproved_path_before_reading(self):
        with patch.object(companion.os, 'open') as opening, self.assertRaises(ValueError):
            companion.observe_approved_binary('/tmp/tailscaled', 'a' * 64)
        opening.assert_not_called()

    def test_binary_observer_reads_exact_canonical_root_elf(self):
        body = bytearray(128)
        body[:7] = b'\x7fELF\x02\x01\x01'
        body[16:18] = (3).to_bytes(2, 'little')
        body[18:20] = (183).to_bytes(2, 'little')
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1],
                                         prefix='.companion-binary-fixture-') as directory:
            binary = Path(directory).resolve() / 'tailscaled'
            binary.write_bytes(body)
            binary.chmod(0o755)
            # Files are real. Only Root ownership and canonical vendor path are
            # substituted because this is a private macOS offline fixture.
            original_lstat = Path.lstat
            original_fstat = companion.os.fstat
            def root_info(info):
                values = list(info)
                values[4] = 0
                if companion.stat.S_ISDIR(values[0]):
                    values[0] &= ~0o022
                return companion.os.stat_result(values)
            with patch.object(companion, 'BINARY_PATHS', (str(binary),)), \
                 patch.object(companion.platform, 'machine', return_value='aarch64'), \
                 patch.object(Path, 'lstat', lambda path: root_info(original_lstat(path))), \
                 patch.object(companion.os, 'fstat', lambda fd: root_info(original_fstat(fd))):
                observed = companion.observe_approved_binary(str(binary), companion.digest(body))
                self.assertEqual(observed['elfMachine'], 183)
                with self.assertRaises(ValueError):
                    companion.observe_approved_binary(str(binary), '0' * 64)
                with patch.object(companion.platform, 'machine', return_value='x86_64'), self.assertRaises(ValueError):
                    companion.observe_approved_binary(str(binary), companion.digest(body))
                binary.chmod(0o777)
                with self.assertRaises(ValueError):
                    companion.observe_approved_binary(str(binary), companion.digest(body))
                binary.chmod(0o4755)
                with self.assertRaises(ValueError):
                    companion.observe_approved_binary(str(binary), companion.digest(body))
                binary.chmod(0o755)
                with self.assertRaises(ValueError):
                    with companion.hold_approved_binary(str(binary), companion.digest(body)) as (_, verify):
                        binary.rename(binary.with_suffix('.previous'))
                        binary.write_bytes(body)
                        binary.chmod(0o755)
                        verify()
                alias = binary.with_name('alias')
                alias.symlink_to(binary)
                with patch.object(companion, 'BINARY_PATHS', (str(alias),)), self.assertRaises(ValueError):
                    companion.observe_approved_binary(str(alias), companion.digest(body))
                with patch.object(Path, 'lstat', original_lstat), self.assertRaises(ValueError):
                    companion.observe_approved_binary(str(binary), companion.digest(body))


if __name__ == '__main__':
    unittest.main()
