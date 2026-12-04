from hashlib import sha256
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from orbis_sentinel import core_trust_bootstrap as trust


REAL_ACQUIRE_ROOTS = trust._acquire_roots


class CoreTrustStoreTests(unittest.TestCase):
    def setUp(self):
        workspace = TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.state = Path(workspace.name).resolve()
        self.store = self.state / 'core-publisher-trust'
        self.executable = self.state / 'pinned-verifier'
        self.binary = b'fixture verifier bytes'
        self.receipt = {'binarySha256': sha256(self.binary).hexdigest(), 'version': trust.VERSION}
        self.roots = b'{"tlogs":[{}],"certificateAuthorities":[{}]}\n'
        self.start_patch(patch.multiple(trust, STORE=self.store, _ROOT_UID=os.geteuid()))
        self.start_patch(patch.object(trust, '_platform', return_value='amd64'))
        self.cache = self.start_patch(patch.object(trust, '_cache_verifier',
                                                   return_value=(self.executable, self.binary, self.receipt)))
        self.acquire = self.start_patch(patch.object(trust, '_acquire_roots', return_value=self.roots))

    def start_patch(self, change):
        result = change.start()
        self.addCleanup(change.stop)
        return result

    def assert_refused_before_acquisition(self):
        with self.assertRaisesRegex(trust.TrustBootstrapError, 'could not be verified'):
            trust.provision_core_publisher_trust()
        self.acquire.assert_not_called()

    def test_first_provision_creates_store_and_reuses_existing_identity(self):
        self.assertFalse(self.store.exists())
        first = trust.provision_core_publisher_trust()
        before = self.store.stat()
        self.assertEqual((before.st_uid, stat.S_IMODE(before.st_mode)), (os.geteuid(), 0o700))
        self.assertEqual(first.trusted_roots, self.roots)
        self.assertEqual({entry.name for entry in self.store.iterdir()},
                         {'trust.lock', first.generation + '.json'})
        self.assertEqual(trust.read_core_publisher_trust(first.generation), first)
        self.acquire.assert_called_once_with(self.binary)
        self.assertEqual(trust.provision_core_publisher_trust(), first)
        self.assertEqual(self.store.stat().st_ino, before.st_ino)

    def test_offline_read_never_creates_missing_store(self):
        with self.assertRaises(trust.TrustBootstrapError):
            trust.read_core_publisher_trust('a' * 64)
        self.assertFalse(self.store.exists())
        self.acquire.assert_not_called()

    def test_previously_retained_trust_stays_bound_to_its_offline_verifier(self):
        current = trust.provision_core_publisher_trust()
        previous = {**self.receipt, 'version': trust.PREVIOUS_VERSION}
        body = trust._record(previous, self.roots)
        generation = sha256(body).hexdigest()
        retained = self.store / (generation + '.json')
        retained.write_bytes(body)
        retained.chmod(0o400)
        legacy_executable = self.state / 'previous-pinned-verifier'
        self.cache.reset_mock()
        self.cache.return_value = legacy_executable, self.binary, previous
        self.acquire.reset_mock()
        result = trust.read_core_publisher_trust(generation)
        self.assertEqual(result.verifier.executable, legacy_executable)
        self.assertEqual(retained.read_bytes(), body)
        self.cache.assert_called_once_with('amd64', version=trust.PREVIOUS_VERSION)
        self.acquire.assert_not_called()
        with self.assertRaises(trust.TrustBootstrapError):
            trust.read_core_publisher_trust(current.generation)

    def test_vendor_cache_and_executable_have_distinct_paths(self):
        self.store.mkdir(mode=0o700)

        def invoke(command, *, cwd, env, stdin, stdout, stderr, timeout, check):
            binary = Path(command[0])
            self.assertEqual(command[1:], ['attestation', 'trusted-root'])
            self.assertEqual(binary.read_bytes(), self.binary)
            self.assertEqual(stat.S_IMODE(binary.stat().st_mode), 0o500)
            self.assertEqual(binary.parent, cwd / 'bin')
            vendor_cache = Path(env['XDG_CACHE_HOME']) / 'gh' / '.sigstore' / 'root'
            vendor_cache.mkdir(parents=True)
            self.assertEqual(env['HOME'], str(cwd))
            self.assertNotIn('GH_TOKEN', env)
            self.assertNotIn('GITHUB_TOKEN', env)
            stdout.write(self.roots)

        with patch.object(trust.subprocess, 'run', side_effect=invoke):
            self.assertEqual(REAL_ACQUIRE_ROOTS(self.binary), self.roots)
        self.assertEqual(list(self.store.iterdir()), [])

    def test_rejects_unprotected_or_missing_parent(self):
        self.state.chmod(0o755)
        self.assert_refused_before_acquisition()
        self.assertFalse(self.store.exists())
        with patch.object(trust, 'STORE', self.state / 'missing' / self.store.name):
            self.assert_refused_before_acquisition()
        self.assertFalse((self.state / 'missing').exists())

    def test_rejects_symlink_at_store_path_without_creating_under_target(self):
        target = self.state / 'somewhere-else'
        target.mkdir(mode=0o700)
        self.store.symlink_to(target, target_is_directory=True)
        self.assert_refused_before_acquisition()
        self.assertTrue(self.store.is_symlink())
        self.assertEqual(list(target.iterdir()), [])

    def test_rejects_wrongly_owned_store_without_creating_lock(self):
        self.store.mkdir(mode=0o700)
        inode = self.store.stat().st_ino
        fstat = os.fstat

        def observe(fd):
            info = fstat(fd)
            if info.st_ino == inode:
                return SimpleNamespace(st_dev=info.st_dev, st_ino=info.st_ino,
                                       st_mode=info.st_mode, st_uid=os.geteuid() + 1)
            return info

        with patch.object(trust.os, 'fstat', side_effect=observe):
            self.assert_refused_before_acquisition()
        self.assertEqual(list(self.store.iterdir()), [])

    def test_rejects_incompatible_path_created_concurrently_without_changing_permissions(self):
        mkdir = os.mkdir

        def create_first(name, mode, *, dir_fd):
            self.assertEqual((name, mode), (self.store.name, 0o700))
            self.assertEqual(os.fstat(dir_fd).st_ino, self.state.stat().st_ino)
            mkdir(name, 0o755, dir_fd=dir_fd)
            self.store.chmod(0o755)
            raise FileExistsError(name)

        with patch.object(trust.os, 'mkdir', side_effect=create_first):
            self.assert_refused_before_acquisition()
        self.assertEqual(stat.S_IMODE(self.store.stat().st_mode), 0o755)
        self.assertEqual(list(self.store.iterdir()), [])
