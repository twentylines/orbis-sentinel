from contextlib import contextmanager
from types import SimpleNamespace
import stat
import unittest
from unittest.mock import Mock, call, patch

from orbis_sentinel import recovery_secondary_health_entry as entry


ERROR = 'The protected bootstrap source requires reconciliation.'


def directory(mode=0o700, **changes):
    fields = dict(st_dev=10, st_ino=20, st_mode=stat.S_IFDIR | mode, st_uid=0, st_gid=0,
                  st_nlink=2, st_size=20, st_mtime_ns=10, st_ctime_ns=10)
    return SimpleNamespace(**(fields | changes))


class HealthStagingTests(unittest.TestCase):
    @contextmanager
    def platform(self, *, starting=None, after_sleep=None, writable=False, mounted=True):
        fixture = SimpleNamespace(node=starting or directory(), named_node=None, clock=0.0)
        fixture.os = fake_os = Mock(O_PATH=0x200000, ST_RDONLY=1)
        fake_os.open.side_effect = [21, 22, 23]
        fake_os.path.realpath.side_effect = lambda path: path
        fake_os.path.samestat.side_effect = lambda a, b: (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)
        fake_os.fstat.side_effect = lambda fd: fixture.node
        fake_os.lstat.side_effect = lambda path: fixture.named_node or fixture.node
        fake_os.fstatvfs.return_value = SimpleNamespace(f_flag=0 if writable else 1)
        fixture.time = fake_time = Mock()
        fake_time.monotonic.side_effect = lambda: fixture.clock

        def sleep(delay):
            fixture.clock += delay
            if after_sleep:
                after_sleep(fixture)

        fake_time.sleep.side_effect = sleep
        with (patch.object(entry, 'os', fake_os), patch.object(entry, 'time', fake_time),
              patch.object(entry, 'mount_id', side_effect=lambda fd: 11 if mounted and fd != 21 else 10)):
            yield fixture

    def test_acl_publication_opens_original_directory_once(self):
        def publish(fixture):
            fixture.node = directory(mode=0o750, st_ctime_ns=20)

        with self.platform(after_sleep=publish) as fixture:
            with entry._authority_directory() as descriptor:
                self.assertEqual(descriptor, 23)
                fixture.os.close.assert_not_called()
            fixture.time.sleep.assert_called_once_with(entry._STAGING_POLL)
            self.assertEqual(fixture.os.open.call_args_list, [
                call('/run', entry._DIR_OPEN),
                call(entry.AUTHORITY_DIRECTORY, entry._DIR_OPEN | fixture.os.O_PATH),
                call('.', entry._DIR_OPEN, dir_fd=22),
            ])
            self.assertEqual(fixture.os.close.call_args_list, [call(23), call(22), call(21)])

    def test_unchanged_root_only_directory_wait_has_fixed_deadline(self):
        with self.platform() as fixture:
            with self.assertRaisesRegex(ValueError, ERROR), entry._authority_directory():
                self.fail('unexpected opened directory')
            self.assertAlmostEqual(fixture.clock, entry._STAGING_WAIT)
            self.assertLessEqual(fixture.time.sleep.call_count, 61)
            self.assertEqual(fixture.os.open.call_count, 2)
            self.assertEqual(fixture.os.close.call_args_list, [call(22), call(21)])

    def test_foreign_writable_unmounted_or_symlink_refuses_without_wait(self):
        paths = (
            {'starting': directory(0o770)}, {'starting': directory(st_uid=500)},
            {'starting': directory(st_mode=stat.S_IFLNK | 0o700)},
            {'writable': True}, {'mounted': False},
        )
        for values in paths:
            with self.subTest(values=tuple(values)), self.platform(**values) as fixture:
                with self.assertRaisesRegex(ValueError, ERROR), entry._authority_directory():
                    self.fail('unexpected opened directory')
                fixture.time.sleep.assert_not_called()

    def test_replacement_or_modified_staging_never_retries(self):
        updates = (
            {'node': directory(st_ctime_ns=12)},
            {'node': directory(mode=0o750, st_mtime_ns=12, st_ctime_ns=12)},
            {'named_node': directory(st_ino=99)},
        )
        for values in updates:
            def mutate(fixture):
                for field, value in values.items():
                    setattr(fixture, field, value)

            with self.subTest(values=values), self.platform(after_sleep=mutate) as fixture:
                with self.assertRaisesRegex(ValueError, ERROR), entry._authority_directory():
                    self.fail('unexpected opened directory')
                fixture.time.sleep.assert_called_once()
                self.assertEqual(fixture.os.open.call_count, 2)

    def test_ready_but_wrong_acl_open_failure_is_not_retried(self):
        with self.platform(starting=directory(mode=0o750)) as fixture:
            fixture.os.open.side_effect = [21, 22, PermissionError('foreign ACL')]
            with self.assertRaises(PermissionError), entry._authority_directory():
                self.fail('unexpected opened directory')
            fixture.time.sleep.assert_not_called()

    def test_ready_endpoint_validation_errors_are_not_retried(self):
        with self.platform(starting=directory(mode=0o750)) as fixture:
            with self.assertRaisesRegex(ValueError, ERROR), entry._authority_directory():
                entry.fail()
            fixture.time.sleep.assert_not_called()
            self.assertEqual(fixture.os.close.call_args_list, [call(23), call(22), call(21)])
