from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
import errno
from io import StringIO
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import ANY, Mock, mock_open, patch

from orbis_sentinel import recovery_secondary_health_entry as entry, runtime


STAGE = 'a' * 64
LAUNCHER = '/opt/orbis-sentinel/releases/0.1.0-dev.35/bin/orbis-sentinel'
ERROR = 'The protected bootstrap source requires reconciliation.'
PID = 41
ROOT = 18
DYNAMIC_ID = 61234


def status():
    fields = {key: b'0000000000000000' for key in entry._CAPABILITIES}
    identity = str(DYNAMIC_ID).encode()
    fields.update({b'Uid': b' '.join([identity] * 4), b'Gid': b' '.join([identity] * 4),
                   b'Groups': identity, b'NoNewPrivs': b'1', b'Seccomp': b'2'})
    return b''.join(key + b':\t' + value + b'\n' for key, value in fields.items())


class HealthEntryTests(unittest.TestCase):
    def test_runtime_dispatches_exact_inputs_alone(self):
        with (patch.object(entry, '_activation_environment', return_value=DYNAMIC_ID),
              patch.object(entry, '_run') as operation):
            self.assertEqual(runtime.main([entry.MODE, STAGE, str(ROOT)]), 0)
            operation.assert_called_once_with(STAGE, ROOT, DYNAMIC_ID, ANY)

    def test_worker_diagnostic_contains_only_fixed_stage_and_errno(self):
        def activate(mark):
            mark('activation-environment')
            raise OSError(errno.EACCES, 'private-value')

        with (patch.object(entry, '_activation_environment', side_effect=activate),
              redirect_stderr(StringIO()) as output):
            self.assertEqual(entry.run([entry.MODE, STAGE, str(ROOT)]), 1)
        self.assertEqual(output.getvalue(), 'Native health worker refused at activation-environment (EACCES).\n')

    def test_credential_diagnostic_distinguishes_missing_store_inventory_path_and_fdinfo(self):
        listener = Mock()
        listener.__enter__ = Mock(return_value=listener)
        listener.__exit__ = Mock(return_value=False)
        listener.fileno.return_value = 3
        identity = object()
        private_error = FileNotFoundError(errno.ENOENT, 'private-value')
        for step, stage in (
                ('open', 'credential-open'), ('inventory', 'credential-inventory'),
                ('stat', 'credential-canonical-path'), ('fdinfo', 'credential-fdinfo')):
            system = Mock()
            system.getpid.return_value = PID
            system.open.return_value = 37
            system.path.realpath.return_value = entry.CREDENTIALS
            with (self.subTest(step=step), patch.object(entry, 'os', system),
                  patch.object(entry.socket, 'socket', return_value=listener),
                  patch.object(entry, '_activation_environment', return_value=DYNAMIC_ID),
                  patch.object(entry, '_record_listener'),
                  patch.object(entry, '_directory', return_value=identity) as inventory,
                  patch.object(entry, 'seal', return_value=identity),
                  patch.object(entry, 'mount_id', return_value=11) as fdinfo,
                  patch.object(entry, '_authority_directory') as authority,
                  redirect_stderr(StringIO()) as output):
                operation = {'open': system.open, 'inventory': inventory, 'stat': system.stat, 'fdinfo': fdinfo}
                operation[step].side_effect = private_error
                self.assertEqual(entry.run([entry.MODE, STAGE, str(ROOT)]), 1)
                authority.assert_not_called()
                self.assertEqual(output.getvalue(), f'Native health worker refused at {stage} (ENOENT).\n')

    def test_labeled_requests_with_extra_options_do_not_reach_ordinary_parser(self):
        attempts = ([entry.MODE + '=' + STAGE, str(ROOT)], [entry.MODE, STAGE, str(ROOT), '--systemd-socket'],
                    ['--recovery-secondary-https-edge', entry.MODE, STAGE, str(ROOT)],
                    [entry.MODE, 'SECRET', str(ROOT)], [entry.MODE, STAGE, '018'],
                    [entry.MODE, STAGE, '1'], [entry.MODE, STAGE, '2147483648'], [entry.MODE, STAGE])
        with (patch.object(entry, '_activation_environment') as activation,
              patch.object(runtime.argparse, 'ArgumentParser') as parser,
              redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as error):
            for arguments in attempts:
                with self.subTest(length=len(arguments)):
                    self.assertEqual(runtime.main(arguments), 1)
        activation.assert_not_called()
        parser.assert_not_called()
        self.assertEqual(out.getvalue() + error.getvalue(), '')

    def test_ordinary_edge_retains_existing_dispatch(self):
        with patch('orbis_sentinel.recovery_secondary_edge.run_secondary_edge', return_value=42) as old:
            self.assertEqual(runtime.main(['--recovery-secondary-https-edge']), 42)
            old.assert_called_once_with()

    def test_exact_status_for_unprivileged_confined_process(self):
        entry._process_status(status(), DYNAMIC_ID, DYNAMIC_ID)
        for body in (status().replace(b'Groups:\t61234', b'Groups:\t61234 900'),
                     status().replace(b'CapEff:\t0000000000000000', b'CapEff:\t0000000000000001'),
                     status().replace(b'NoNewPrivs:\t1', b'NoNewPrivs:\t0'),
                     status().replace(b'Seccomp:\t2', b'Seccomp:\t0'),
                     status().replace(b'Uid:\t61234 61234 61234 61234', b'Uid:\t61234 61234 0 61234'),
                     status() + b'Seccomp:\t2\n', b'x' * 65537):
            with self.subTest(size=len(body)), self.assertRaisesRegex(ValueError, ERROR):
                entry._process_status(body, DYNAMIC_ID, DYNAMIC_ID)

    def test_environment_accepts_only_fixed_service_activation(self):
        base = {'LISTEN_PID': str(PID), 'LISTEN_FDNAMES': entry.DESCRIPTOR, 'LISTEN_FDS': '1',
                'CREDENTIALS_DIRECTORY': entry.CREDENTIALS, 'INVOCATION_ID': 'a' * 32}
        fake_os = Mock()
        fake_os.geteuid.return_value = fake_os.getegid.return_value = DYNAMIC_ID
        fake_os.getpid.return_value = PID
        fake_os.getppid.return_value = 1
        fake_os.path.realpath.side_effect = lambda path: path
        fake_sys = SimpleNamespace(platform='linux', argv=[LAUNCHER],
                                   flags=SimpleNamespace(isolated=1, dont_write_bytecode=1))
        fake_os.environ = dict(base)
        with (patch.object(entry, 'os', fake_os), patch.object(entry, 'sys', fake_sys),
              patch.object(entry, 'open', mock_open(read_data=status()), create=True)):
            self.assertEqual(entry._activation_environment(), DYNAMIC_ID)
            self.assertEqual(set(fake_os.environ), {'CREDENTIALS_DIRECTORY', 'INVOCATION_ID'})
            for change in ({'LISTEN_PID': '50'}, {'LISTEN_FDS': '2'}, {'LISTEN_FDNAMES': 'recovery-https'},
                           {'CREDENTIALS_DIRECTORY': '/run/credentials/regular.service'},
                           {'ORBIS_BACKEND_TOKEN': 'filtered'}, {'SYSTEMD_EXEC_PID': '50'},
                           {'MEMORY_PRESSURE_WATCH': 'filtered', 'MEMORY_PRESSURE_WRITE': 'filtered'},
                           {'INVOCATION_ID': 'not-systemd'}):
                with self.subTest(key=tuple(change)), self.assertRaisesRegex(ValueError, ERROR):
                    fake_os.environ = base | change
                    entry._activation_environment()
            fake_os.environ = dict(base)
            fake_sys.argv = ['/tmp/alternate']
            with self.assertRaisesRegex(ValueError, ERROR):
                entry._activation_environment()
            fake_sys.argv = [LAUNCHER]
            fake_os.getppid.return_value = 9
            with self.assertRaisesRegex(ValueError, ERROR):
                entry._activation_environment()

    def test_exact_root_socket_acl_has_no_owning_group_or_other_access(self):
        node = SimpleNamespace(st_mode=stat.S_IFSOCK | 0o660, st_uid=0, st_gid=0)
        acl = bytes.fromhex('0200000001000600ffffffff04000000ffffffff0800060032ef000010000600ffffffff20000000ffffffff')
        self.assertEqual(entry._gid_acl(DYNAMIC_ID, 6, 6), acl)
        entry._root_node(node, stat.S_IFSOCK, 0o660, acl, DYNAMIC_ID, 6, 6)
        for bad_node, bad_acl, gid in (
                (node, acl, DYNAMIC_ID + 1), (node, acl + b'\x00', DYNAMIC_ID),
                (SimpleNamespace(st_mode=stat.S_IFLNK | 0o660, st_uid=0, st_gid=0), acl, DYNAMIC_ID),
                (SimpleNamespace(st_mode=stat.S_IFSOCK | 0o660, st_uid=DYNAMIC_ID, st_gid=0), acl, DYNAMIC_ID),
                (SimpleNamespace(st_mode=stat.S_IFSOCK | 0o666, st_uid=0, st_gid=0), acl, DYNAMIC_ID)):
            with self.subTest(gid=gid, acl_size=len(bad_acl)), self.assertRaisesRegex(ValueError, ERROR):
                entry._root_node(bad_node, stat.S_IFSOCK, 0o660, bad_acl, gid, 6, 6)

    def test_only_fixed_authority_endpoint_and_one_held_root_peer(self):
        fake_os = Mock()
        fake_os.open.return_value = 11
        listener = Mock()
        listener.__enter__ = Mock(return_value=listener)
        listener.__exit__ = Mock(return_value=False)
        listener.fileno.return_value = 3
        connection = Mock()
        fake_socket = SimpleNamespace(socket=Mock(side_effect=[listener, connection]),
                                      AF_UNIX=1, SOCK_STREAM=1, SOCK_CLOEXEC=0x80000)
        seen = []

        @contextmanager
        def peer_pidfd(connected, pid):
            self.assertIs(connected, connection)
            self.assertEqual(pid, ROOT)
            yield lambda: seen.append(pid)

        def probes(bound_listener, credentials, connect, root_pid, stage, verify):
            self.assertIs(bound_listener, listener)
            self.assertEqual((credentials, root_pid, stage), (11, ROOT, STAGE))
            self.assertTrue(verify())
            self.assertIs(connect(), connection)
            with self.assertRaisesRegex(ValueError, ERROR):
                connect()
            self.assertTrue(verify())

        with (patch.object(entry, 'os', fake_os), patch.object(entry, 'socket', fake_socket),
              patch.object(entry, '_record_listener', return_value=(entry.TAILSCALE_BIND, 9443, 19)),
              patch.object(entry, '_record_credentials', return_value=(10, 20)),
              patch.object(entry, '_authority_directory', return_value=nullcontext(12)),
              patch.object(entry, '_endpoint', return_value=(30, 40)),
              patch.object(entry, '_peer', return_value=(ROOT, 0, 0)),
              patch.object(entry, '_hold_peer', peer_pidfd),
              patch.object(entry.channel, 'run_pre_cas_probe', side_effect=probes)):
            entry._run(STAGE, ROOT, DYNAMIC_ID)
        self.assertEqual(seen, [ROOT] * 2)
        self.assertEqual([call.args[0] for call in fake_os.open.call_args_list], [entry.CREDENTIALS])
        self.assertEqual([call.args for call in connection.connect.call_args_list], [(entry.AUTHORITY_SOCKET,)])
        fake_os.set_inheritable.assert_called_once_with(3, False)

    def test_foreign_peer_is_closed_before_pidfd_or_probe(self):
        fake_os = Mock()
        fake_os.open.return_value = 11
        listener = Mock()
        listener.__enter__ = Mock(return_value=listener)
        listener.__exit__ = Mock(return_value=False)
        connection = Mock()
        fake_socket = SimpleNamespace(socket=Mock(side_effect=[listener, connection]),
                                      AF_UNIX=1, SOCK_STREAM=1, SOCK_CLOEXEC=0x80000)

        def preflight(listener, credentials, connect, root_pid, stage, verify):
            connect()

        with (patch.object(entry, 'os', fake_os), patch.object(entry, 'socket', fake_socket),
              patch.object(entry, '_record_listener', return_value=(entry.TAILSCALE_BIND, 9443, 19)),
              patch.object(entry, '_record_credentials', return_value=(10, 20)),
              patch.object(entry, '_authority_directory', return_value=nullcontext(12)),
              patch.object(entry, '_endpoint', return_value=(30, 40)),
              patch.object(entry, '_peer', return_value=(ROOT + 1, 0, 0)),
              patch.object(entry, '_hold_peer') as peer_pidfd,
              patch.object(entry.channel, 'run_pre_cas_probe', side_effect=preflight),
              self.assertRaisesRegex(ValueError, ERROR)):
            entry._run(STAGE, ROOT, DYNAMIC_ID)
        connection.close.assert_called_once_with()
        peer_pidfd.assert_not_called()
