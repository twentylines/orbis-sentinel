"""Check the pure native broker plan and the held local proof protocol."""

from contextlib import contextmanager
import os
import socket
import threading
import unittest
from unittest.mock import MagicMock, Mock, patch

from orbis_sentinel import recovery_secondary_broker as broker
from orbis_sentinel import recovery_secondary_proof as proof
from orbis_sentinel.bootstrap_source import digest
from orbis_sentinel.recovery_secondary_credentials import SecondaryEdgeActivationProof


class SecondaryBrokerTests(unittest.TestCase):
    launcher = '/opt/orbis-sentinel/releases/0.1.0-dev.34/bin/orbis-sentinel'
    peer = (221, 61208, 61208)
    approved = SecondaryEdgeActivationProof(*[letter * 64 for letter in 'abcd'])

    def test_plan_pins_the_two_native_units_without_an_install_target(self):
        plan = broker.plan(self.launcher, '1' * 64)
        files = plan['files']
        service = files[f'/etc/systemd/system/{broker.SERVICE}']['body']
        listener = files[f'/etc/systemd/system/{broker.SOCKET}']['body']
        self.assertEqual(len(files), 2)
        for item in files.values():
            self.assertEqual(item['sha256'], digest(item['body'].encode('ascii')))
            self.assertEqual(item['mode'], 0o644)
            self.assertNotIn('[Install]', item['body'])
        for value in ('Accept=no', 'SocketUser=root', 'SocketGroup=' + proof.BROKER_GROUP,
                      'SocketMode=0660', 'DirectoryMode=0755', 'Service=' + broker.SERVICE,
                      'FileDescriptorName=' + broker.DESCRIPTOR, 'ListenStream=' + str(proof.ENDPOINT)):
            self.assertIn(value + '\n', listener)
        for value in ('BindsTo=' + broker.SOCKET, 'After=' + broker.SOCKET, 'Sockets=' + broker.SOCKET,
                      'Type=exec', 'User=root', 'Group=root', 'NonBlocking=yes', 'StandardInput=null',
                      'RestrictAddressFamilies=AF_UNIX', 'LimitNOFILE=4096',
                      f'ExecStart={" ".join(plan["execStart"])}'):
            self.assertIn(value + '\n', service)
        self.assertNotIn('orbis-sentinel-recovery-secondary-https.service', service)
        self.assertFalse(plan['automaticStart'])

    def test_plan_refuses_a_launcher_alias_argument_injection_or_bad_package_digest(self):
        for launcher, digest_value in (('/usr/bin/orbis-sentinel', '1' * 64),
                                       (self.launcher + ' --test', '1' * 64),
                                       (self.launcher.replace('/bin/', '/bin//'), '1' * 64),
                                       (self.launcher, 'z' * 64)):
            with self.subTest(launcher=launcher, digest=digest_value), self.assertRaises(ValueError):
                broker.plan(launcher, digest_value)

    def test_root_native_activation_environment_is_consumed_only_for_exact_fd_contract(self):
        expected = {'LISTEN_PID': str(os.getpid()), 'LISTEN_FDS': '1', 'LISTEN_FDNAMES': broker.DESCRIPTOR}
        with (patch.object(broker.sys, 'platform', 'linux'), patch.object(broker.os, 'getppid', return_value=1),
              patch.object(broker.os, 'getuid', return_value=0), patch.object(broker.os, 'geteuid', return_value=0),
              patch.object(broker.os, 'getgid', return_value=0), patch.object(broker.os, 'getegid', return_value=0),
              patch.object(broker.os, 'getgroups', return_value=[0]) as groups):
            with patch.dict(os.environ, expected):
                broker._activation_environment()
                self.assertTrue(set(expected).isdisjoint(os.environ))
            for change in ({'LISTEN_PID': '0'}, {'LISTEN_FDS': '2'}, {'LISTEN_FDNAMES': 'other'}):
                with patch.dict(os.environ, expected | change), self.assertRaises(ValueError):
                    broker._activation_environment()
            with patch.dict(os.environ, expected), patch.object(broker.os, 'getppid', return_value=2):
                with self.assertRaises(ValueError):
                    broker._activation_environment()
            groups.return_value = [0, 936]
            with patch.dict(os.environ, expected), self.assertRaises(ValueError):
                broker._activation_environment()

    def test_listener_must_be_the_fixed_nonblocking_unix_stream_socket(self):
        listener = Mock()
        listener.family = socket.AF_UNIX
        listener.getsockopt.side_effect = lambda _, kind: {socket.SO_TYPE: socket.SOCK_STREAM,
                                                            socket.SO_ACCEPTCONN: 1}[kind]
        listener.getsockname.return_value = str(proof.ENDPOINT)
        listener.fileno.return_value = 3
        with patch.object(broker.os, 'get_blocking', return_value=False) as blocking:
            broker._verify_listener(listener)
            blocking.return_value = True
            with self.assertRaises(ValueError):
                broker._verify_listener(listener)
            blocking.return_value = False
            listener.getsockname.return_value = '/run/foreign.sock'
            with self.assertRaises(ValueError):
                broker._verify_listener(listener)

    def test_real_local_stream_returns_proof_only_after_the_root_context_rechecks(self):
        verified = Mock()

        @contextmanager
        def hold(*peer):
            self.assertEqual(peer, self.peer)
            yield lambda: self.approved
            verified('authority closed')

        @contextmanager
        def pin(*_):
            yield lambda: verified('peer live')

        accepted, client = socket.socketpair()
        with accepted, client, patch.object(proof, '_peer', return_value=self.peer), patch.object(broker, '_hold_peer', pin):
            client.shutdown(socket.SHUT_WR)
            broker._serve(accepted, hold, lambda: verified('endpoint unchanged'))
            accepted.shutdown(socket.SHUT_WR)
            self.assertEqual(proof._parse(client.recv(proof.MAXIMUM + 1)), self.approved)
        self.assertEqual([call.args[0] for call in verified.call_args_list],
                         ['authority closed', 'endpoint unchanged', 'peer live'])

    def test_no_client_bytes_or_invalidated_context_can_trigger_disclosure(self):
        connection = Mock()
        hold = Mock()
        connection.recv.return_value = b'X'
        verify = Mock()
        with self.assertRaises(ValueError):
            broker._serve(connection, hold, verify)
        hold.assert_not_called()
        connection.sendall.assert_not_called()

        @contextmanager
        def pin(*_):
            yield lambda: None

        @contextmanager
        def revoked(*_):
            yield lambda: self.approved
            raise ValueError('Root authority changed')

        connection.recv.return_value = b''
        with (patch.object(proof, '_peer', return_value=self.peer), patch.object(broker, '_hold_peer', pin),
              self.assertRaises(ValueError)):
            broker._serve(connection, revoked, verify)
        connection.sendall.assert_not_called()

    def test_dead_peer_is_refused_and_tracking_descriptor_is_closed(self):
        descriptor, writer = os.pipe()
        self.addCleanup(os.close, writer)
        with (patch.object(socket, 'SO_PEERPIDFD', None, create=True),
              patch.object(os, 'pidfd_open', return_value=descriptor, create=True)):
            with broker._hold_peer(Mock(), self.peer[0]) as verify:
                verify()
                os.write(writer, b'X')
                with self.assertRaises(ValueError):
                    verify()
        with self.assertRaises(OSError):
            os.fstat(descriptor)

    def test_a_late_authority_check_does_not_send_a_reply(self):
        connection = Mock()
        connection.recv.return_value = b''
        now = [10.0]

        @contextmanager
        def hold(*_):
            yield lambda: self.approved
            now[0] += proof.TIMEOUT + 1

        @contextmanager
        def pin(*_):
            yield lambda: None

        with (patch.object(broker.time, 'monotonic', side_effect=lambda: now[0]),
              patch.object(proof, '_peer', return_value=self.peer), patch.object(broker, '_hold_peer', pin),
              self.assertRaises(ValueError)):
            broker._serve(connection, hold, Mock())
        connection.sendall.assert_not_called()

    def test_broken_client_does_not_terminate_the_accept_loop(self):
        stop = threading.Event()
        connections = [MagicMock(), MagicMock()]
        listener = Mock()
        listener.accept.side_effect = [(connection, None) for connection in connections]

        def serve(connection, *_):
            if connection is connections[0]:
                raise BrokenPipeError()
            stop.set()

        with patch.object(broker.select, 'select', return_value=([listener], [], [])), patch.object(broker, '_serve', side_effect=serve):
            broker._accept_loop(listener, stop, Mock(), Mock())
        self.assertEqual(listener.accept.call_count, 2)
