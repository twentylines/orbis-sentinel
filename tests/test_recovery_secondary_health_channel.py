"""Wire tests for the narrowly scoped TLS health authority."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
import socket
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from orbis_sentinel import recovery_secondary_health_channel as channel
from orbis_sentinel.recovery_secondary_tls_health import SecondaryTlsHealthIdentity

ROOT_PEER = (145, 0, 0)
HEALTH_PEER = (234, 62100, 62100)
IDENTITY = SecondaryTlsHealthIdentity('https://dedicated.example.ts.net:9443', 'a' * 64, 'b' * 64,
                                       'c' * 64, 'd' * 64, 42153)


class ChannelTests(unittest.TestCase):
    def setUp(self):
        self.root, self.health = socket.socketpair()
        self.addCleanup(self.root.close)
        self.addCleanup(self.health.close)
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.addCleanup(self.pool.shutdown)
        self.native_peer = HEALTH_PEER
        self.root_peer = ROOT_PEER
        self.live = True
        self.authorized = True
        self.endpoint = True
        self.final_custody = True
        self.finalized = threading.Event()
        self.peer_checks = 0
        self.verifications = 0
        self.patches = [
            patch.object(channel.proof, '_peer', side_effect=lambda conn: self.native_peer if conn is self.root else self.root_peer),
            patch.object(channel, '_hold_peer', side_effect=self.pinned_peer),
            patch.object(channel, 'os', SimpleNamespace(geteuid=lambda: 0)),
            patch.object(channel, '_TIMEOUT', 1),
        ]
        for change in self.patches:
            change.start()
            self.addCleanup(change.stop)

    @contextmanager
    def pinned_peer(self, connection, pid):
        self.assertIs(connection, self.root)
        self.assertEqual(pid, HEALTH_PEER[0])

        def verify():
            self.peer_checks += 1
            if not self.live:
                raise ValueError('peer no longer live')

        yield verify

    @contextmanager
    def authority(self, peer):
        if peer != HEALTH_PEER:
            raise ValueError('unexpected native peer')

        def verify(identity):
            self.verifications += 1
            return self.authorized and identity == IDENTITY

        yield IDENTITY, verify
        if not self.final_custody:
            raise ValueError('final custody changed')
        self.finalized.set()

    def run_root(self):
        def serve():
            with self.root:
                channel.serve_health_authority(self.root, self.authority, lambda: self.endpoint)

        return self.pool.submit(serve)

    def hold(self, *, stage=IDENTITY.stage_sha256, pid=ROOT_PEER[0]):
        return channel.hold_health_authority(self.health, pid, stage, lambda: self.endpoint)

    def test_real_socket_rechecks_and_server_finalizes_before_acknowledgment(self):
        work = self.run_root()
        with self.hold() as (expected, check):
            self.assertEqual(expected, IDENTITY)
            check(expected)
            check(expected)
        self.assertTrue(self.finalized.is_set())
        self.assertIsNone(work.result(2))
        self.assertEqual(self.verifications, 5)
        self.assertGreater(self.peer_checks, self.verifications)

    def test_client_rejects_wrong_root_process_and_stage(self):
        with self.assertRaises(ValueError), self.hold(pid=ROOT_PEER[0] + 1):
            self.fail('foreign Root peer was admitted')
        work = self.run_root()
        with self.assertRaises(ValueError), self.hold(stage='e' * 64):
            self.fail('wrong approved stage was admitted')
        self.health.close()
        with self.assertRaises((OSError, ValueError, TimeoutError)):
            work.result(2)

    def test_rejects_wrong_child(self):
        self.native_peer = (HEALTH_PEER[0], HEALTH_PEER[1] + 1, HEALTH_PEER[2])
        work = self.run_root()
        self.health.settimeout(1)
        self.assertEqual(self.health.recv(1), b'')
        with self.assertRaises(ValueError):
            work.result(2)

    def test_root_child_is_refused_before_reading_authority(self):
        self.native_peer = (HEALTH_PEER[0], 0, 0)
        with patch.object(self, 'authority', side_effect=AssertionError('authority read')) as read:
            work = self.run_root()
            self.health.settimeout(1)
            self.assertEqual(self.health.recv(1), b'')
            with self.assertRaises(ValueError):
                work.result(2)
            read.assert_not_called()

    def test_cannot_authorize_other_health_identity(self):
        work = self.run_root()
        with self.assertRaises(ValueError), self.hold() as (current, check):
            check(replace(current, listener_inode=current.listener_inode + 1))
        self.health.close()
        with self.assertRaises((OSError, ValueError)):
            work.result(2)

    def test_revocation_prevents_acknowledgment(self):
        work = self.run_root()
        with self.assertRaises(ValueError), self.hold() as (current, check):
            self.authorized = False
            check(current)
        with self.assertRaises(ValueError):
            work.result(2)
        self.assertFalse(self.finalized.is_set())

    def test_changed_native_peer_refuses_more_checks(self):
        work = self.run_root()
        with self.assertRaises(ValueError), self.hold() as (current, check):
            self.native_peer = (HEALTH_PEER[0] + 1, *HEALTH_PEER[1:])
            check(current)
        with self.assertRaises(ValueError):
            work.result(2)

    def test_replaced_root_endpoint_refuses_the_next_check(self):
        work = self.run_root()
        with self.assertRaises(ValueError), self.hold() as (current, check):
            self.endpoint = False
            check(current)
        self.health.close()
        with self.assertRaises((OSError, ValueError)):
            work.result(2)

    def test_failed_final_custody_cannot_send_completion(self):
        work = self.run_root()
        with self.assertRaises(ValueError), self.hold():
            self.final_custody = False
        with self.assertRaisesRegex(ValueError, 'final custody changed'):
            work.result(2)
        self.assertFalse(self.finalized.is_set())

    def test_server_rejects_unknown_command(self):
        work = self.run_root()
        self.health.settimeout(1)
        length = int.from_bytes(self.health.recv(2), 'big')
        self.assertGreater(length, 0)
        while length:
            block = self.health.recv(length)
            self.assertTrue(block)
            length -= len(block)
        self.health.sendall(b'x')
        self.assertEqual(self.health.recv(1), b'')
        with self.assertRaises(ValueError):
            work.result(2)

    def test_bounds_checks(self):
        work = self.run_root()
        with self.assertRaises(ValueError), self.hold() as (current, check):
            for _ in range(channel._MAX_CHECKS):
                check(current)
        with self.assertRaises(ValueError):
            work.result(2)

    def test_oversize_and_truncated_identity_refused(self):
        for data in ((channel._MAX_IDENTITY + 1).to_bytes(2, 'big'), b'\x00\x12{}'):
            with self.subTest(data=data):
                root, child = socket.socketpair()
                with root, child:
                    root.sendall(data)
                    root.shutdown(socket.SHUT_WR)
                    with self.assertRaises(ValueError), channel.hold_health_authority(
                            child, ROOT_PEER[0], IDENTITY.stage_sha256, lambda: True):
                        self.fail('malformed identity was admitted')
