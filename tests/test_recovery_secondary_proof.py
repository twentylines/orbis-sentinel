"""Local proof transport accepts no commands or caller-selected scope."""

from dataclasses import asdict, replace
from types import SimpleNamespace
import stat
import unittest
from unittest.mock import Mock, mock_open, patch

from orbis_sentinel import recovery_https_edge as edge
from orbis_sentinel import recovery_secondary_proof as proof
from orbis_sentinel.bootstrap_source import encoded
from orbis_sentinel.recovery_secondary_credentials import SecondaryEdgeActivationProof


class SecondaryProofTests(unittest.TestCase):
    admitted = SecondaryEdgeActivationProof(*[letter * 64 for letter in 'abcd'])
    peer = (35, 61184, 61184)

    def test_root_sends_only_the_current_proof_to_the_exact_authorized_peer(self):
        connection = Mock()
        connection.recv.return_value = b''
        authorized = Mock(return_value=True)
        observe = Mock(return_value=self.admitted)
        with patch.object(proof, '_peer', return_value=self.peer), patch.object(proof.os, 'geteuid', return_value=0):
            proof.serve_secondary_proof(connection, authorized, observe)
        self.assertEqual(authorized.call_count, 2)
        authorized.assert_called_with(*self.peer)
        observe.assert_called_once_with()
        connection.recv.assert_called_once_with(1)
        connection.sendall.assert_called_once()
        self.assertEqual(proof._parse(connection.sendall.call_args.args[0]), self.admitted)

    def test_unapproved_peer_or_request_data_cannot_read_the_proof(self):
        with patch.object(proof, '_peer', return_value=self.peer), patch.object(proof.os, 'geteuid', return_value=0):
            for allowed, payload in ((False, b''), (True, b'X')):
                with self.subTest(allowed=allowed):
                    connection = Mock()
                    connection.recv.return_value = payload
                    observe = Mock()
                    with self.assertRaises(ValueError):
                        proof.serve_secondary_proof(connection, lambda *_: allowed, observe)
                    observe.assert_not_called()
                    connection.sendall.assert_not_called()

    def test_peer_revocation_before_send_refuses_and_a_held_client_refuses_drift(self):
        connection = Mock()
        connection.recv.return_value = b''
        with (patch.object(proof, '_peer', return_value=self.peer), patch.object(proof.os, 'geteuid', return_value=0),
              self.assertRaises(ValueError)):
            proof.serve_secondary_proof(connection, Mock(side_effect=(True, False)), lambda: self.admitted)
        connection.sendall.assert_not_called()
        next_proof = replace(self.admitted, activation_receipt_sha256='f' * 64)
        with patch.object(proof, '_read_current', side_effect=(self.admitted, next_proof)), self.assertRaises(ValueError):
            with proof.hold_broker_activation() as current:
                current()

    def test_proof_parser_refuses_commands_foreign_schema_and_invalid_size(self):
        packet = {'schema': proof.SCHEMA, **asdict(self.admitted)}
        for body in (encoded({**packet, 'command': 'activate'}), encoded({**packet, 'schema': 'staged'}),
                     encoded(packet) + b'\n', b'x' * (proof.MAXIMUM + 1)):
            with self.subTest(size=len(body)), self.assertRaises(ValueError):
                proof._parse(body)

    def test_proof_socket_owner_mode_and_fixed_group_are_required(self):
        info = {'st_mode': stat.S_IFSOCK | 0o660, 'st_uid': 0, 'st_gid': 936, 'st_nlink': 1,
                'st_dev': 1, 'st_ino': 4, 'st_size': 0, 'st_mtime_ns': 0, 'st_ctime_ns': 0}
        proof._endpoint_identity(SimpleNamespace(**info), 936)
        for changed in ({'st_mode': stat.S_IFSOCK | 0o666}, {'st_uid': 61184},
                        {'st_gid': 61184}, {'st_nlink': 2}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                proof._endpoint_identity(SimpleNamespace(**(info | changed)), 936)

    def test_fixed_local_group_cannot_alias_a_root_dynamic_or_shared_group(self):
        name = proof.BROKER_GROUP.encode('ascii')
        owned = name + b':x:936:\n'
        self.assertEqual(proof._static_group_id(owned + b'other:x:937:\n'), 936)
        for database in (b'', owned + owned, owned + b'other:x:0936:\n',
                         name + b':x:936:unrelated\n', name + b':x:0:\n', name + b':x:61184:\n',
                         name + b':x:4294967295:\n'):
            with self.subTest(database=database), self.assertRaises(ValueError):
                proof._static_group_id(database)

    def test_edge_requires_sole_secondary_broker_group_and_keeps_primary_group_rules(self):
        status = b'NoNewPrivs:\t1\n' + b''.join(
            name + b':\t' + b'0' * 16 + b'\n'
            for name in (b'CapInh', b'CapPrm', b'CapEff', b'CapBnd', b'CapAmb')
        )
        with (patch.object(proof, 'broker_group_id', return_value=936) as lookup,
              patch.object(edge, 'dynamic_identity'), patch('builtins.open', mock_open(read_data=status)),
              patch.object(edge.os, 'getuid', return_value=61184), patch.object(edge.os, 'geteuid', return_value=61184),
              patch.object(edge.os, 'getgid', return_value=61185), patch.object(edge.os, 'getegid', return_value=61185),
              patch.object(edge.os, 'getgroups', return_value=[61185]) as groups):
            edge._privileges()
            lookup.assert_not_called()
            with self.assertRaises(ValueError):
                edge._privileges(principal=edge.SECONDARY_PRINCIPAL, require_proof_broker=True)
            groups.return_value = [61185, 936]
            edge._privileges(principal=edge.SECONDARY_PRINCIPAL, require_proof_broker=True)
            with self.assertRaises(ValueError):
                edge._privileges()
            with self.assertRaises(ValueError):
                edge._privileges(require_proof_broker=True)
            groups.return_value = [61185, 936, 937]
            with self.assertRaises(ValueError):
                edge._privileges(principal=edge.SECONDARY_PRINCIPAL, require_proof_broker=True)

    def test_client_does_not_connect_without_the_dedicated_supplementary_group(self):
        with (patch.object(proof, 'broker_group_id', return_value=936),
              patch.object(proof.os, 'getegid', return_value=61184),
              patch.object(proof.os, 'getgroups', return_value=[61184]),
              patch.object(proof.socket, 'socket') as opening, self.assertRaises(ValueError)):
            proof._read_current()
        opening.assert_not_called()
