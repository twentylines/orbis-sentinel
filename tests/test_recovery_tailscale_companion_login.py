"""Keep the optional sign-in on the approved native companion."""

from contextlib import contextmanager
from ipaddress import ip_address
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from orbis_sentinel import recovery_sessions, recovery_tailscale_companion_login as subject
from orbis_sentinel.bootstrap_source import decode, encoded


class CompanionLoginTests(unittest.TestCase):
    login = 'https://login.tailscale.com/a/abcdef12345'

    def read_or_begin(self):
        return subject.begin_companion_sign_in(object(), 129, 'a' * 64, 'b' * 64, lambda: None)

    def test_new_sign_in_uses_only_pinned_client_and_dedicated_socket(self):
        @contextmanager
        def hold(pinned):
            self.assertEqual(pinned, 'b' * 64)
            yield {'path': '/usr/bin/tailscale'}, lambda: 55

        statuses = [{'BackendState': 'NeedsLogin', 'AuthURL': ''},
                    {'BackendState': 'NeedsLogin', 'AuthURL': self.login}]
        with (patch.object(subject, '_status', side_effect=statuses),
              patch.object(subject.companion, 'hold_approved_client', hold),
              patch.object(subject.subprocess, 'run') as run):
            self.assertEqual(self.read_or_begin(), {'phase': 'companion-awaiting-provider-sign-in', 'loginUrl': self.login})
            command, = run.call_args.args
            self.assertEqual(command[:3], ['/usr/bin/tailscale', '--socket=' + subject.companion.SOCKET, 'up'])
            self.assertIn('--accept-dns=false', command)
            self.assertIn('--accept-routes=false', command)
            self.assertIn('--ssh=false', command)
            self.assertEqual(run.call_args.kwargs['executable'], '/proc/self/fd/55')
            self.assertEqual(run.call_args.kwargs['pass_fds'], (55,))
            self.assertFalse(any('auth-key' in argument or 'force-reauth' in argument for argument in command))

    def test_pending_or_already_enrolled_companion_is_never_reconfigured(self):
        configured = {'BackendState': 'Running', 'AuthURL': '', 'HaveNodeKey': True,
                      'Self': {'HostName': 'orbis-recovery-aaaaaaaaaa', 'Tags': [subject.RECOVERY_TAG], 'Online': True}}
        with (patch.object(subject, '_status', return_value=configured),
              patch.object(subject.subprocess, 'run') as run):
            self.assertEqual(self.read_or_begin(), {'phase': 'companion-enrolled'})
            configured['Self']['HostName'] = 'main-tailscale-host'
            with self.assertRaises(ValueError):
                self.read_or_begin()
            run.assert_not_called()

    def test_refuses_a_foreign_sign_in_link_or_changed_native_daemon(self):
        with patch.object(subject, '_status', return_value={
                'BackendState': 'NeedsLogin', 'AuthURL': 'https://login.tailscale.com.example/a/abcdefghij'}):
            with self.assertRaises(ValueError):
                self.read_or_begin()
        with patch.object(subject.tailscale, '_local', return_value=({'TUN': False}, (0, 0, 130))):
            with self.assertRaises(ValueError):
                subject._status(Mock(), 129)

    def test_private_serve_requires_matching_policy_before_writes_and_keeps_exact_replay(self):
        with TemporaryDirectory() as area:
            inputs = Path(area).resolve()
            policy = {'schema': subject.POLICY_INPUT, 'administrators': ['admin@example.com'],
                      'administratorIds': {'admin@example.com': 381}, 'denied': ['ordinary@example.com']}
            for name, content in (('administrators.json', encoded(policy)), ('policy-token', b'fixture credential')):
                path = inputs / name
                path.write_bytes(content)
                path.chmod(0o600)
            node = {'BackendState': 'Running', 'AuthURL': '', 'HaveNodeKey': True,
                    'CurrentTailnet': {'Name': 'example'}, 'Self': {
                        'ID': 'native-node', 'DNSName': 'orbis-recovery-aaaaaaaaaa.example.ts.net.',
                        'HostName': 'orbis-recovery-aaaaaaaaaa', 'Tags': [subject.RECOVERY_TAG], 'Online': True}}
            addresses, native_key = frozenset({ip_address('100.70.80.90')}), 'nodekey:' + 'c' * 64
            peer = (8, 88, 129)
            serve = {'TCP': {str(subject.PORT): {'TCPForward': f'127.0.0.1:{subject.RELAY_PORT}'}}}
            current = {}
            def configure(*_arguments):
                current.update(serve)
                return 0

            with (patch.object(subject, 'INPUTS', inputs), patch.object(recovery_sessions, '_OWNER_UID', os.geteuid()),
                  patch.object(subject, '_status', return_value=node),
                  patch.object(subject.tailscale, '_node_details', return_value=(addresses, native_key)),
                  patch.object(subject.tailscale, '_check_dedicated_preferences'),
                  patch.object(subject.tailscale, '_local', side_effect=lambda *_: (current, peer)),
                  patch.object(subject.tailscale, '_policy_credential', return_value=lambda: 'fixture scoped token'),
                  patch.object(subject.tailscale, '_verify_control_node'),
                  patch.object(subject.tailscale, '_observe_node', return_value=(peer, addresses, native_key)),
                  patch.object(subject.tailscale, '_verify_active_policy', side_effect=ValueError) as confirm,
                  patch.object(subject, '_run_client', side_effect=configure) as run):
                prepare = lambda: subject.prepare_companion_ingress(object(), 129, 'a' * 64, 'b' * 64, lambda: None)
                with self.assertRaises(ValueError):
                    prepare()
                run.assert_not_called()
                self.assertFalse((inputs / 'provisioning.json').exists())
                confirm.side_effect = None
                confirm.return_value = '2' * 64
                result = prepare()
                self.assertEqual(result['origin'], 'https://orbis-recovery-aaaaaaaaaa.example.ts.net:9443')
                self.assertEqual(decode((inputs / 'provisioning.json').read_bytes())['relayPort'], subject.RELAY_PORT)
                self.assertEqual(prepare(), result)
                self.assertEqual(run.call_count, 1)
                command = run.call_args.args[1]
                self.assertEqual(command, ['serve', '--bg', '--yes', '--tcp=9443', 'tcp://127.0.0.1:19443'])
