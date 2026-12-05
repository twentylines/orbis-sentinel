"""Verify that a private recovery URL requires the observed native route."""

from contextlib import contextmanager
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from orbis_sentinel import recovery_secondary_https_namespace as names, recovery_secondary_status as status
from orbis_sentinel import recovery_sessions
from orbis_sentinel.bootstrap_source import digest, encoded


class SecondaryStatusTests(unittest.TestCase):
    def setUp(self):
        area = TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.root = Path(area.name).resolve()
        state_dir = self.root / 'secondary'
        owner = state_dir / 'launch-authorizations'
        for folder in (state_dir, owner, self.root / 'units', self.root / 'policy', self.root / 'daemon'):
            folder.mkdir(mode=0o700)
        self.pointer = owner / status.SELECTION_FILE
        self.pointer.write_text('fixture ROOT selection')
        self.origin = 'https://orbis-recovery.example.ts.net:9443'
        self.peer = (81, 82, 83)
        self.info = {'BackendState': 'Running', 'HaveNodeKey': True,
                     'Self': {'ID': 'fixture-node', 'Tags': ['tag:orbis-recovery'], 'Online': True}}
        reference = {'generation': 'a' * 64, 'receiptSha256': 'b' * 64, 'profileSha256': 'c' * 64,
                     'certificateSha256': 'd' * 64}
        self.config = {'schema': status.tailscale.GATED_SCHEMA, 'tailnet': 'example', 'nodeId': 'fixture-node',
                       'tag': 'tag:orbis-recovery', 'relayPort': 19443, 'administrators': ['admin@example.com'],
                       'administratorIds': {'admin@example.com': 381}, 'denied': ['ordinary@example.com'],
                       'installationId': 'e' * 64, 'edge': reference}
        policy = self.root / 'policy/verification.json'
        policy.write_bytes(encoded(self.config))
        policy.chmod(0o600)
        self.unit = self.root / 'units' / status.relay.SOCKET
        self.unit.write_bytes(b'owned unit fixture')
        self.unit.chmod(0o644)
        primary = dict.fromkeys(status.retained.LocalRecoveryPredecessor.__dataclass_fields__, 'e' * 64)
        self.local = status.retained.LocalRecoveryPredecessor(**primary)
        self.patch(status.publisher, '_root', Mock())
        self.patch(names, 'STATE', state_dir)
        self.patch(status.relay, 'INPUTS', policy.parent)
        self.patch(status.retained, 'UNIT_ROOT', self.unit.parent)
        self.patch(status.tailscale, 'SOCKET_DIR', self.root / 'daemon')
        self.patch(recovery_sessions, '_OWNER_UID', os.geteuid())
        self.patch(status.tailscale, '_local', Mock(return_value=(self.info, self.peer)))
        self.patch(status.tailscale, '_observe_node', Mock(return_value=(self.peer, [], 'fixture')))
        self.patch(status.relay, 'unit_plan', Mock(return_value={'files': {str(self.unit): {'body': 'owned unit fixture'}}}))
        self.probe = Mock(return_value=reference['certificateSha256'])
        self.patch(status.retained, '_wire_fingerprint', self.probe)
        self.patch(status.publisher, '_tls', Mock())

        @contextmanager
        def selection():
            yield {}, {'publicGeneration': reference['generation'], 'publicStageSha256': reference['receiptSha256'],
                       'publicCertificateSha256': reference['certificateSha256'], 'backendPairSha256': 'f' * 64}, {
                'localPredecessor': primary, 'tailscaleProfile': {'origin': self.origin},
                'policyConfigurationSha256': digest(encoded(self.config)),
            }, b'fixture review', lambda: None

        @contextmanager
        def active(current):
            with current() as verify:
                verify()
                yield SimpleNamespace(origin=self.origin)

        @contextmanager
        def certificate(*args, **kwargs):
            yield SimpleNamespace(origin=self.origin, certificate_sha256=reference['certificateSha256'])

        self.patch(status, '_held_startup_selection', selection)
        self.patch(status, 'hold_active', active)
        self.patch(status, 'hold_staged_secondary_https', certificate)
        self.system = Mock()
        self.system.state.return_value = {'LoadState': 'loaded', 'FragmentPath': str(self.unit),
                                          'DropInPaths': '', 'NeedDaemonReload': 'no', 'ActiveState': 'active'}

    def patch(self, target, name, value):
        change = patch.object(target, name, value)
        change.start()
        self.addCleanup(change.stop)

    def read(self):
        return status.read_secondary_status({'relayTemplates': {}}, lambda: None, lambda: self.local,
                                           system=self.system)

    def test_local_mode_reports_without_querying_the_companion(self):
        self.pointer.unlink()
        self.assertEqual(self.read(), {'state': 'local-only', 'url': None})
        status.tailscale._local.assert_not_called()

    def test_expired_key_and_wrong_node_have_no_remote_url(self):
        self.info['Self']['Expired'] = True
        self.assertEqual(self.read(), {'state': 'device-key-expired', 'url': None})
        self.info['Self']['ID'] = 'other-node'
        self.assertEqual(self.read(), {'state': 'companion-changed', 'url': None})
        self.probe.assert_not_called()

    def test_reports_url_only_with_matching_native_units_and_live_certificate(self):
        self.assertEqual(self.read(), {'state': 'available-on-tailnet', 'url': self.origin + status.BASE + '/'})
        self.probe.return_value = 'f' * 64
        self.assertEqual(self.read(), {'state': 'check-recovery-setup', 'url': None})
        self.system.state.return_value['ActiveState'] = 'inactive'
        self.assertEqual(self.read(), {'state': 'relay-inactive', 'url': None})
