"""Exercise scoped secondary HTTPS unit repair without a live manager."""
from contextlib import contextmanager
import os
from pathlib import Path
import ssl
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from orbis_sentinel import recovery_secondary_install as native
from orbis_sentinel import recovery_secondary_runtime_adoption as adoption
from orbis_sentinel import recovery_secondary_units as units
from orbis_sentinel import recovery_sessions
from orbis_sentinel.bootstrap_source import digest
from orbis_sentinel.recovery_secondary_https_namespace import NAME, namespace


class SecondaryUnitRepairTests(unittest.TestCase):
    def setUp(self):
        area = TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.root = Path(area.name).resolve()
        self.service = namespace(NAME).service
        self.socket = namespace(NAME).socket
        self.drop_in = self.root / (self.socket + '.d') / units.DROP_IN
        self.drop_in.parent.mkdir(mode=0o700)
        self.install_patch(native.publisher, '_root', Mock())
        self.install_patch(native.retained, 'UNIT_ROOT', self.root)
        self.install_patch(recovery_sessions, '_OWNER_UID', os.getuid())
        self.verify = Mock(return_value=True)
        self.manager = Mock(spec=native.SecondaryNativeSystem)
        self.manager.show.side_effect = self.show
        self.manager.reset_secondary_https_start_limit.side_effect = self.reset
        self.manager.start.side_effect = self.start
        self.manager.stop.side_effect = lambda name: self.state(name, 'inactive', 'dead', 'success')
        self.facts = {
            self.service: self.unit(self.service, '', ('failed', 'failed', 'exit-code')),
            self.socket: self.unit(self.socket, str(self.drop_in),
                                   ('failed', 'failed', 'service-start-limit-hit')),
        }
        self.launcher = '/opt/orbis-sentinel/releases/0.1.0-dev.54/bin/orbis-sentinel'
        self.plan = {'schema': units.SCHEMA, 'files': {}, 'package': {'launcher': self.launcher}}
        for path in (self.root / self.service, self.root / self.socket, self.drop_in):
            body = f'# Reviewed {path.name}\n'
            path.write_text(body)
            path.chmod(0o644)
            self.plan['files'][str(path)] = {'body': body, 'mode': 0o644, 'sha256': digest(body.encode())}

    def install_patch(self, subject, name, value):
        guard = patch.object(subject, name, value)
        self.addCleanup(guard.stop)
        guard.start()

    def unit(self, name, drop_in, state):
        return {'Id': name, 'LoadState': 'loaded', 'FragmentPath': str(self.root / name),
                'DropInPaths': drop_in, 'NeedDaemonReload': 'no',
                **dict(zip(('ActiveState', 'SubState', 'Result'), state))}

    def state(self, name, active, sub, result):
        self.facts[name].update(ActiveState=active, SubState=sub, Result=result)

    def show(self, name, fields):
        return {field: self.facts[name][field] for field in fields}

    def reset(self):
        for name in (self.service, self.socket):
            self.state(name, 'inactive', 'dead', 'success')

    def start(self, name):
        self.assertEqual(name, self.socket)
        self.state(name, 'active', 'listening', 'success')

    def detect(self):
        return native.secondary_https_start_limit_hit(self.plan, self.verify, system=self.manager)

    def reopen(self):
        return native.reopen_secondary_https_socket(self.plan, self.verify, system=self.manager)

    def test_detects_only_exact_owned_failure_without_effects(self):
        self.assertTrue(self.detect())
        self.state(self.socket, 'failed', 'failed', 'resources')
        self.assertFalse(self.detect())
        self.state(self.socket, 'failed', 'failed', 'service-start-limit-hit')
        self.state(self.service, 'failed', 'failed', 'timeout')
        self.assertFalse(self.detect())
        self.manager.reset_secondary_https_start_limit.assert_not_called()
        self.manager.start.assert_not_called()

    def test_resets_exact_pair_then_starts_only_fixed_socket(self):
        self.assertTrue(self.reopen())
        self.assertEqual([event for event in self.manager.method_calls if event[0] in (
            'reset_secondary_https_start_limit', 'start')], [
                call.reset_secondary_https_start_limit(), call.start(self.socket)])
        self.assertGreaterEqual(self.verify.call_count, 3)
        self.manager.stop.assert_not_called()

    def test_replays_inactive_and_already_active_without_repeated_reset(self):
        self.reset()
        self.assertTrue(self.reopen())
        self.assertFalse(self.reopen())
        self.manager.start.assert_called_once_with(self.socket)
        self.manager.reset_secondary_https_start_limit.assert_not_called()

    def test_rejects_foreign_fragment_dropin_alias_and_pending_reload(self):
        for name, field, foreign in (
                (self.service, 'FragmentPath', '/run/systemd/transient/foreign.service'),
                (self.socket, 'DropInPaths', str(self.drop_in) + ' /etc/systemd/foreign.conf'),
                (self.service, 'Id', 'foreign.service'),
                (self.socket, 'NeedDaemonReload', 'yes')):
            with self.subTest(unit=name, field=field), patch.dict(self.facts[name], {field: foreign}):
                with self.assertRaises(ValueError):
                    self.detect()
                with self.assertRaises(ValueError):
                    self.reopen()
        self.manager.reset_secondary_https_start_limit.assert_not_called()
        self.manager.start.assert_not_called()

    def test_refuses_removed_authority_after_reset_before_start(self):
        self.verify.side_effect = [True, False]
        with self.assertRaises(ValueError):
            self.reopen()
        self.manager.reset_secondary_https_start_limit.assert_called_once()
        self.manager.start.assert_not_called()

    def test_rejects_status_and_file_drift_before_an_effect(self):
        steady = self.show

        def drift(name, fields):
            result = steady(name, fields)
            if name == self.socket:
                self.state(name, 'inactive', 'dead', 'success')
            return result

        self.manager.show.side_effect = drift
        with self.assertRaises(ValueError):
            self.reopen()
        self.manager.show.side_effect = steady
        self.drop_in.write_text('# Crossed signed unit bytes\n')
        with self.assertRaises(ValueError):
            self.reopen()
        self.manager.reset_secondary_https_start_limit.assert_not_called()
        self.manager.start.assert_not_called()

    def test_closes_only_the_owned_reopened_socket_on_failed_candidate(self):
        self.assertTrue(self.reopen())
        self.facts[self.socket]['DropInPaths'] = '/foreign/override.conf'
        with self.assertRaises(ValueError):
            native.stop_reopened_secondary_https_socket(self.plan, self.verify, system=self.manager)
        self.manager.stop.assert_not_called()
        self.facts[self.socket]['DropInPaths'] = str(self.drop_in)
        native.stop_reopened_secondary_https_socket(self.plan, self.verify, system=self.manager)
        self.manager.stop.assert_called_once_with(self.socket)

    def test_manager_never_resets_any_other_unit(self):
        with patch.object(native.retained, '_command') as manager:
            native.SecondaryNativeSystem.reset_secondary_https_start_limit()
        manager.assert_called_once_with(native.retained.SYSTEMCTL, 'reset-failed', self.service, self.socket)

    @contextmanager
    def repair_authority(self):
        yield self.plan, self.verify

    def test_owned_repair_waits_for_cold_tls_and_keeps_an_already_active_socket(self):
        staged = SimpleNamespace(origin='https://fixture.example:9443', certificate_sha256='b' * 64,
                                 verify=self.verify)
        response = (200, b'{"authenticated":false}', [('Set-Cookie', native.SECONDARY_COOKIE_PREFIX + 'binding=fixture')],
                    staged.certificate_sha256)

        def ordinary(*, report_unreachable=False, probe=native._signed_out_secondary):
            try:
                probe(staged, {})
            except ConnectionRefusedError:
                if report_unreachable:
                    return False
                raise
            return True

        for cold in (True, False):
            with (self.subTest(reopened=cold),
                  patch.object(native, '_tls_get', side_effect=[ConnectionRefusedError(), TimeoutError(), response]) as wire,
                  patch.object(native.time, 'sleep') as pause):
                self.assertTrue(adoption._verify_after_adoption(
                    ordinary, self.repair_authority, self.verify, self.launcher, self.manager))
                self.assertEqual(wire.call_count, 3)
                pause.assert_called_once()
        self.manager.start.assert_called_once_with(self.socket)
        self.manager.stop.assert_not_called()

    def test_existing_invalid_certificate_refuses_before_native_repair(self):
        ordinary = Mock(side_effect=ssl.SSLCertVerificationError(1, 'fixture untrusted leaf'))
        authority = Mock(side_effect=AssertionError('unexpected repair authority'))
        with self.assertRaises(ssl.SSLCertVerificationError):
            adoption._verify_after_adoption(ordinary, authority, self.verify, self.launcher, self.manager)
        ordinary.assert_called_once_with(report_unreachable=True)
        authority.assert_not_called()
        self.manager.start.assert_not_called()
        self.manager.stop.assert_not_called()

    def test_repaired_socket_readiness_retries_past_eight_seconds_and_refuses_at_sixteen(self):
        with (patch.object(native, '_signed_out_secondary', side_effect=TimeoutError) as probe,
              patch.object(native.time, 'monotonic', side_effect=[100, 109, 116]),
              patch.object(native.time, 'sleep') as pause, self.assertRaises(TimeoutError)):
            native._wait_signed_out_secondary(None, None)
        self.assertEqual(probe.call_count, 2)
        pause.assert_called_once()


if __name__ == '__main__':
    unittest.main()
