"""Exercise exact managed health unit ownership without a live system manager."""

from contextlib import contextmanager
import os
from pathlib import Path
import socket
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from orbis_sentinel import recovery_secondary_health_native as native, recovery_secondary_health_units as units
from orbis_sentinel.bootstrap_source import fail
import test_recovery_secondary_health_units as fixtures


class Manager:
    def __init__(self, profile):
        self.profile = profile
        self.events = []
        self.loaded = set()
        self.running = set()
        self.fail_start = None
        self.health_failure = None
        self.fail_health_at_stop = None

    def locate_units(self, plan, *, unit_root):
        for name in plan['units']:
            path = unit_root / name
            if path.exists() and str(path) not in plan['files']:
                fail()

    def state(self, name):
        if name not in self.loaded:
            return {'LoadState': 'not-found', 'ActiveState': 'inactive', 'FragmentPath': '', 'DropInPaths': ''}
        running = name in self.running
        state = {**self.profile['expected'][name], 'ActiveState': 'active' if running else 'inactive',
                 'SubState': 'running' if running else 'dead', 'Result': 'success'}
        if name == units.HEALTH_SERVICE and self.health_failure is not None:
            state.update({'ActiveState': 'failed', 'SubState': 'failed', 'Result': 'exit-code',
                          'MainPID': '0', 'ControlPID': '0', 'ControlGroup': '', 'Job': '',
                          'KillMode': 'control-group', **self.health_failure})
        return state

    def show(self, name, fields):
        state = self.state(name)
        return {field: state[field] for field in fields}

    def reload(self):
        self.events.append(('reload',))
        self.loaded = {path.name for name in self.profile['files'] if (path := Path(name)).exists()}

    def start(self, name):
        self.events.append(('start', name))
        self.running.add(name)
        if name == self.fail_start:
            raise OSError('controlled start failure')

    def stop(self, name):
        self.events.append(('stop', name))
        self.running.remove(name)
        if name == units.HEALTH_SERVICE:
            self.health_failure = self.fail_health_at_stop

    def reset_failed_health_service(self):
        self.events.append(('reset-failed', units.HEALTH_SERVICE))
        self.health_failure = None


class HealthNativeTests(unittest.TestCase):
    def setUp(self):
        source = fixtures.HealthUnitTests('test_signs_only_distinct_loopback_service_and_public_certificate')
        source.setUp()
        self.addCleanup(source.doCleanups)
        self.package, self.review, self.expected = source.package, source.review, source.expected
        self.directory = source.directory
        self.manager = Manager(units.plan(self.package, self.review, self.expected, os.getpid()))
        self.phase = True
        move = patch.object(native, '_move', side_effect=self.move)
        move.start()
        self.addCleanup(move.stop)

    @staticmethod
    def move(parent, source, target):
        os.link(source, target, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
        os.unlink(source, dir_fd=parent)
        os.fsync(parent)

    def hold(self):
        return native._manage_health_units(self.package, self.review, self.expected,
                                           lambda: True, lambda: self.phase, self.manager)

    def assert_clean(self):
        self.assertEqual(list(self.directory.iterdir()), [])
        self.assertEqual(self.manager.running, set())
        self.assertEqual(self.manager.loaded, set())

    def test_start_stop_and_exact_cleanup_survive_loss_of_promotion_authority(self):
        with self.hold():
            self.assertEqual(self.manager.running, {units.SOCKET, units.HEALTH_SERVICE})
            self.assertEqual(set(path.name for path in self.directory.iterdir()), self.manager.running)
            self.phase = False
        self.assert_clean()
        self.assertEqual(self.manager.events, [('reload',), ('start', units.SOCKET), ('start', units.HEALTH_SERVICE),
                                              ('stop', units.SOCKET), ('stop', units.HEALTH_SERVICE), ('reload',)])

    def test_partial_start_stops_only_the_exact_owned_units(self):
        self.manager.fail_start = units.HEALTH_SERVICE
        with self.assertRaises(OSError), self.hold():
            self.fail('A partial start was accepted')
        self.assert_clean()
        self.assertIn(('stop', units.SOCKET), self.manager.events)
        self.assertIn(('stop', units.HEALTH_SERVICE), self.manager.events)

    def test_failed_owned_stop_retains_original_exchange_error_and_both_states(self):
        earlier = RuntimeError('first exchange refusal')
        first_stop = self.manager.stop

        def stop(name):
            first_stop(name)
            self.manager.running.add(name)

        with (patch.object(self.manager, 'stop', side_effect=stop),
              self.assertRaisesRegex(ValueError, 'active/running/success -> active/running/success') as error):
            with self.hold():
                raise earlier
        self.assertIs(error.exception.__cause__, earlier)
        self.assertIn(units.SOCKET, str(error.exception))
        self.assertEqual({path.name for path in self.directory.iterdir()}, {units.HEALTH_SERVICE, units.SOCKET})

    def test_stopped_failed_worker_clears_only_owned_unit_and_preserves_original_error(self):
        self.manager.fail_health_at_stop = {}
        earlier = RuntimeError('first exchange refusal')
        with self.assertRaises(RuntimeError) as refused, self.hold():
            raise earlier
        self.assertIs(refused.exception, earlier)
        self.assert_clean()
        self.assertEqual(self.manager.events[-4:], [('stop', units.SOCKET), ('stop', units.HEALTH_SERVICE),
                                                    ('reset-failed', units.HEALTH_SERVICE), ('reload',)])

    def test_no_exchange_exception_still_refuses_a_failed_worker_after_cleanup(self):
        self.manager.fail_health_at_stop = {}
        with self.assertRaisesRegex(ValueError, 'failed before cleanup'), self.hold():
            pass
        self.assert_clean()

    def test_stopped_failed_worker_with_live_control_group_is_not_reset(self):
        self.manager.fail_health_at_stop = {'ControlGroup': '/system.slice/' + units.HEALTH_SERVICE}
        with self.assertRaisesRegex(ValueError, 'failed/failed/exit-code'), self.hold():
            pass
        self.assertFalse(any(action == 'reset-failed' for action, *_ in self.manager.events))
        self.assertEqual({path.name for path in self.directory.iterdir()}, {units.HEALTH_SERVICE, units.SOCKET})

    def test_unavailable_diagnostic_state_does_not_block_owned_cleanup(self):
        inspect = self.manager.show

        def show(name, fields):
            if fields == ('SubState', 'Result'):
                raise OSError('diagnostic lookup refused')
            return inspect(name, fields)

        with patch.object(self.manager, 'show', side_effect=show), self.hold():
            pass
        self.assert_clean()

    def test_vacancy_and_foreign_publication_race_preserve_exact_foreign_bytes(self):
        foreign = self.directory / units.HEALTH_SERVICE
        foreign.write_bytes(b'foreign')
        with self.assertRaises(ValueError), self.hold():
            self.fail('A foreign unit was adopted')
        self.assertEqual(foreign.read_bytes(), b'foreign')
        foreign.unlink()

        def race(parent, staged, target):
            foreign.write_bytes(b'foreign during atomic publication')
            self.move(parent, staged, target)

        with patch.object(native, '_move', side_effect=race), self.assertRaises(FileExistsError), self.hold():
            self.fail('A publication race was adopted')
        self.assertEqual(foreign.read_bytes(), b'foreign during atomic publication')
        self.assertEqual(list(self.directory.iterdir()), [foreign])
        self.assertEqual(self.manager.events, [])

    def test_replaced_loaded_file_is_neither_stopped_nor_removed(self):
        target = self.directory / units.SOCKET
        with self.assertRaises(ValueError):
            with self.hold():
                target.unlink()
                target.write_bytes(b'foreign replacement')
        self.assertEqual(target.read_bytes(), b'foreign replacement')
        self.assertFalse(any(action == 'stop' for action, *_ in self.manager.events))
        self.assertTrue((self.directory / units.HEALTH_SERVICE).is_file())

    def test_exchange_joins_worker_and_root_probe_once_before_cleanup(self):
        active = Event()
        marks = []
        identity = object()
        process = SimpleNamespace(identity=identity, verify=lambda: None)

        @contextmanager
        def observed(*_, **_options):
            yield process

        @contextmanager
        def authority():
            root, worker = socket.socketpair()
            with root, worker:
                listener = SimpleNamespace(settimeout=lambda _: None, accept=lambda: (root, None))

                def publish(expected, verify):
                    self.assertTrue(verify(expected))
                    return lambda: verify(expected)

                yield listener, publish

        with (patch.object(native.authority, 'hold_health_listener', side_effect=authority),
              patch.object(units, 'hold_loaded_health_process', side_effect=observed),
              native.hold_health_worker(self.package, self.review, self.expected, lambda: True,
                                        lambda: self.phase, system=self.manager) as (hold, verify, exchange)):
            def probe():
                marks.append('root-tls')
                active.set()

            def serve(_):
                self.assertTrue(active.wait(timeout=3))
                self.assertTrue(verify())
                with hold(self.review.origin, self.review.successor.stage_sha256) as witness:
                    self.assertIs(witness.identity, identity)
                marks.append('worker')

            exchange(serve, probe)
            with self.assertRaises(ValueError):
                exchange(serve, probe)
            with self.assertRaises(ValueError):
                verify()
        self.assert_clean()
        self.assertEqual(marks, ['root-tls', 'worker'])
