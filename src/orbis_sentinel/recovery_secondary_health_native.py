"""Own only the transient TLS health service and its fixed Root authority."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, closing
import os
from pathlib import Path
import re

from . import host_source_publication as publisher, recovery_https_install as retained
from . import recovery_secondary_health_owner as authority, recovery_secondary_health_units as units
from .bootstrap_source import fail, seal
from .recovery_secondary_install import SecondaryNativeSystem
from .recovery_tailscale_companion_install import _move


class HealthSystem(SecondaryNativeSystem):
    @staticmethod
    def show(name, fields):
        return retained.EdgeSystem._show(name, fields)

    @staticmethod
    def reset_failed_health_service():
        retained._command(retained.SYSTEMCTL, 'reset-failed', units.HEALTH_SERVICE)


def _state_description(system, name, active):
    try:
        detail = system.show(name, ('SubState', 'Result'))
        values = active, detail['SubState'], detail['Result']
    except Exception:
        values = active, '', ''
    return '/'.join(value if type(value) is str and re.fullmatch(r'[a-z-]{1,32}', value) else 'unknown'
                    for value in values)


def _owned_path(parent, name, fd, stamp, body, *, foreign_ok=False):
    owned = os.fstat(fd)
    # Rename changes ctime. The retained fd and all content/layout facts still match.
    if stamp is not None and (seal(owned)[:-1] != stamp or os.pread(fd, len(body) + 1, 0) != body):
        fail()
    found = []
    for candidate in (name, '.' + name + '.pending'):
        try:
            info = os.stat(candidate, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if not os.path.samestat(info, owned) or seal(info) != seal(owned):
            if foreign_ok:
                continue
            fail()
        found.append(candidate)
    if len(found) != 1 or owned.st_nlink != 1 or (found[0] == name and stamp is None):
        fail()
    return found[0]


@contextmanager
def _manage_health_units(package, review, review_sha256, verify_package, verify_phase, system):
    plan = units.plan(package, review, review_sha256, os.getpid())
    order = units.HEALTH_SERVICE, units.SOCKET
    names = {name: Path(plan['expected'][name]['FragmentPath']) for name in order}
    owned = {}

    def scan():
        allowed = {str(names[name]): None for name in owned}
        system.locate_units({'units': order, 'files': allowed}, unit_root=units.UNIT_ROOT)

    def verify():
        if verify_phase() is not True or verify_package() is False:
            fail()

    with closing(publisher._Pins()) as pins, ExitStack() as held:
        parent = pins.directory(units.UNIT_ROOT)
        verify()
        scan()
        for name in order:
            state = system.state(name)
            if (state['LoadState'] != 'not-found' or state['ActiveState'] != 'inactive' or state['FragmentPath']
                    or state['DropInPaths']
                    or any(publisher._exists(parent, child) for child in (name, '.' + name + '.pending'))):
                fail()
        manager_seen = False
        exchange_error = None
        try:
            for name in order:
                verify()
                pins.verify()
                hidden = '.' + name + '.pending'
                body = plan['files'][str(names[name])]
                fd = os.open(hidden, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o644, dir_fd=parent)
                held.callback(os.close, fd)
                owned[name] = (fd, None, body)
                os.fchmod(fd, 0o644)
                with os.fdopen(fd, 'wb', closefd=False) as output:
                    output.write(body)
                    output.flush()
                    os.fsync(fd)
                owned[name] = (fd, seal(os.fstat(fd))[:-1], body)
                pins.verify()
                _move(parent, hidden, name)
                if _owned_path(parent, name, *owned[name]) != name:
                    fail()

            scan()
            verify()
            manager_seen = True
            system.reload()
            with units.hold_loaded_health_units(package, review, review_sha256, verify_package,
                                                show=system.show) as verify_units:
                for name in reversed(order):
                    verify()
                    verify_units()
                    system.start(name)
                yield
        except BaseException as error:
            exchange_error = error
            raise
        finally:
            pins.verify()
            worker_failed = False
            if owned:
                paths = {name: _owned_path(parent, name, *claim, foreign_ok=not manager_seen)
                         for name, claim in owned.items()}
                if manager_seen:
                    scan()
                    for name in reversed(order):
                        current = system.state(name)
                        if current['ActiveState'] == 'inactive':
                            continue
                        initial = _state_description(system, name, current['ActiveState'])
                        if (paths.get(name) != name or current['LoadState'] != 'loaded' or current['DropInPaths']
                                or current['FragmentPath'] != str(names[name])
                                or _owned_path(parent, name, *owned[name]) != name):
                            fail()
                        system.stop(name)
                        stopped = system.state(name)
                        if name == units.HEALTH_SERVICE and stopped['ActiveState'] == 'failed':
                            failed_idle = {
                                'LoadState': 'loaded', 'ActiveState': 'failed', 'SubState': 'failed',
                                'FragmentPath': str(names[name]), 'DropInPaths': '', 'NeedDaemonReload': 'no',
                                'MainPID': '0', 'ControlPID': '0', 'ControlGroup': '', 'Job': '',
                                'KillMode': 'control-group',
                            }
                            if (system.show(name, tuple(failed_idle)) == failed_idle
                                    and _owned_path(parent, name, *owned[name]) == name):
                                # systemd keeps the failed result after a successful stop.
                                system.reset_failed_health_service()
                                stopped = system.state(name)
                                worker_failed = True
                        if stopped['ActiveState'] != 'inactive':
                            final = _state_description(system, name, stopped['ActiveState'])
                            message = (f'Transient health unit {name} did not stop '
                                       f'({initial} -> {final}).')
                            raise ValueError(message) from exchange_error
                for name, path in paths.items():
                    pins.verify()
                    if _owned_path(parent, name, *owned[name], foreign_ok=not manager_seen) != path:
                        fail()
                    os.unlink(path, dir_fd=parent)
                os.fsync(parent)
                if manager_seen:
                    system.reload()
                    scan()
                    for name in order:
                        current = system.state(name)
                        if (current['ActiveState'] != 'inactive' or current['LoadState'] != 'not-found'
                                or current['FragmentPath'] or current['DropInPaths']):
                            fail()
            if worker_failed and exchange_error is None:
                raise ValueError('The transient TLS health service failed before cleanup.')


@contextmanager
def hold_health_worker(package, review, review_sha256, verify_package, verify_phase, *, system=None):
    """Drive the Root TLS observation and exclusive proof under exact native custody."""
    publisher._root()
    system = HealthSystem() if system is None else system
    expected = None
    verify_endpoint = None
    attempted = False

    @contextmanager
    def hold_process(origin, stage):
        if expected is None or (origin, stage) != (review.origin, review.successor.stage_sha256):
            fail()
        with units.hold_loaded_health_process(package, review, review_sha256, verify_package,
                                             show=system.show) as process:
            if process.identity != expected:
                fail()
            yield process

    def verify_process(candidate):
        with hold_process(review.origin, review.successor.stage_sha256) as observed:
            observed.verify()
            return candidate == observed.identity

    def check_endpoint():
        if verify_endpoint is None or verify_phase() is not True:
            fail()
        return verify_endpoint()

    def exchange(serve, observe):
        nonlocal expected, verify_endpoint, attempted
        if attempted or verify_phase() is not True:
            fail()
        attempted = True
        try:
            with (authority.hold_health_listener() as (root_listener, publish),
                  _manage_health_units(package, review, review_sha256, verify_package, verify_phase, system)):
                with units.hold_loaded_health_process(package, review, review_sha256, verify_package,
                                                     show=system.show) as initial:
                    expected = initial.identity
                verify_endpoint = publish(expected, verify_process)
                root_listener.settimeout(5)
                connection, _ = root_listener.accept()
                with connection, ThreadPoolExecutor(max_workers=1) as task:
                    outcome = task.submit(observe)
                    serve(connection)
                    outcome.result(timeout=5)
        finally:
            verify_endpoint = None
            expected = None

    yield hold_process, check_endpoint, exchange
