"""Install only the fixed, separately approved secondary recovery service files."""

from contextlib import closing, contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys
import time
from types import SimpleNamespace

from . import host_source_publication as publisher, recovery_https_install as retained
from . import recovery_secondary_broker as broker, recovery_secondary_relay as relay
from . import recovery_secondary_units as edge_units
from . import recovery_sessions
from . import recovery_tailscale_units as relay_units
from .bootstrap_source import PrivateDirectory, PrivateFile, digest, encoded, fail
from .recovery_listener_install import _make_protected_directory, _new_file, _tls_get
from .recovery_https_edge import SECONDARY_COOKIE_PREFIX
from .recovery_gateway import API
from .recovery_secondary_https_namespace import NAME, hold_staged_secondary_https, namespace
from .recovery_secondary_proof import BROKER_GROUP, broker_group_id
from .recovery_secondary_startup import (
    _held_startup_selection, _package_identity, _plan, _require_local_owner, hold_configured_secondary_package,
    publish_secondary_startup, reviewed_host_scope,
)
from .recovery_worker_provision import _subdirectory


SCHEMA = 'orbis.sentinel-recovery-secondary-native-plan.v1'
INTENT = 'native-install-intent.json'
BOOT = 'orbis-sentinel-recovery-secondary-boot.service'
BOOT_INTENT = 'secondary-boot-intent.json'
BOOT_COMMAND = '--resume-secondary-tailscale-recovery'
UNIT_SEARCH_PATH = re.compile(r'/[A-Za-z0-9_./-]+')
LOCAL_HTTPS_SERVICE = 'orbis-sentinel-recovery-https.service'
BOOT_LOCAL_OWNER = '# Secondary recovery starts the reviewed local HTTPS service before observing it.'
SERVICE_FAILED = ('failed', 'failed', 'exit-code')
SOCKET_LIMITED = ('failed', 'failed', 'service-start-limit-hit')
UNIT_INACTIVE = ('inactive', 'dead', 'success')
SOCKET_ACTIVE = {('active', 'listening', 'success'), ('active', 'running', 'success')}
SERVICE_AVAILABLE = {UNIT_INACTIVE, ('active', 'running', 'success'), ('activating', 'start', 'success')}
STARTUP_TRANSPORT_ERRORS = (ConnectionRefusedError, ConnectionResetError, TimeoutError, ssl.SSLEOFError)


def _native_plan(package, selected, launch, review, *, host_scope=None):
    edge = _plan(package, launch, selected, review['tailscaleProfile'])
    if digest(encoded(edge)) != selected['unitPlanSha256']:
        fail()
    proof = broker.plan(package['launcher'], _package_identity(package))
    guard = relay.unit_plan(package, review['tailscaleBinding']['relayPort'], host_scope=host_scope)
    files = {**proof['files'], **edge['files'], **guard['files']}
    if len(files) != 7:
        fail()
    namespace_state = namespace(NAME)
    units = (broker.SOCKET, broker.SERVICE, namespace_state.socket, namespace_state.service, relay.SOCKET, relay.SERVICE)
    return {'schema': SCHEMA, 'operationId': selected['operationId'], 'launchSha256': selected['launchSha256'],
            'packageSha256': _package_identity(package), 'units': list(units), 'files': files}


class SecondaryNativeSystem:
    @staticmethod
    def locate_units(plan, *, unit_root=None):
        unit_root = retained.UNIT_ROOT if unit_root is None else unit_root
        paths = retained._command(retained.SYSTEMCTL, 'show', '--no-pager',
                                  '--property=UnitPath', '--value').decode('ascii').split()
        if (not 0 < len(paths) <= 32 or str(unit_root) not in paths
                or any(not UNIT_SEARCH_PATH.fullmatch(item) or '..' in Path(item).parts for item in paths)):
            fail()
        names = set(plan['units'])
        stems = tuple(name.split('@')[0] + '@' for name in names if name.endswith('@.service'))
        allowed = set(plan['files']) | {str(Path(item).parent) for item in plan['files']}
        for folder in {Path(item).resolve() for item in paths}:
            try:
                inventory = os.scandir(folder)
            except FileNotFoundError:
                continue
            with inventory:
                for index, child in enumerate(inventory):
                    if index >= 8192:
                        fail()
                    name = child.name
                    related = name.removesuffix('.d') in names or (
                        name.startswith(stems) and name.endswith(('.service', '.service.d')))
                    if related and (folder != unit_root or str(child.path) not in allowed):
                        fail()

    @staticmethod
    def ensure_group():
        retained._command('/usr/bin/systemd-sysusers', '-', value=f'g {BROKER_GROUP} -\n'.encode('ascii'))
        gid = broker_group_id()
        with open('/etc/passwd', 'rb') as database:
            accounts = database.read(1048577)
        if len(accounts) > 1048576:
            fail()
        for line in accounts.splitlines():
            fields = line.split(b':')
            if len(fields) >= 4 and fields[3].isdigit() and int(fields[3]) == gid:
                fail()

    @staticmethod
    def reload():
        retained._command(retained.SYSTEMCTL, 'daemon-reload')

    @staticmethod
    def state(unit):
        return retained.EdgeSystem._show(unit, ('LoadState', 'ActiveState', 'FragmentPath', 'DropInPaths',
                                                'NeedDaemonReload'))

    @staticmethod
    def show(unit, fields):
        return retained.EdgeSystem._show(unit, fields)

    @staticmethod
    def reset_secondary_https_start_limit():
        edge = namespace(NAME)
        retained._command(retained.SYSTEMCTL, 'reset-failed', edge.service, edge.socket)

    @staticmethod
    def start(unit):
        retained._command(retained.SYSTEMCTL, 'start', unit)

    @staticmethod
    def stop(unit):
        retained._command(retained.SYSTEMCTL, 'stop', unit)


@contextmanager
def _hold_secondary_https_units(plan, verify, system):
    """Hold the exact selected unit files and require stable native manager state."""
    publisher._root()
    edge = namespace(NAME)
    service, listener = retained.UNIT_ROOT / edge.service, retained.UNIT_ROOT / edge.socket
    drop_in = listener.with_name(listener.name + '.d') / edge_units.DROP_IN
    files = plan['files']
    if (plan.get('schema') != edge_units.SCHEMA or set(files) != {str(path) for path in (service, listener, drop_in)}
            or not callable(verify)):
        fail()
    units = {'units': (edge.service, edge.socket), 'files': files}
    identity_fields = ('Id', 'LoadState', 'FragmentPath', 'DropInPaths', 'NeedDaemonReload')
    state_fields = ('ActiveState', 'SubState', 'Result')
    with closing(publisher._Pins()) as pins:
        for name, item in files.items():
            expected = item['body'].encode('ascii')
            if (item['mode'] != 0o644 or item['sha256'] != digest(expected)
                    or retained._read_fixed(pins, Path(name), 0o644) != expected):
                fail()

        def read(path, override):
            observed = system.show(path.name, (*identity_fields, *state_fields))
            if tuple(observed[key] for key in identity_fields) != (
                    path.name, 'loaded', str(path), override, 'no'):
                fail()
            return tuple(observed[key] for key in state_fields)

        def observe():
            system.locate_units(units)
            before = read(service, ''), read(listener, str(drop_in))
            if verify() is not True:
                fail()
            pins.verify()
            if before != (read(service, ''), read(listener, str(drop_in))):
                fail()
            return before

        yield observe


def secondary_https_start_limit_hit(plan, verify, *, system=None):
    """Identify only the reviewed service exit and its socket start-limit refusal."""
    system = SecondaryNativeSystem() if system is None else system
    with _hold_secondary_https_units(plan, verify, system) as observe:
        return observe() == (SERVICE_FAILED, SOCKET_LIMITED)


def reopen_secondary_https_socket(plan, verify, *, system=None):
    """Reopen the selected HTTPS socket after the writer authenticates repair authority."""
    system = SecondaryNativeSystem() if system is None else system
    with _hold_secondary_https_units(plan, verify, system) as observe:
        service, listener = observe()
        if listener in SOCKET_ACTIVE and service in SERVICE_AVAILABLE:
            return False
        if listener not in (SOCKET_LIMITED, UNIT_INACTIVE) or service not in (SERVICE_FAILED, UNIT_INACTIVE):
            fail()
        if (service, listener) != (UNIT_INACTIVE, UNIT_INACTIVE):
            system.reset_secondary_https_start_limit()
            if observe() != (UNIT_INACTIVE, UNIT_INACTIVE):
                fail()
        system.start(namespace(NAME).socket)
        service, listener = observe()
        if service not in SERVICE_AVAILABLE or listener not in SOCKET_ACTIVE:
            fail()
        return True


def stop_reopened_secondary_https_socket(plan, verify, *, system):
    """Close only the exact socket temporarily opened by an unsuccessful repair."""
    with _hold_secondary_https_units(plan, verify, system) as observe:
        _, listener = observe()
        if listener in SOCKET_ACTIVE:
            system.stop(namespace(NAME).socket)
            _, listener = observe()
        if listener not in (SOCKET_LIMITED, UNIT_INACTIVE):
            fail()


def install_secondary_native(package, verify_package, *, system=None, resume=False, host_scope=None):
    """Place exact native files and start the local broker and HTTPS listener."""
    publisher._root()
    system = SecondaryNativeSystem() if system is None else system
    with _held_startup_selection() as (selected, launch, review, _, verify_launch):
        plan = _native_plan(package, selected, launch, review, host_scope=host_scope)
        state_path = namespace(NAME).state
        record = encoded({'schema': SCHEMA, 'operationId': selected['operationId'],
                          'planSha256': digest(encoded(plan))})

        def verify_source():
            verify_package()
            verify_launch()

        with PrivateDirectory(state_path) as root, _subdirectory(root, 'native-install', create=not resume) as directory:
            fcntl.flock(directory.fd, (fcntl.LOCK_SH if resume else fcntl.LOCK_EX) | fcntl.LOCK_NB)
            namespace_state = namespace(NAME)
            drop_in = retained.UNIT_ROOT / (namespace_state.socket + '.d')
            verify_source()
            system.locate_units(plan)
            if not publisher._exists(directory.fd, INTENT):
                if resume:
                    fail()
                for unit in plan['units']:
                    # systemd requires an instance for show on a template. The
                    # unit search above still checks the template and all instances.
                    probe = unit.replace('@.service', '@orbis-vacancy-probe.service') if unit == relay.SERVICE else unit
                    observed = system.state(probe)
                    if (observed['LoadState'] != 'not-found' or observed['FragmentPath'] or observed['DropInPaths']
                            or observed['ActiveState'] != 'inactive'):
                        fail()
                for filename in plan['files']:
                    file = Path(filename)
                    if os.path.lexists(file) or os.path.lexists(file.with_name('.' + file.name + '.pending')):
                        fail()
                if os.path.lexists(drop_in):
                    fail()
                _new_file(directory.path / INTENT, record, 0o600)
            with PrivateFile(directory, INTENT, 4096) as intent:
                if intent.body != record:
                    fail()
                verify_source()
                intent.verify()
                if resume:
                    broker_group_id()
                else:
                    system.ensure_group()
                    _make_protected_directory(drop_in, private=False)
                    for filename, artifact in plan['files'].items():
                        verify_source()
                        intent.verify()
                        body = artifact['body'].encode('ascii')
                        if artifact['mode'] != 0o644 or digest(body) != artifact['sha256']:
                            fail()
                        _new_file(Path(filename), body, 0o644)
                    system.reload()
                system.locate_units(plan)
                with closing(publisher._Pins()) as pins:
                    for path, expected in plan['files'].items():
                        if retained._read_fixed(pins, Path(path), 0o644) != expected['body'].encode('ascii'):
                            fail()
                    for unit in (broker.SOCKET, namespace_state.socket, namespace_state.service):
                        verify_source()
                        intent.verify()
                        pins.verify()
                        observed = system.state(unit)
                        drop_ins = str(drop_in / '10-installation.conf') if unit == namespace_state.socket else ''
                        if (observed['LoadState'] != 'loaded' or observed['NeedDaemonReload'] != 'no'
                                or observed['FragmentPath'] != str(retained.UNIT_ROOT / unit)
                                or observed['DropInPaths'] != drop_ins):
                            fail()
                        system.start(unit)
                    pins.verify()
                return plan


def _signed_out_secondary(staged, config):
    target = SimpleNamespace(request={'profile': config}, facts={'certificateSha256': staged.certificate_sha256},
                             verify=staged.verify)
    status, body, headers, certificate = _tls_get(
        staged.origin, publisher._tls(), API + '/session', 'application/json; charset=utf-8', retained=target,
    )
    cookies = [value for name, value in headers if name.lower() == 'set-cookie']
    if (status != 200 or body != b'{"authenticated":false}' or certificate != staged.certificate_sha256
            or len(cookies) != 1 or not cookies[0].startswith(SECONDARY_COOKIE_PREFIX + 'binding=')):
        fail()


def _wait_signed_out_secondary(staged, config, *, window=16, retry_errors=STARTUP_TRANSPORT_ERRORS):
    deadline = time.monotonic() + window
    while True:
        try:
            return _signed_out_secondary(staged, config)
        except retry_errors:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(0.1, remaining))


def enable_secondary_native(package, verify_package, inspect_primary, *, system=None, observation_system=None,
                            resume=False, host_scope=None):
    """Start the private provider relay only after the signed-out gateway responds."""
    publisher._root()
    system = SecondaryNativeSystem() if system is None else system
    plan = install_secondary_native(package, verify_package, system=system, resume=resume, host_scope=host_scope)
    admission = publish_secondary_startup(package=package, verify_package=verify_package,
                                          inspect_primary=inspect_primary, policy_inputs=relay.INPUTS,
                                          system=observation_system, resume=resume)
    with _held_startup_selection() as (selected, launch, review, _, verify_launch):
        if (_native_plan(package, selected, launch, review, host_scope=host_scope) != plan
                or admission.origin != review['tailscaleProfile']['origin']):
            fail()
        primary = retained.LocalRecoveryPredecessor(**review['localPredecessor'])
        with hold_staged_secondary_https(NAME, launch['publicGeneration'], launch['publicStageSha256'],
                                         primary, lambda: _require_local_owner(primary, inspect_primary),
                                         verify_public=True, selected=True) as staged:
            # The existing paired worker reconciles the selected secondary listener.
            _wait_signed_out_secondary(staged, review['tailscaleProfile'], window=8, retry_errors=(OSError, ValueError))
            verify_package()
            verify_launch()
            system.locate_units(plan)
            with closing(publisher._Pins()) as pins:
                for path, expected in plan['files'].items():
                    if retained._read_fixed(pins, Path(path), 0o644) != expected['body'].encode('ascii'):
                        fail()
                observed = system.state(relay.SOCKET)
                if (observed['LoadState'] != 'loaded' or observed['NeedDaemonReload'] != 'no'
                        or observed['FragmentPath'] != str(retained.UNIT_ROOT / relay.SOCKET)
                        or observed['DropInPaths']):
                    fail()
                pins.verify()
                system.start(relay.SOCKET)
                if system.state(relay.SOCKET) != {**observed, 'ActiveState': 'active'}:
                    fail()
                pins.verify()
                verify_launch()
                staged.verify()
            return {'phase': 'tailscale-recovery-listening', 'origin': staged.origin,
                    'nativeRelayActive': True, 'operationId': selected['operationId']}


def _boot_plan(package, selected, *, host_scope=None):
    template = package['relayTemplates'][relay_units.BOOT]
    document, profile = relay_units._strict_profile(template)
    launcher = package['launcher']
    if profile != relay_units.BOOT_PROFILE or not relay_units.LAUNCHER.fullmatch(launcher):
        fail()
    if BOOT_LOCAL_OWNER in document.splitlines():
        # Reproduce installed units of older signed packages byte for byte.
        for directive in ('Wants', 'After'):
            previous = f"{directive}={profile['Unit'][directive]}\n"
            document = document.replace(previous, f'{previous.rstrip()} {LOCAL_HTTPS_SERVICE}\n')
    command = f'/usr/bin/python3 -I -B {launcher} {BOOT_COMMAND}'
    body = document.replace('ExecStart=/usr/bin/false', 'ExecStart=' + command).replace(
        'After=network-online.target ', 'After=network-online.target orbis-sentinel-recovery.service ').replace(
        'CapabilityBoundingSet=CAP_SYS_PTRACE', 'CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE')
    body = relay_units.scoped_secondary_service(body, host_scope)
    body = (body + '\n[Install]\nWantedBy=multi-user.target\n').encode('ascii')
    relay_units._strict_profile(body)
    record = encoded({'schema': 'orbis.sentinel-recovery-secondary-boot.v1',
                      'launchSha256': selected['launchSha256'], 'unitSha256': digest(body)})
    return body, record


def _check_boot_dependency(pins, unit, *, optional=False):
    folder = unit.parent / relay_units.BOOT_WANTS
    if optional and not os.path.lexists(folder):
        return False
    parent = pins.directory(folder)
    try:
        link = os.stat(unit.name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        if optional:
            return False
        raise
    if (not stat.S_ISLNK(link.st_mode) or link.st_uid != recovery_sessions._OWNER_UID or link.st_nlink != 1
            or os.readlink(unit.name, dir_fd=parent) not in (str(unit), '../' + unit.name)
            or not os.path.samestat(link, os.stat(unit.name, dir_fd=parent, follow_symlinks=False))):
        fail()
    pins.verify()
    return True


def _check_boot_service(system, unit):
    facts = system.state(BOOT)
    if (facts['LoadState'], facts['FragmentPath'], facts['DropInPaths'], facts['NeedDaemonReload']) != (
            'loaded', str(unit), '', 'no'):
        fail()


def _register_secondary_boot(package, verify_package, system, *, host_scope=None):
    """Enable just the fixed service after the first real private admission."""
    unit = retained.UNIT_ROOT / BOOT
    with (_held_startup_selection() as (selected, _, _, _, verify_launch),
          PrivateDirectory(namespace(NAME).state) as root,
          _subdirectory(root, 'native-install') as directory, closing(publisher._Pins()) as pins):
        fcntl.flock(directory.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        body, record = _boot_plan(package, selected, host_scope=host_scope)
        system.locate_units({'units': [BOOT], 'files': {str(unit): None}})
        linked = _check_boot_dependency(pins, unit, optional=True)
        if not publisher._exists(directory.fd, BOOT_INTENT):
            facts = system.state(BOOT)
            if (linked or facts['LoadState'] != 'not-found' or facts['ActiveState'] != 'inactive'
                    or facts['FragmentPath'] or facts['DropInPaths'] or os.path.lexists(unit)
                    or os.path.lexists(unit.with_name('.' + unit.name + '.pending'))):
                fail()
            verify_package()
            verify_launch()
            _new_file(directory.path / BOOT_INTENT, record, 0o600)
        with PrivateFile(directory, BOOT_INTENT, 4096) as intent:
            if intent.body != record:
                fail()
            verify_package()
            verify_launch()
            intent.verify()
            _new_file(unit, body, 0o644)
            system.reload()
            _check_boot_service(system, unit)
            if not linked:
                verify_package()
                verify_launch()
                intent.verify()
                retained._command(retained.SYSTEMCTL, 'enable', BOOT)
            _check_boot_dependency(pins, unit)
            _check_boot_service(system, unit)
            if retained._read_fixed(pins, unit, 0o644) != body:
                fail()
            verify_package()
            verify_launch()
            intent.verify()


def _resume_secondary_boot(local, package, verify_package, system, *, host_scope=None):
    from .recovery_tailscale_companion_install import _require_daemon_context, resume_companion

    _require_daemon_context()
    unit = retained.UNIT_ROOT / BOOT
    with (_held_startup_selection() as (selected, _, review, _, verify_launch),
          PrivateDirectory(namespace(NAME).state) as root,
          _subdirectory(root, 'native-install') as directory, closing(publisher._Pins()) as pins):
        fcntl.flock(directory.fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        body, expected = _boot_plan(package, selected, host_scope=host_scope)
        with PrivateFile(directory, BOOT_INTENT, 4096) as intent:
            if intent.body != expected or retained._read_fixed(pins, unit, 0o644) != body:
                fail()
            _check_boot_dependency(pins, unit)
            _check_boot_service(system, unit)
            if retained.EdgeSystem._show(BOOT, ('MainPID', 'ActiveState')) != {
                    'MainPID': str(os.getpid()), 'ActiveState': 'activating'}:
                fail()
            verify_package()
            verify_launch()
            resume_companion(local, review['localPredecessor']['installation_id'])
            result = enable_secondary_native(package, verify_package, local.inspect_local_startup_owner,
                                             system=system, resume=True, host_scope=host_scope)
            intent.verify()
            pins.verify()
            verify_launch()
            return result


def run_secondary_install(*, resume=False):
    """Activate the selected secondary recovery on the exact installed package."""
    try:
        with closing(publisher._Pins()) as sources:
            publisher._activation_lock(sources)
            if not resume:
                publisher._producer(sources)
            with hold_configured_secondary_package(require_launcher=resume) as (local, package, verify):
                system = SecondaryNativeSystem()
                with _held_startup_selection() as (_, _, review, _, verify_launch):
                    host_scope = reviewed_host_scope(package, review, lambda: local.inspect_local_startup_scope())
                    verify_launch()
                    verify()
                if resume:
                    result = _resume_secondary_boot(local, package, verify, system, host_scope=host_scope)
                else:
                    result = enable_secondary_native(package, verify, local.inspect_local_startup_owner, system=system,
                                                     host_scope=host_scope)
                    _register_secondary_boot(package, verify, system, host_scope=host_scope)
                result = {**result, 'bootRecoveryEnabled': True}
        print(json.dumps(result))
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, subprocess.SubprocessError):
        print('Review the approved Tailscale recovery setup and companion connection, then retry.', file=sys.stderr)
        return 1
