"""Render and check the recovery certificate's isolated systemd health units."""

from contextlib import closing, contextmanager
import os
from pathlib import Path

from . import host_source_publication as publisher, recovery_secondary_units as templates
from .bootstrap_source import digest, fail
from .recovery_https_edge import TAILSCALE_BIND
from .recovery_https_install import EdgeSystem
from .recovery_secondary_health_entry import AUTHORITY_DIRECTORY, CREDENTIALS, MODE
from .recovery_secondary_https_namespace import NAME, namespace
from .recovery_secondary_pre_cas_broker import HEALTH_PRINCIPAL, hold_supervised_health_process
from .recovery_secondary_promotion import _validate_review
from .recovery_secondary_startup import _package_identity
from .recovery_secondary_tls_health import HEALTH_DESCRIPTOR, HEALTH_SERVICE, health_port
from .recovery_tailscale_units import LAUNCHER


SOCKET = HEALTH_SERVICE.removesuffix('.service') + '.socket'
UNIT_ROOT = Path('/run/systemd/system')
SCHEMA = 'orbis.sentinel-secondary-renewal-health-units.v1'


def plan(package, review, expected_review_sha256, root_pid):
    """Derive ephemeral unit bytes solely from the signed package and exact review."""
    _validate_review(review, expected_review_sha256)
    package_sha256 = _package_identity(package)
    launch = package['launcher']
    primary = package['units']
    if (type(root_pid) is not int or not 1 < root_pid < 2**31
            or type(launch) is not str or not LAUNCHER.fullmatch(launch) or len(launch) > 256
            or type(primary) is not dict or set(primary) != set(templates.PRIMARY_TEMPLATES)
            or any(type(primary[key]) is not bytes or digest(primary[key]) != expected
                   for key, expected in templates.PRIMARY_TEMPLATES.items())):
        fail()

    port = health_port(review.origin)
    state = namespace(NAME).state
    material = state / 'generations' / review.successor.generation
    if any(not all(character.isascii() and (character.isalnum() or character in '/_.-')
                   for character in str(path)) for path in (state, material)):
        fail()
    argv = ['/usr/bin/python3', '-I', '-B', launch, MODE, review.successor.stage_sha256, str(root_pid)]
    source_service, source_socket = templates.PRIMARY_TEMPLATES
    service_source = primary[source_service]
    protected = templates._profile(service_source)['Service']['InaccessiblePaths'][0]
    service = templates._replace(service_source, {
        'Description=Orbis Sentinel independent recovery HTTPS transport': 'Description=Orbis Sentinel TLS health check',
        f'Requires={source_socket}': f'Requires={SOCKET}',
        f'After={source_socket}': f'After={SOCKET}',
        'Type=simple': 'Type=exec',
        'User=orbis-sentinel-https': 'User=' + HEALTH_PRINCIPAL,
        'Group=orbis-sentinel-https': 'Group=' + HEALTH_PRINCIPAL,
        'EnvironmentFile=/etc/orbis-sentinel/recovery-https.env': None,
        'ExecStart=/usr/bin/python3 -I ${ORBIS_SENTINEL_EDGE_RUNTIME} --recovery-https-edge':
            'ExecStart=' + ' '.join(argv),
        'Restart=on-failure': 'Restart=no',
        'RestartSec=3s': 'RuntimeMaxSec=12s',
        'RestrictAddressFamilies=AF_INET': 'RestrictAddressFamilies=AF_INET AF_UNIX',
        'InaccessiblePaths=' + protected: 'InaccessiblePaths=' + protected + ' -/etc/orbis-sentinel -' + str(state),
    }, (f'LoadCredential=secondary-edge-chain:{material}/chain.pem',
        f'LoadCredential=secondary-edge-key:{material}/key.pem'))
    service += ('SystemCallFilter=@system-service\n'
                'UnsetEnvironment=MEMORY_PRESSURE_WATCH MEMORY_PRESSURE_WRITE\n'
                'TemporaryFileSystem=/run:ro /var:ro\n'
                f'BindReadOnlyPaths={CREDENTIALS} {AUTHORITY_DIRECTORY}\n')
    address = f'{TAILSCALE_BIND}:{port}'
    socket = ('[Unit]\nDescription=Orbis Sentinel isolated TLS health socket\n\n'
              '[Socket]\nAccept=no\n'
              f'Service={HEALTH_SERVICE}\nFileDescriptorName={HEALTH_DESCRIPTOR}\nListenStream={address}\n'
              'Backlog=1\nNoDelay=yes\nFreeBind=no\nReusePort=no\n'
              'IPAddressDeny=any\nIPAddressAllow=127.0.0.0/8\n')
    body = {HEALTH_SERVICE: service.encode('ascii'), SOCKET: socket.encode('ascii')}
    for item in body.values():
        templates._profile(item)
    files = {str(UNIT_ROOT / name): content for name, content in body.items()}
    expected = {name: {'LoadState': 'loaded', 'NeedDaemonReload': 'no', 'DropInPaths': '', 'Names': name,
                       'FragmentPath': str(UNIT_ROOT / name)} for name in body}
    expected[SOCKET].update(Listen=address + ' (Stream)', Accept='no', FileDescriptorName=HEALTH_DESCRIPTOR,
                            Triggers=HEALTH_SERVICE)
    return {'schema': SCHEMA, 'packageSha256': package_sha256, 'reviewSha256': expected_review_sha256,
            'operationId': review.successor.operation, 'nativeSha256': review.successor.native_sha256,
            'execStart': argv, 'files': files, 'expected': expected}


@contextmanager
def hold_loaded_health_units(package, review, expected_review_sha256, verify_package, *, show=None):
    """Verify exact already loaded files without installing or starting units."""
    publisher._root()
    unit_plan = plan(package, review, expected_review_sha256, os.getpid())
    show = EdgeSystem._show if show is None else show
    with closing(publisher._Pins()) as pins:
        for name, body in unit_plan['files'].items():
            if pins.file(Path(name), 16384, 0o644) != body:
                fail()

        def verify():
            verify_package()
            pins.verify()
            for name, wanted in unit_plan['expected'].items():
                if show(name, tuple(wanted)) != wanted:
                    fail()
            pins.verify()
            return True

        verify()
        yield verify
        verify()


@contextmanager
def hold_loaded_health_process(package, review, expected_review_sha256, verify_package, *, show=None):
    """Match the exact native health-only invocation against its signed unit bytes."""
    with (hold_loaded_health_units(package, review, expected_review_sha256, verify_package, show=show) as verify_unit,
          hold_supervised_health_process(review.origin, review.successor.stage_sha256, package=package,
              verify_package=verify_package, verify_unit=verify_unit, show=show) as process):
        yield process
