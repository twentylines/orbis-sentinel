"""Render an inactive, package-bound plan for the dedicated recovery relay."""

import re

from .bootstrap_source import HOST_STATE, fail, hash_value


SCHEMA = 'orbis.sentinel-recovery-tailscale-units.v1'
PLAN_FILE = 'tailscale-relay-units.json'
SOCKET = 'orbis-sentinel-recovery-tailscale.socket'
SERVICE = 'orbis-sentinel-recovery-tailscale@.service'
BOOT = 'orbis-sentinel-recovery-tailscale-boot.service'
RENEWAL_SERVICE = 'orbis-sentinel-recovery-renewal.service'
RENEWAL_TIMER = 'orbis-sentinel-recovery-renewal.timer'
MAINTENANCE_SERVICE = 'orbis-sentinel-recovery-maintenance.service'
MAINTENANCE_TIMER = 'orbis-sentinel-recovery-maintenance.timer'
MAINTENANCE_UNITS = (MAINTENANCE_SERVICE, MAINTENANCE_TIMER)
RENEWAL_UNITS = (RENEWAL_SERVICE, RENEWAL_TIMER)
BOOT_WANTS = 'multi-user.target.wants'
BOOT_STAGE = 'boot'
NAMES = (SOCKET, SERVICE)
RELAY_FD_NAME = 'recovery-tailscale-connection'
INPUTS = '/etc/orbis-sentinel/recovery-tailscale'
SECONDARY_HOST_SCOPE = '# Secondary recovery binds its reviewed host installation here.\n'
INACCESSIBLE = 'InaccessiblePaths=-/run/docker.sock -/run/orbis -/var/lib/orbis\n'
LAUNCHER = re.compile(r'/opt/orbis-sentinel/releases/[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?/bin/orbis-sentinel\Z')
KEY = re.compile(r'[A-Za-z][A-Za-z0-9]*\Z')
SOCKET_PROFILE = {
    'Unit': {'Description': 'Orbis Sentinel Tailscale recovery relay listener'},
    'Socket': {
        'ListenStream': '', 'Accept': 'yes', 'FileDescriptorName': RELAY_FD_NAME,
        'Backlog': '16', 'MaxConnections': '8', 'NoDelay': 'yes', 'FreeBind': 'no',
        'ReusePort': 'no', 'IPAddressDeny': 'any', 'IPAddressAllow': '127.0.0.1/32',
    },
}
SERVICE_PROFILE = {
    'Unit': {'Description': 'Orbis Sentinel Tailscale recovery connection', 'CollectMode': 'inactive-or-failed'},
    'Service': {
        'Type': 'exec', 'User': 'root', 'Group': 'root', 'ExecStart': '/usr/bin/false',
        'StandardInput': 'null', 'StandardOutput': 'null', 'Restart': 'no', 'RuntimeMaxSec': '45s',
        'TimeoutStopSec': '5s', 'UMask': '0077', 'NoNewPrivileges': 'yes',
        'CapabilityBoundingSet': 'CAP_SYS_PTRACE', 'ProtectSystem': 'strict', 'ProtectHome': 'yes',
        'PrivateTmp': 'yes', 'PrivateDevices': 'yes', 'ProtectKernelTunables': 'yes',
        'ProtectKernelModules': 'yes', 'ProtectKernelLogs': 'yes', 'ProtectControlGroups': 'yes',
        'ProtectHostname': 'yes', 'ProtectClock': 'yes', 'ProtectProc': 'default', 'ProcSubset': 'all',
        'InaccessiblePaths': '-/run/docker.sock -/run/orbis -/var/lib/orbis',
        'RestrictAddressFamilies': 'AF_INET AF_UNIX', 'SocketBindDeny': 'any', 'IPAddressDeny': 'any',
        'IPAddressAllow': '127.0.0.1/32 127.0.0.2/32', 'RestrictSUIDSGID': 'yes',
        'RestrictRealtime': 'yes', 'LockPersonality': 'yes', 'MemoryDenyWriteExecute': 'yes',
        'MemoryMax': '96M', 'TasksMax': '8',
    },
}
BOOT_PROFILE = {
    'Unit': {
        'Description': 'Revalidate approved Orbis Sentinel Tailscale recovery at boot',
        'Wants': 'network-online.target',
        'After': 'network-online.target orbis-sentinel.service orbis-sentinel-recovery-https.socket',
        'StartLimitIntervalSec': '600s', 'StartLimitBurst': '3',
    },
    'Service': {
        'Type': 'oneshot', 'User': 'root', 'Group': 'root', 'ExecStart': '/usr/bin/false',
        'TimeoutStartSec': '180s', 'TimeoutStopSec': '10s', 'Restart': 'on-failure', 'RestartSec': '15s',
        'UMask': '0077', 'NoNewPrivileges': 'yes', 'CapabilityBoundingSet': 'CAP_SYS_PTRACE',
        'ProtectSystem': 'strict', 'ProtectHome': 'yes', 'PrivateTmp': 'yes', 'PrivateDevices': 'yes',
        'ProtectKernelTunables': 'yes', 'ProtectKernelModules': 'yes', 'ProtectKernelLogs': 'yes',
        'ProtectControlGroups': 'yes', 'ProtectProc': 'default', 'ProcSubset': 'all',
        'InaccessiblePaths': '-/run/docker.sock -/run/orbis -/var/lib/orbis',
        'RestrictAddressFamilies': 'AF_INET AF_INET6 AF_UNIX', 'SocketBindDeny': 'any',
        'RestrictSUIDSGID': 'yes', 'RestrictRealtime': 'yes', 'LockPersonality': 'yes',
        'MemoryDenyWriteExecute': 'yes', 'MemoryMax': '96M', 'TasksMax': '8',
    },
}


def _strict_profile(body):
    if type(body) is not bytes or not 0 < len(body) <= 4096 or not body.endswith(b'\n'):
        fail()
    document = body.decode('ascii')
    if any(character != '\n' and not ' ' <= character <= '~' for character in document) or '\\' in document:
        fail()
    sections, current = {}, None
    for line in document.splitlines():
        if not line or line.startswith('#'):
            continue
        if line.startswith('[') and line.endswith(']'):
            current = line[1:-1]
            if not KEY.fullmatch(current) or current in sections:
                fail()
            sections[current] = {}
            continue
        key, equal, value = line.partition('=')
        if current is None or not equal or not KEY.fullmatch(key) or key in sections[current]:
            fail()
        sections[current][key] = value
    return document, sections


def secondary_host_scope_required(templates):
    marker = SECONDARY_HOST_SCOPE.encode('ascii')
    counts = tuple(templates.get(name, b'').count(marker) for name in (SERVICE, BOOT))
    if counts not in ((0, 0), (1, 1)):
        fail()
    return counts[0] == 1


def scoped_secondary_service(document, installation_scope):
    if SECONDARY_HOST_SCOPE not in document and installation_scope is None:
        # Retained packages must continue to reproduce their installed bytes.
        return document
    marker = INACCESSIBLE + SECONDARY_HOST_SCOPE
    if not hash_value(installation_scope) or document.count(marker) != 1:
        fail()
    namespace = HOST_STATE / 'installations' / installation_scope
    return document.replace(marker,
                            'InaccessiblePaths=-/run/docker.sock -/run/orbis\n'
                            'TemporaryFileSystem=/var/lib/orbis:ro\n'
                            f'BindReadOnlyPaths={namespace}:{namespace}:norbind\n')


def plan(templates, launcher, port, *, boot=False):
    """Bind the relay units and optional boot checker to the installed launcher."""
    if (type(templates) is not dict or set(templates) not in (set(NAMES), {*NAMES, BOOT})
            or type(boot) is not bool or boot and BOOT not in templates
            or type(launcher) is not str or len(launcher) > 256 or not LAUNCHER.fullmatch(launcher)
            or type(port) is not int or not 1024 <= port <= 65535):
        fail()
    socket, socket_profile = _strict_profile(templates[SOCKET])
    service, service_profile = _strict_profile(templates[SERVICE])
    if socket_profile != SOCKET_PROFILE or service_profile != SERVICE_PROFILE:
        fail()
    listen = f'127.0.0.1:{port}'
    command = f'/usr/bin/python3 -I {launcher} --relay-recovery-tailscale {INPUTS}'
    rendered = {
        'schema': SCHEMA, 'listen': listen, 'profileDirectory': INPUTS,
        'files': {
            SOCKET: socket.replace('\nListenStream=\n', f'\nListenStream={listen}\n'),
            SERVICE: service.replace('\nExecStart=/usr/bin/false\n', f'\nExecStart={command}\n'),
        },
    }
    if boot:
        boot_unit, boot_profile = _strict_profile(templates[BOOT])
        if boot_profile != BOOT_PROFILE:
            fail()
        start = f'/usr/bin/python3 -I {launcher} --revalidate-recovery-tailscale-boot'
        rendered['boot'] = {
            'wants': f'{BOOT_WANTS}/{BOOT}',
            'unit': boot_unit.replace('\nExecStart=/usr/bin/false\n', f'\nExecStart={start}\n'),
        }
    return rendered
