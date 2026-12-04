"""Private, inert companion-daemon plan. No installation or authentication API."""

from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import stat

from orbis_sentinel.recovery_tailscale_units import LAUNCHER, _strict_profile

SOURCE = 'a4b6022ddda6d4052ec3d5ddfd6ceb184b36d2c6'
SCHEMA = 'orbis.sentinel-tailscale-companion-plan.v1'
RECEIPT = 'orbis.sentinel-tailscale-companion-ownership.v1'
UNIT = 'orbis-sentinel-tailscale-companion.service'
STATE = '/var/lib/orbis-sentinel/tailscale-companion'
RUNTIME = '/run/orbis-sentinel-tailscale'
SOCKET = RUNTIME + '/tailscaled.sock'
BINARY_PATHS = ('/usr/sbin/tailscaled', '/usr/bin/tailscaled')
HASH = re.compile(r'[a-f0-9]{64}\Z')
MAX_BINARY = 256 * 1024 * 1024

TEMPLATE = b'''[Unit]
Description=Orbis Sentinel dedicated private Tailscale companion
Wants=network-online.target
After=network-online.target
[Service]
Type=exec
User=root
Group=root
ExecStart=/usr/bin/false
UMask=0077
RuntimeDirectory=orbis-sentinel-tailscale
RuntimeDirectoryMode=0700
StateDirectory=orbis-sentinel/tailscale-companion
StateDirectoryMode=0700
Restart=no
TimeoutStopSec=20s
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
ReadWritePaths=/var/lib/orbis-sentinel/tailscale-companion /run/orbis-sentinel-tailscale
RestrictSUIDSGID=yes
LockPersonality=yes
'''


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def digest(body):
    return sha256(body).hexdigest()


def refuse():
    raise ValueError('Dedicated companion plan or ownership is unverified.')


def _seal(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@contextmanager
def hold_approved_binary(path, approved_sha256):
    """Read a canonical Root vendor executable against an independent digest pin.

    The caller must obtain the pin from independently authenticated vendor package
    custody. Hashing the installed binary and passing its own hash is not approval.
    This function does not download binaries or establish vendor provenance.
    """
    with _hold_executable(path, approved_sha256, BINARY_PATHS) as candidate:
        yield candidate


@contextmanager
def hold_approved_client(approved_sha256):
    """Hold the separately authenticated vendor CLI used only against the companion."""
    with _hold_executable('/usr/bin/tailscale', approved_sha256, ('/usr/bin/tailscale',)) as candidate:
        yield candidate


@contextmanager
def _hold_executable(path, approved_sha256, allowed):
    if (type(path) is not str or path not in allowed
            or type(approved_sha256) is not str or not HASH.fullmatch(approved_sha256)):
        refuse()
    selected = Path(path)
    if str(selected.resolve(strict=True)) != path:
        refuse()
    parents = {}
    for parent in selected.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            refuse()
        parents[parent] = _seal(info)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or info.st_mode & 0o7022 or not info.st_mode & 0o111
                or not 64 <= info.st_size <= MAX_BINARY):
            refuse()
        body = stream.read(info.st_size + 1)
        # Linux ELF64, little endian, executable or PIE, ARM64 or x86-64.
        if (len(body) != info.st_size or body[:7] != b'\x7fELF\x02\x01\x01'
                or int.from_bytes(body[16:18], 'little') not in (2, 3)
                or int.from_bytes(body[18:20], 'little') !=
                {'aarch64': 183, 'arm64': 183, 'x86_64': 62, 'amd64': 62}.get(platform.machine().lower())
                or digest(body) != approved_sha256):
            refuse()
        binary = {'path': path, 'sha256': approved_sha256, 'bytes': info.st_size,
                  'elfMachine': int.from_bytes(body[18:20], 'little')}
        del body

        def verify():
            if (_seal(os.fstat(stream.fileno())) != _seal(info) or _seal(selected.lstat()) != _seal(info)
                    or any(_seal(parent.lstat()) != identity for parent, identity in parents.items())):
                refuse()
            return stream.fileno()

        verify()
        yield binary, verify
        verify()


def observe_approved_binary(path, approved_sha256):
    with hold_approved_binary(path, approved_sha256) as (binary, _):
        return binary


def daemon_command(path):
    return [path, '--tun=userspace-networking', '--state=' + STATE + '/tailscaled.state',
            '--statedir=' + STATE, '--socket=' + SOCKET, '--port=0']


def plan(binary, installation_id, *, template=TEMPLATE, launcher=None):
    """Render only an inert daemon unit; provider login remains separate consent."""
    if (type(binary) is not dict or set(binary) != {'path', 'sha256', 'bytes', 'elfMachine'}
            or binary['path'] not in BINARY_PATHS or not HASH.fullmatch(binary['sha256'] or '')
            or type(binary['bytes']) is not int or not 64 <= binary['bytes'] <= MAX_BINARY
            or type(binary['elfMachine']) is not int or binary['elfMachine'] not in (62, 183)
            or type(installation_id) is not str or not HASH.fullmatch(installation_id)):
        refuse()
    document, profile = _strict_profile(template)
    if profile != _strict_profile(TEMPLATE)[1] or document != TEMPLATE.decode('ascii'):
        refuse()
    command = daemon_command(binary['path'])
    if launcher is not None:
        if type(launcher) is not str or len(launcher) > 256 or not LAUNCHER.fullmatch(launcher):
            refuse()
        command = ['/usr/bin/python3', '-I', '-B', launcher, '--run-dedicated-tailscale-companion',
                   '--companion-binary', binary['path'], '--companion-vendor-sha256', binary['sha256'],
                   '--companion-installation-id', installation_id]
        document = document.replace('\n[Service]\n', '\nStartLimitIntervalSec=60s\nStartLimitBurst=3\n[Service]\n')
        document = document.replace('\nRestart=no\n', '\nRestart=on-failure\n')
    rendered = document.replace('\nExecStart=/usr/bin/false\n', '\nExecStart=' + ' '.join(command) + '\n')
    _strict_profile(rendered.encode('ascii'))
    return {'schema': SCHEMA, 'sourceCommit': SOURCE, 'installationId': installation_id,
            'vendorBinary': dict(binary), 'stateDirectory': STATE, 'runtimeDirectory': RUNTIME,
            'socket': SOCKET, 'authentication': 'explicit-provider-consent-required',
            'files': {UNIT: rendered}, **({'startupLauncher': launcher} if launcher is not None else {})}


def ownership_record(value):
    """Construct a byte-exact plan binding for a future protected apply journal."""
    # Reconstruct to reject an altered plan rather than blessing arbitrary bytes.
    expected = plan(value['vendorBinary'], value['installationId'], launcher=value.get('startupLauncher'))
    if value != expected:
        refuse()
    return {'schema': RECEIPT, 'planSha256': digest(encoded(value)),
            'sourceCommit': SOURCE, 'installationId': value['installationId'],
            'binarySha256': value['vendorBinary']['sha256'],
            'unitSha256': digest(value['files'][UNIT].encode('ascii'))}


def inspect_existing(value, observation):
    """Classify a held observation; never overwrite, repair, or mutate anything.

    A future writer must obtain/recheck these observations under protected file
    descriptors and the effective systemd unit namespace, then journal atomically.
    A dict alone is not evidence that the real host meets this contract.
    """
    expected_record = ownership_record(value)
    fields = {'unit', 'receipt', 'state', 'runtime', 'dropIns', 'active', 'unitNamespaceClean'}
    if type(observation) is not dict or set(observation) != fields:
        refuse()
    if (observation['dropIns'] != [] or observation['unitNamespaceClean'] is not True
            or type(observation['active']) is not bool):
        refuse()
    unit, record = observation['unit'], observation['receipt']
    state, runtime = observation['state'], observation['runtime']
    if all(item is None for item in (unit, record, state, runtime)) and not observation['active']:
        return 'vacant'
    # Matching bytes without the protected ownership journal are foreign.
    expected_unit = {'uid': 0, 'mode': 0o644, 'regular': True,
                     'body': value['files'][UNIT]}
    expected_receipt = {'uid': 0, 'mode': 0o600, 'regular': True,
                        'body': encoded(expected_record).decode('ascii')}
    expected_directory = {'uid': 0, 'mode': 0o700, 'directory': True}
    if unit != expected_unit or record != expected_receipt or state != expected_directory:
        refuse()
    # systemd removes its RuntimeDirectory on stop; absence is then legitimate.
    if runtime != expected_directory and not (runtime is None and not observation['active']):
        refuse()
    return 'owned-replay'
