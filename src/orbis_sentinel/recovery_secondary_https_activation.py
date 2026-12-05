"""Verify the secondary HTTPS process and, separately, its live TLS leaf."""

from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass, field
import os
from pathlib import Path
import re
import time
from urllib.parse import urlsplit

from . import host_source_publication as publisher, recovery_https_install as retained
from . import recovery_secondary_proof as proof
from . import recovery_secondary_units as units
from .bootstrap_source import digest, encoded, fail, hash_value
from .recovery_https_edge import PROFILE, TAILSCALE_BIND, dynamic_identity, profile
from .recovery_secondary_https_namespace import NAME, StagedSecondaryHttps, namespace


LAUNCHER = re.compile(r'/opt/orbis-sentinel/releases/[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9]+(?:\.[a-z0-9]+)*)?/bin/orbis-sentinel')
INVOCATION = re.compile(r'[a-f0-9]{32}')
PID = re.compile(r'[1-9][0-9]{0,9}')


class SecondaryHttpsSystem:
    """Read systemd properties only for the two fixed secondary HTTPS units."""

    def show(self, name, fields):
        selected = namespace(NAME)
        if name not in (selected.service, selected.socket):
            fail()
        return retained.EdgeSystem._show(name, fields)


@dataclass(frozen=True)
class SecondaryHttpsProcessIdentity:
    main_pid: int
    invocation_id: str
    boot_sha256: str
    start_time_ticks: int
    uid: int
    gid: int
    supplementary_gids: tuple[int, ...]
    control_group: str
    listener_inode: int
    listener_fd: int
    listener_address: str
    listener_port: int


@dataclass(frozen=True)
class SecondaryHttpsProcessWitness:
    identity: SecondaryHttpsProcessIdentity
    _check: object = field(repr=False, compare=False)

    def verify(self):
        self._check()


@dataclass(frozen=True)
class SecondaryHttpsWitness:
    generation: str
    profile_sha256: str
    certificate_sha256: str
    unit_plan_sha256: str
    observation_sha256: str
    _check: object = field(repr=False, compare=False)

    def verify(self):
        self._check()


def _proc_read(directory, name, maximum):
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
    with os.fdopen(descriptor, 'rb') as stream:
        body = stream.read(maximum + 1)
    if not 0 < len(body) <= maximum:
        fail()
    return body


def _process_fields(pid, status, process_stat, cgroups, control_group):
    def field(name):
        matches = re.findall(rb'^' + name + rb':[ \t]*([^\n]*)$', status, re.M)
        if len(matches) != 1:
            fail()
        return matches[0].split()

    def number(value):
        if re.fullmatch(rb'[0-9]{1,20}', value) is None:
            fail()
        return int(value)

    def process_id(name):
        values = field(name)
        if len(values) != 4 or len(set(values)) != 1:
            fail()
        return number(values[0])

    uid, gid = process_id(b'Uid'), process_id(b'Gid')
    if (field(b'Pid') != [str(pid).encode('ascii')] or field(b'NoNewPrivs') != [b'1']
            or any(field(name) != [b'0' * 16] for name in (b'CapInh', b'CapPrm', b'CapEff', b'CapBnd', b'CapAmb'))):
        fail()
    prefix, separator, tail = process_stat.rpartition(b')')
    fields = tail.split()
    if (not separator or not prefix.startswith(f'{pid} ('.encode('ascii'))
            or len(fields) < 20 or fields[0] in (b'Z', b'X', b'x')):
        fail()
    start = number(fields[19])
    if not start:
        fail()
    records = [line.split(b':', 2) for line in cgroups.splitlines()]
    if any(len(record) != 3 for record in records):
        fail()
    systemd = [path for _, controllers, path in records if b'name=systemd' in controllers.split(b',')]
    unified = [path for hierarchy, controllers, path in records if hierarchy == b'0' and not controllers]
    if (systemd or unified) != [control_group.encode('ascii')]:
        fail()
    groups = tuple(sorted(number(value) for value in field(b'Groups')))
    if len(set(groups)) != len(groups):
        fail()
    return start, uid, gid, groups


def _observe_process(pid, argv, principal, control_group, address, port):
    path = Path('/proc') / pid
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        expected_argv = b'\x00'.join(value.encode('ascii') for value in argv) + b'\x00'

        def snapshot():
            if (_proc_read(descriptor, 'cmdline', 4096) != expected_argv
                    or not os.path.samestat(os.stat('exe', dir_fd=descriptor), os.stat(argv[0]))):
                fail()
            current = _process_fields(int(pid), _proc_read(descriptor, 'status', 16384),
                                      _proc_read(descriptor, 'stat', 4096),
                                      _proc_read(descriptor, 'cgroup', 16384), control_group)
            dynamic_identity(current[1], current[2], principal=principal)
            return current

        initial = snapshot()
        inherited = retained.socket_identity(pid, address, port, inherited=3)
        if (type(inherited) is not dict or set(inherited) != {'inode', 'fd', 'address', 'port'}
                or type(inherited['inode']) is not int or inherited['inode'] <= 0
                or (inherited['fd'], inherited['address'], inherited['port']) != (3, address, port)
                or initial != snapshot() or not os.path.samestat(os.fstat(descriptor), path.stat())):
            fail()
        return initial, inherited
    finally:
        os.close(descriptor)


@contextmanager
def hold_secondary_https_process(staged, plan, approved_unit_plan_sha256, verify_package, *, system=None):
    """Hold the running process and inherited listener identity before TLS is available."""
    publisher._root()
    if (type(staged) is not StagedSecondaryHttps or staged.namespace != namespace(NAME)
            or staged.public_trust_verified is not True or type(plan) is not dict
            or plan.get('schema') != units.SCHEMA or not hash_value(approved_unit_plan_sha256)
            or not callable(verify_package)):
        fail()
    public = profile(encoded({'schema': PROFILE, 'origin': staged.origin, 'bind': TAILSCALE_BIND,
                              'allow': '127.0.0.0/8', 'upstreamPort': staged.upstream_port}))
    listener = plan.get('listen')
    if (digest(encoded(public)) != staged.profile_sha256 or plan.get('profileSha256') != staged.profile_sha256
            or plan.get('publicGeneration') != staged.generation
            or type(listener) is not dict or listener.get('address') != public['bind']
            or listener.get('port') != urlsplit(public['origin']).port
            or plan.get('namespace') != {name: str(value) for name, value in asdict(staged.namespace).items()}):
        fail()
    with _hold_native_secondary_process(plan, approved_unit_plan_sha256, verify_package, staged.verify,
                                        system=system) as process:
        yield process


@contextmanager
def _hold_native_secondary_process(plan, approved_unit_plan_sha256, verify_package, verify_inputs, *, system=None):
    """Observe installed process identity without making a public TLS claim."""
    publisher._root()
    plan_sha = digest(encoded(plan))
    if plan_sha != approved_unit_plan_sha256:
        fail()
    broker = plan.get('proofBroker')
    if broker is not None and broker != proof.broker_contract():
        fail()
    if system is None:
        system = SecondaryHttpsSystem()
    unit = namespace(NAME)
    address, port = plan['listen']['address'], plan['listen']['port']
    launcher = plan['package']['launcher']
    argv = ['/usr/bin/python3', '-I', '-B', launcher, units.DISPATCH]
    command = ' '.join(argv) if type(launcher) is str and LAUNCHER.fullmatch(launcher) is not None else None
    if command is None or tuple(plan['execStart']) != tuple(argv):
        fail()
    socket_expected = {**plan['expectedSocket'], 'ActiveState': 'active'}
    service_expected = {**plan['expectedService'], 'ActiveState': 'active'}
    file_names = {retained.UNIT_ROOT / unit.service, retained.UNIT_ROOT / unit.socket,
                  retained.UNIT_ROOT / (unit.socket + '.d') / units.DROP_IN}
    if set(plan['files']) != set(map(str, file_names)):
        fail()

    def verify_installed():
        verify_package()
        if digest(encoded(plan)) != plan_sha:
            fail()
        with closing(publisher._Pins()) as pins:
            for path in file_names:
                item = plan['files'][str(path)]
                proof = item['body'].encode('ascii')
                if (item['mode'] != 0o644 or digest(proof) != item['sha256']
                        or retained._read_fixed(pins, path, 0o644) != proof):
                    fail()
            pins.verify()

    def manager_snapshot():
        verify_inputs()
        verify_installed()
        socket_facts = system.show(unit.socket, tuple(socket_expected))
        service = system.show(unit.service, (*service_expected, 'ExecStart', 'MainPID', 'InvocationID', 'ControlGroup'))
        invocation = re.fullmatch(
            r'\{ path=/usr/bin/python3 ; argv\[\]=([^;\r\n]+) ; ignore_errors=no'
            r'(?: ; start_time=\[[^\[\];{}\r\n]+\] ; stop_time=\[[^\[\];{}\r\n]+\]'
            r' ; pid=[0-9]+ ; code=[^;{}\r\n]+ ; status=[^;{}\r\n]+)? \}',
            service['ExecStart'],
        )
        if 'RestrictAddressFamilies' in service:
            service['RestrictAddressFamilies'] = ' '.join(sorted(service['RestrictAddressFamilies'].split()))
        if (socket_facts != socket_expected or any(service[name] != value for name, value in service_expected.items())
                or invocation is None or invocation[1] != command
                or PID.fullmatch(service['MainPID']) is None or INVOCATION.fullmatch(service['InvocationID']) is None
                or service['InvocationID'] == '0' * 32
                or not re.fullmatch(r'(?:/[A-Za-z0-9_.@-]+)*/' + re.escape(unit.service), service['ControlGroup'])):
            fail()
        return service

    def observe():
        boot = retained.boot_identity()
        service = manager_snapshot()
        pid, group = service['MainPID'], service['ControlGroup']
        process, listener = _observe_process(pid, argv, unit.principal, group, address, port)
        if service != manager_snapshot() or boot != retained.boot_identity():
            fail()
        start, uid, gid, groups = process
        expected_groups = {proof.broker_group_id()} if broker is not None else set()
        if set(groups) - {gid} != expected_groups:
            fail()
        return SecondaryHttpsProcessIdentity(int(pid), service['InvocationID'], boot, start, uid, gid, groups, group,
                                             listener['inode'], listener['fd'], listener['address'], listener['port'])

    initial = observe()
    active = True

    def check():
        if not active or observe() != initial:
            fail()

    try:
        yield SecondaryHttpsProcessWitness(initial, check)
        check()
    finally:
        active = False


@contextmanager
def hold_secondary_https_activation(staged, plan, approved_unit_plan_sha256, verify_package, *, system=None):
    """Pin the exact installed process and verify the publicly trusted live TLS leaf."""
    with hold_secondary_https_process(staged, plan, approved_unit_plan_sha256, verify_package, system=system) as process:
        public = profile(encoded({'schema': PROFILE, 'origin': staged.origin, 'bind': TAILSCALE_BIND,
                                  'allow': '127.0.0.0/8', 'upstreamPort': staged.upstream_port}))
        if retained._wire_fingerprint(public, publisher._tls(), time.monotonic() + 3) != staged.certificate_sha256:
            fail()
        process.verify()
        observation = {'process': asdict(process.identity), 'planSha256': approved_unit_plan_sha256,
                       'certificateSha256': staged.certificate_sha256, 'stageSha256': staged.stage_sha256}
        yield SecondaryHttpsWitness(staged.generation, staged.profile_sha256, staged.certificate_sha256,
                                   approved_unit_plan_sha256, digest(encoded(observation)), process.verify)
