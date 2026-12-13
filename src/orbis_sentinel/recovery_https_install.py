"""Retained Root plan and immutable TLS generations for the recovery edge."""

from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass
from ipaddress import IPv4Address
import fcntl
import grp
import os
from pathlib import Path
import pwd
import re
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from urllib.parse import urlsplit

from . import host_source_publication as publisher
from .bootstrap_source import PrivateDirectory, PrivateFile, decode, digest, encoded, fail, hash_value
from .collector_execution import CollectorExecutionInventory, _ByteModules
from .credential_floor import _InstallationDirectory
from .recovery_https_edge import (BACKEND_FILES, HOSTNAME, LOCAL_BIND, LOCAL_INGRESS, LOCAL_ORIGIN, LOCAL_UPSTREAM_PORT,
                                  PRINCIPAL, PROFILE, TAILSCALE_INGRESS, _deadline, dynamic_identity, loopback_ingress,
                                  profile, server_context)
from .recovery_listener_install import _canonical, _make_protected_directory, _new_file, _read_fixed
from . import recovery_tailscale_units as relay_units
from .recovery_worker_provision import _read, _subdirectory
from .writer_journal import directory_entries, seal

STATE = publisher.STATE / 'recovery-https'
UNIT_ROOT = Path('/etc/systemd/system')
ENV = Path('/etc/orbis-sentinel/recovery-https.env')
SSL_TOOL = '/usr/bin/openssl'
SYSTEMCTL = '/usr/bin/systemctl'
UNIT = 'orbis-sentinel-recovery-https'
SERVICE, SOCKET = UNIT + '.service', UNIT + '.socket'
EDGE_PACKAGE_MEMBERS = (f'packaging/systemd/{SOCKET}', f'packaging/systemd/{SERVICE}',
                        'src/orbis_sentinel/recovery_https_edge.py', 'src/orbis_sentinel/recovery_https_install.py')
LOCAL_ENROLLMENT_MEMBERS = (
    *EDGE_PACKAGE_MEMBERS[:3],
    'src/orbis_sentinel/bootstrap_source.py',
    'src/orbis_sentinel/controller_return_readiness.py',
    'src/orbis_sentinel/recovery_gateway.py',
)
REQUEST = 'orbis.sentinel-recovery-https-request.v1'
ONLINE_REQUEST = 'orbis.sentinel-recovery-https-request.v2'
TAILSCALE_REQUEST = 'orbis.sentinel-recovery-https-request.v3'
NATIVE_CERTIFICATE_PAIR = 'native-certificate.pem'
LOCAL_REQUEST = 'orbis.sentinel-recovery-https-request.v4'
RENEWABLE_INGRESS = {LOCAL_REQUEST: LOCAL_INGRESS, TAILSCALE_REQUEST: TAILSCALE_INGRESS}
ONLINE_INPUT = 'orbis.sentinel-recovery-https-provisioning.v1'
TAILSCALE_INPUT = 'orbis.sentinel-recovery-tailscale-https-provisioning.v1'
REVIEW = 'orbis.sentinel-recovery-https-review.v1'
APPROVAL = 'orbis.sentinel-recovery-https-approval.v1'
RESULT = 'orbis.sentinel-recovery-https-receipt.v1'
ATTACHMENT = 'backend-attachment.json'
ATTACHMENTS = 'backend-attachments'
ATTACH_SCHEMA = 'orbis.sentinel-recovery-https-attachment.v1'
SELECTED_ATTACH_SCHEMA = 'orbis.sentinel-recovery-https-attachment.v2'
BUNDLED_ATTACH_SCHEMA = 'orbis.sentinel-recovery-https-attachment.v3'
RENEWABLE_ATTACHMENTS = (SELECTED_ATTACH_SCHEMA, BUNDLED_ATTACH_SCHEMA)
SELECTED_ATTACH_CREDENTIAL = 'backend-edge.json'
BACKEND_SELECTOR = 'backend-credentials'
BACKEND_BUNDLES = 'backend-bundles'
BACKEND_LAYOUT = 'backend-layout.json'
MIGRATED_LAYOUT = 'orbis.sentinel-recovery-edge-layout.v1'
LAYOUT_MIGRATION = 'backend-layout-migration'
LAYOUT_CANDIDATE = 'orbis.sentinel-recovery-edge-layout-candidate.v1'
PRIVATE_RENEWAL = 'private-renewal'
PRIVATE_BACKEND = 'orbis.sentinel-recovery-private-backend.v1'
PRIVATE_TRANSACTION = 'orbis.sentinel-recovery-private-renewal.v1'
ATTACHED_RENEWAL = 'attached-renewal.json'
AUTOMATIC_RENEWAL = 'orbis.sentinel-recovery-https-automatic-renewal.v1'
DAILY_AUTOMATIC_RENEWAL = 'orbis.sentinel-recovery-https-automatic-renewal.v2'
SECONDS_PER_DAY = 86_400
RENEWAL_WINDOW_SECONDS = 30 * SECONDS_PER_DAY
LOCAL_RENEWAL = 'local-renewal'
RUNTIME_CLOSURES = 'runtime-closures'
RUNTIME_ADOPTION = 'runtime-adoption.json'
ADOPTED_RUNTIME = 'orbis.sentinel-recovery-runtime-adoption.v1'
RUNTIME_DROPIN = '95-recovery-runtime.conf'
RUNTIME_SWITCH = 'runtime-switch'
RUNTIME_TRANSITION = 'transition.json'
RUNTIME_HISTORY = 'receipts'
LISTENER_UNIT_MEMBER = 'packaging/systemd/orbis-sentinel-recovery.service'
RENEWAL_RUNTIME = None
ATTACH_DROPIN = '90-recovery-backend.conf'
MAX_CHAIN = 16384
MAX_KEY = 16384
CERT = re.compile(rb'-----BEGIN CERTIFICATE-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----\r?\n?')
CONTROL_ENV = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C'}


def _command(program, *args, value=None, maximum=65536, allowed=(0,)):
    result = subprocess.run([program, *args], input=value or b'', stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=CONTROL_ENV, timeout=12, check=False)
    if result.returncode not in allowed or len(result.stdout) > maximum or len(result.stderr) > 8192:
        fail()
    return result.stdout


def _ssl(*args, value=None):
    return _command(SSL_TOOL, *args, value=value)


def _certificates(body):
    parts = []
    unused = body.strip()
    while unused and len(parts) < 8:
        found = CERT.match(unused)
        if found is None:
            fail()
        part = found[0].rstrip() + b'\n'
        ssl.PEM_cert_to_DER_cert(part.decode('ascii'))
        parts.append(part)
        unused = unused[found.end():].lstrip()
    if unused or not parts:
        fail()
    return parts


def _certificate_sha(body):
    return digest(ssl.PEM_cert_to_DER_cert(_certificates(body)[0].decode('ascii')))


def _component(directory, name, produce, *, maximum=MAX_CHAIN):
    """Reuse only this generation's complete or exact staged file."""
    with closing(publisher._Pins()) as pins:
        final, pending = directory.path / name, directory.path / ('.' + name + '.pending')
        current = _read_fixed(pins, final, 0o600, optional=True, maximum=maximum)
        staged = _read_fixed(pins, pending, 0o600, optional=True, maximum=maximum)
        pins.verify()
    if current is not None and staged is not None:
        fail()
    body = current if current is not None else staged if staged is not None else produce()
    if type(body) is not bytes or not 0 < len(body) <= maximum:
        fail()
    _new_file(final, body, 0o600)
    return body


def _exact_component(directory, name, body):
    _new_file(directory.path / name, body, 0o600)


def _read_generation(directory, name, maximum=MAX_CHAIN):
    with closing(publisher._Pins()) as pins:
        value = _read_fixed(pins, directory.path / name, 0o600, maximum=maximum)
        pins.verify()
        return value


def _public_key(path):
    return _ssl('pkey', '-in', str(path), '-passin', 'pass:', '-pubout')


def _certificate_key(cert):
    return _ssl('x509', '-noout', '-pubkey', value=cert)


def _certificate_expiry(cert):
    value = _ssl('x509', '-noout', '-enddate', value=cert).decode('ascii').strip()
    prefix = 'notAfter='
    if not value.startswith(prefix):
        fail()
    return ssl.cert_time_to_seconds(value[len(prefix):])


def _key():
    return _ssl('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256')


def _local_ca_scope(certificate):
    constraints = _ssl('x509', '-noout', '-ext', 'nameConstraints', value=certificate).decode('ascii')
    if [line.strip() for line in constraints.splitlines()] != [
            'X509v3 Name Constraints: critical', 'Permitted:', 'DNS:localhost']:
        fail()


def _ca(authority, request):
    hostname = urlsplit(request['profile']['origin']).hostname
    owner = {'installationId': request['installationId'], 'origin': request['profile']['origin']}
    owner_body = encoded(owner)
    key = authority.path / 'ca-key.pem'
    if request['previous'] is None:
        _exact_component(authority, 'authority.json', owner_body)
        _component(authority, key.name, _key, maximum=MAX_KEY)
    else:
        if _read_generation(authority, 'authority.json') != owner_body:
            fail()
        _read_generation(authority, key.name, MAX_KEY)
    public = _public_key(key)
    serial = '0x' + digest(encoded(owner))[:36]
    def create():
        constraints = ('-addext', 'nameConstraints=critical,permitted;DNS:localhost') if request.get('schema') == LOCAL_REQUEST else ()
        return _ssl('req', '-new', '-x509', '-sha256', '-key', str(key), '-passin', 'pass:', '-days', '3650',
                    '-subj', '/CN=Orbis Recovery ' + hostname, '-set_serial', serial,
                    '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
                    '-addext', 'subjectKeyIdentifier=hash',
                    '-addext', 'keyUsage=critical,keyCertSign,cRLSign', *constraints)
    ca = (_component(authority, 'ca.pem', create) if request['previous'] is None
          else _read_generation(authority, 'ca.pem'))
    if len(_certificates(ca)) != 1 or public != _certificate_key(ca):
        fail()
    if request.get('schema') == LOCAL_REQUEST:
        _local_ca_scope(ca)
    return ca


def _issue(directory, authority, request):
    hostname = urlsplit(request['profile']['origin']).hostname
    key = directory.path / 'key.pem'
    extensions = directory.path / 'leaf.conf'
    _exact_component(directory, extensions.name, (
        '[leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
        'extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n'
        'subjectAltName=DNS:' + hostname + '\n').encode('ascii'))
    csr = _ssl('req', '-new', '-key', str(key), '-passin', 'pass:', '-subj', '/CN=' + hostname)
    return _ssl('x509', '-req', '-sha256', '-CA', str(authority.path / 'ca.pem'),
                '-CAkey', str(authority.path / 'ca-key.pem'), '-passin', 'pass:',
                '-set_serial', '0x' + request['operationId'][:36], '-days', '90', '-extfile', str(extensions),
                '-extensions', 'leaf', value=csr)


def _leaf_scope(cert, hostname):
    # An imported wildcard or SAN shared with a dashboard is ineligible.
    def extension(name):
        content = _ssl('x509', '-noout', '-ext', name, value=cert).decode('ascii').splitlines()
        if len(content) != 2:
            fail()
        return content[1].strip()
    usage = set(extension('keyUsage').split(', '))
    if (extension('subjectAltName') != 'DNS:' + hostname or extension('basicConstraints') != 'CA:FALSE'
            or not usage.intersection({'Digital Signature', 'Key Encipherment'})
            or usage.intersection({'Certificate Sign', 'CRL Sign'})):
        fail()


def _validate_pair(directory, hostname, mode, chain, trust, *, material=None):
    certs = _certificates(chain)
    first = certs[0]
    _leaf_scope(first, hostname)
    _ssl('x509', '-noout', '-checkend', '86400', value=first)
    if material is None:
        chain_path, key_path = (str(directory.path / name) for name in ('chain.pem', 'key.pem'))
        public = _public_key(key_path)
    else:
        chain_source, key_source = material
        descriptors = '/proc/self/fd' if sys.platform == 'linux' else '/dev/fd'
        chain_path, key_path = (f'{descriptors}/{source.fd}' for source in material)
        public = _ssl('pkey', '-passin', 'pass:', '-pubout', value=key_source.body)
        for source in (chain_source, key_source):
            os.lseek(source.fd, 0, os.SEEK_SET)
    if public != _certificate_key(first):
        fail()
    _exact_component(directory, 'leaf.pem', first)
    options = []
    if len(certs) > 1:
        _exact_component(directory, 'intermediates.pem', b''.join(certs[1:]))
        options += ['-untrusted', str(directory.path / 'intermediates.pem')]
    if mode == 'local':
        _exact_component(directory, 'trust.pem', trust)
        options += ['-CAfile', str(directory.path / 'trust.pem'), '-no-CApath']
    _ssl('verify', '-x509_strict', '-purpose', 'sslserver', '-verify_hostname', hostname, *options, str(directory.path / 'leaf.pem'))
    server_context(chain_path, key_path, hostname)
    return {'certificateSha256': _certificate_sha(first), 'publicKeySha256': digest(public),
            'chainSha256': digest(chain), 'trustSha256': _certificate_sha(trust) if trust is not None else None,
            'leafExpiresAtSec': _certificate_expiry(first)}


def _check_request(value, operation):
    static = {'schema', 'operationId', 'root', 'context', 'daemon', 'installationId', 'profile',
              'mode', 'previous'}
    online = value.get('schema') == ONLINE_REQUEST
    tailscale = value.get('schema') == TAILSCALE_REQUEST
    local = value.get('schema') == LOCAL_REQUEST
    if local:
        static.add('provisioning')
        if 'renewalDay' in value:
            static.add('renewalDay')
    else:
        static.update(('dashboardHosts', 'dashboardHttpsPorts'))
    if online:
        static.add('provisioning')
    if tailscale:
        static.add('tailscale')
        if 'nativeCertificate' in value:
            if value['nativeCertificate'] is not True:
                fail()
            static.add('nativeCertificate')
        if 'boot' in value:
            if value['boot'] is not True:
                fail()
            static.add('boot')
    if (set(value) != static or value['schema'] not in (REQUEST, ONLINE_REQUEST, TAILSCALE_REQUEST, LOCAL_REQUEST)
            or value['operationId'] != operation
            or not hash_value(value['installationId']) or value['mode'] not in ('local', 'import')
            or type(value['root']) is not str or not 1 <= len(value['root']) <= 4096
            or type(value['context']) is not str or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', value['context'])
            or type(value['daemon']) is not str or not re.fullmatch(r'[!-~]{1,128}', value['daemon'])):
        fail()
    config = profile(encoded(value['profile']))
    host, port = urlsplit(config['origin']).hostname, urlsplit(config['origin']).port
    previous = value['previous']
    if (previous is not None and (type(previous) is not dict or set(previous) != {'generation', 'receiptSha256'}
            or not all(hash_value(item) for item in previous.values()) or previous['generation'] == operation)):
        fail()
    if local:
        source = value['provisioning']
        renewal_day = value.get('renewalDay')
        if (config != _local_profile() or value['mode'] != 'local' or type(source) is not dict
                or set(source) != {'selectionDirectory', 'hostCopySha256'}
                or not hash_value(source['hostCopySha256']) or type(source['selectionDirectory']) is not str
                or not 1 <= len(source['selectionDirectory']) <= 4096
                or not Path(source['selectionDirectory']).is_absolute()
                or ('renewalDay' in value and (type(renewal_day) is not int or renewal_day < 0 or previous is None))
                or _local_operation(source, previous, renewal_day) != operation):
            fail()
        return value
    dashboard, ports = value['dashboardHosts'], value['dashboardHttpsPorts']
    if (host == 'localhost' or (not tailscale and IPv4Address(config['bind']).is_loopback)
            or type(dashboard) is not list or not 1 <= len(dashboard) <= 8
            or any(type(name) is not str or not re.fullmatch(r'[A-Za-z0-9.-]{1,253}', name) for name in dashboard)
            or host in {name.lower().rstrip('.') for name in dashboard}
            or type(ports) is not list or not 1 <= len(ports) <= 8
            or any(type(item) is not int or not 1 <= item <= 65535 for item in ports)
            or len(ports) != len(set(ports)) or port in ports or config['upstreamPort'] in ports):
        fail()
    if online:
        source = value['provisioning']
        if (type(source) is not dict or set(source) != {'selectionDirectory', 'hostCopySha256', 'dashboardHost'}
                or not hash_value(source['hostCopySha256'])
                or type(source['selectionDirectory']) is not str or not 1 <= len(source['selectionDirectory']) <= 4096
                or not Path(source['selectionDirectory']).is_absolute()
                or type(source['dashboardHost']) is not str or not HOSTNAME.fullmatch(source['dashboardHost'])
                or source['dashboardHost'] not in dashboard or host != 'recovery.' + source['dashboardHost']
                or value['mode'] != 'import' or previous is not None):
            fail()
    if tailscale:
        from .recovery_tailscale import validate_transport_binding
        validate_transport_binding(value['tailscale'], config)
        if value['mode'] != 'import' or value['tailscale']['relayPort'] in ports:
            fail()
    return value


def _online_profile(value):
    if (set(value) != {'schema', 'dashboardHost', 'bind', 'allow', 'listenPort', 'upstreamPort'}
            or value['schema'] != ONLINE_INPUT or type(value['dashboardHost']) is not str
            or not HOSTNAME.fullmatch(value['dashboardHost']) or type(value['listenPort']) is not int):
        fail()
    origin = f'https://recovery.{value["dashboardHost"]}:{value["listenPort"]}'
    return profile(encoded({'schema': PROFILE, 'origin': origin, 'bind': value['bind'],
                            'allow': value['allow'], 'upstreamPort': value['upstreamPort']}))


def _online_operation(config, source, imported):
    return digest(encoded([ONLINE_REQUEST, config, source, {name: digest(body) for name, body in imported.items()}]))


def _local_profile():
    return {'schema': PROFILE, 'origin': LOCAL_ORIGIN, 'bind': LOCAL_BIND,
            'allow': '127.0.0.0/8', 'upstreamPort': LOCAL_UPSTREAM_PORT}


def verify_listener_route(request, origin, port):
    selected = request['profile']
    if selected['origin'] != origin or selected['upstreamPort'] != port:
        fail()
    mode = loopback_ingress(origin)
    schema = request.get('schema')
    if mode == LOCAL_INGRESS or schema == LOCAL_REQUEST:
        if schema != LOCAL_REQUEST or request.get('mode') != 'local' or selected != _local_profile():
            fail()
    if mode == TAILSCALE_INGRESS or schema == TAILSCALE_REQUEST:
        from .recovery_tailscale import validate_transport_binding
        if mode != TAILSCALE_INGRESS or schema != TAILSCALE_REQUEST or request.get('mode') != 'import' or port != LOCAL_UPSTREAM_PORT:
            fail()
        validate_transport_binding(request['tailscale'], profile(encoded(selected)))
    return mode


def _local_operation(source, previous=None, renewal_day=None):
    identity = [LOCAL_REQUEST, _local_profile(), source, previous]
    if renewal_day is not None:
        identity.append(renewal_day)
    return digest(encoded(identity))


def _local_source(selection, copy_sha):
    if not hash_value(copy_sha) or not selection.is_absolute():
        fail()
    return {'selectionDirectory': str(selection), 'hostCopySha256': copy_sha}


@contextmanager
def _held_installation(pins, operation, source):
    plan, _, copied = publisher._selected_copy(
        pins, operation, Path(source['selectionDirectory']), source['hostCopySha256'])
    with CollectorExecutionInventory.open_installed(copied['inventory']) as inventory:
        modules = _ByteModules(inventory)
        host = modules.load('orbis-host.py', '_recovery_https_local_host')
        product = modules.load('orbis-host-recovery-admission.py', '_recovery_https_local_admission')
        selected = SimpleNamespace(root=Path(plan['root']), context=plan['context'], HOST=host,
                                   current_manifest=lambda: plan['core'])
        observed = product.OriginObservations(selected)
        daemon = observed.local_daemon()
        binding = {'root': plan['root'], 'context': plan['context'], 'daemon': daemon}
        installation = {**binding, 'installationId': digest(encoded({**binding, 'rootIdentity': copied['installationRoot']}))}
        yield installation, selected, product, observed
        inventory.verify()
        if daemon != observed.local_daemon():
            fail()


def _local_installation(pins, operation, source):
    with _held_installation(pins, operation, source) as (installation, _, _, _):
        return installation


def _tailscale_input(value):
    from .recovery_tailscale import FALLBACK_LOOPBACK, validate_transport_binding

    fields = ('tailnet', 'nodeId', 'tag', 'relayPort')
    if set(value) != {'schema', 'origin', *fields} or value['schema'] != TAILSCALE_INPUT:
        fail()
    config = profile(encoded({'schema': PROFILE, 'origin': value['origin'], 'bind': FALLBACK_LOOPBACK,
                              'allow': '127.0.0.0/8', 'upstreamPort': LOCAL_UPSTREAM_PORT}))
    binding = {name: value[name] for name in fields}
    validate_transport_binding(binding, config)
    return config, binding


def _tailscale_dashboard(selected, product, observed, config, relay_port):
    main, proxy = observed.named('runtipi'), observed.named('runtipi-reverse-proxy')
    if main is None or proxy is None or any(
            item['State']['Running'] is not True or item['State']['Paused'] or item['State']['Restarting']
            for item in (main, proxy)):
        fail()
    product._origin_capture_prior_main(selected, main, selected.root, config['origin'])
    observed.proxy.observe(selected.root, selected.context, proxy)
    declared = proxy['HostConfig']['PortBindings']
    if type(declared) is not dict or set(declared) != {'80/tcp', '443/tcp'}:
        fail()
    explicit = set()
    for bindings in declared.values():
        if type(bindings) is not list or len(bindings) != 1 or type(bindings[0]) is not dict:
            fail()
        address = bindings[0].get('HostIp')
        if type(address) is not str:
            fail()
        if address not in ('', '0.0.0.0'):
            explicit.add(str(IPv4Address(address)))
    if len(explicit) > 1:
        fail()
    ports = product._origin_common_ports(main, proxy, next(iter(explicit), config['bind']))
    origin = urlsplit(config['origin'])
    if {origin.port, config['upstreamPort'], relay_port}.intersection(ports.values()):
        fail()
    env = product.C.PinnedFile(selected.root / '.env', limit=product.ORIGIN_MAX_ENV)
    try:
        names = product._origin_dashboard_hosts(main, env.body)
        if origin.hostname in names or any(
                observed._running_facts(observed.inspect(item['Id'])) != observed._running_facts(item)
                for item in (main, proxy)):
            fail()
        env.verify()
    finally:
        env.close()
    return names, [ports['https']]


def _require_recovery_dns(config):
    hostname = urlsplit(config['origin']).hostname
    # Resolve an absolute name as an HTTPS client would, with a process deadline.
    program = ('import socket,sys\n'
               'for address in sorted({item[4][0] for item in '
               'socket.getaddrinfo(sys.argv[1], None, type=socket.SOCK_STREAM)}): print(address)\n')
    answers = _command('/usr/bin/python3', '-I', '-c', program, hostname + '.', maximum=4096)
    if answers.splitlines() != [config['bind'].encode('ascii')]:
        fail()


def _online_site(plan, copied, dashboard, config):
    """Read the bound installation and its working Dashboard without changing either."""
    root = Path(plan['root'])
    context = plan['context']
    if IPv4Address(config['bind']).is_loopback:
        fail()
    with CollectorExecutionInventory.open_installed(copied['inventory']) as inventory:
        modules = _ByteModules(inventory)
        host = modules.load('orbis-host.py', '_recovery_https_host')
        product = modules.load('orbis-host-recovery-admission.py', '_recovery_https_admission')
        source = SimpleNamespace(root=root, context=context, HOST=host, current_manifest=lambda: plan['core'])
        observed = product.OriginObservations(source)
        daemon = observed.local_daemon()
        main, proxy = observed.named('runtipi'), observed.named('runtipi-reverse-proxy')
        if main is None or proxy is None or any(
                item['State']['Running'] is not True or item['State']['Paused'] or item['State']['Restarting']
                for item in (main, proxy)):
            fail()
        product._origin_capture_prior_main(source, main, root, config['origin'])
        observed.proxy.observe(root, context, proxy)
        ports = product._origin_common_ports(main, proxy, config['bind'])
        if {urlsplit(config['origin']).port, config['upstreamPort']}.intersection(ports.values()):
            fail()
        env = product.C.PinnedFile(root / '.env', limit=product.ORIGIN_MAX_ENV)
        try:
            names = product._origin_dashboard_hosts(main, env.body)
            if dashboard not in names or urlsplit(config['origin']).hostname in names:
                fail()
            address = dashboard if ports['https'] == 443 else f'{dashboard}:{ports["https"]}'
            reply = product._origin_probe(config['bind'], ports['https'], host=address, name=dashboard,
                                          context=ssl.create_default_context())
            if (reply['status'] != 200 or not (reply['contentType'] or '').startswith('text/html')
                    or any(observed._running_facts(observed.inspect(item['Id'])) != observed._running_facts(item)
                           for item in (main, proxy)) or observed.local_daemon() != daemon):
                fail()
            env.verify()
            inventory.verify()
        finally:
            env.close()
    return daemon, names, [ports['https']]


def _prior_link(root, *, name='active', directory='generations'):
    try:
        info = os.stat(name, dir_fd=root.fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not stat.S_ISLNK(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
        fail()
    value = os.readlink(name, dir_fd=root.fd)
    parent, separator, generation = value.partition('/')
    if parent != directory or not separator or not hash_value(generation):
        fail()
    return generation


def _select(root, generation, previous, *, name='active', directory='generations'):
    def current():
        return _prior_link(root, name=name, directory=directory)

    if not hash_value(generation) or previous is not None and not hash_value(previous) or current() != previous:
        fail()
    destination = f'{directory}/{generation}'
    pending = f'.{name}.pending'
    try:
        os.symlink(destination, pending, dir_fd=root.fd)
        os.fsync(root.fd)
    except FileExistsError:
        pass
    info = os.stat(pending, dir_fd=root.fd, follow_symlinks=False)
    root.verify()
    if (not stat.S_ISLNK(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
            or os.readlink(pending, dir_fd=root.fd) != destination or current() != previous):
        fail()
    os.replace(pending, name, src_dir_fd=root.fd, dst_dir_fd=root.fd)
    os.fsync(root.fd)
    if current() != generation:
        fail()


def _discard_pending_selection(root,generation,current,*,name,directory):
    pending = f'.{name}.pending'
    try:
        info = os.stat(pending,dir_fd=root.fd,follow_symlinks=False)
    except FileNotFoundError:
        return
    root.verify()
    if (not stat.S_ISLNK(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
            or os.readlink(pending,dir_fd=root.fd) != f'{directory}/{generation}'
            or _prior_link(root,name=name,directory=directory) != current
            or seal(os.stat(pending,dir_fd=root.fd,follow_symlinks=False)) != seal(info)):
        fail()
    os.unlink(pending,dir_fd=root.fd)
    os.fsync(root.fd)


def _absence(directory, name):
    if os.path.lexists(directory.path / name):
        fail()


def _one_file(path, maximum, mode=0o600):
    with closing(publisher._Pins()) as pins:
        result = _read_fixed(pins, path, mode, maximum=maximum)
        pins.verify()
        return result


def _cert_context(directory, mode):
    path = directory.path / 'trust.pem'
    context = ssl.create_default_context(cafile=str(path) if mode == 'local' else None)
    if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
        fail()
    return context


def _expired(metadata):
    return metadata['leafExpiresAtSec'] <= time.time()


def _wire_fingerprint(config, context, deadline):
    origin = urlsplit(config['origin'])
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
        _deadline(connection, deadline)
        connection.connect((config['bind'], origin.port))
        _deadline(connection, deadline)
        with context.wrap_socket(connection, server_hostname=origin.hostname) as peer:
            return digest(peer.getpeercert(binary_form=True))


def _reported_worker(service):
    pid, invocation = service['MainPID'], service['InvocationID']
    if (service['ActiveState'] != 'active' or not re.fullmatch(r'[1-9][0-9]{0,9}', pid)
            or not re.fullmatch(r'[a-f0-9]{32}', invocation)):
        fail()
    return pid, invocation


def _worker_identity(service, launcher):
    pid, invocation = _reported_worker(service)
    path = Path('/proc') / pid
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        def read(name, maximum):
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
            with os.fdopen(fd, 'rb') as stream:
                data = stream.read(maximum + 1)
            if not 0 < len(data) <= maximum:
                fail()
            return data

        def start():
            stat_line = read('stat', 4096)
            trailing = stat_line.rsplit(b') ', 1)[-1].split()
            if not stat_line.startswith(pid.encode() + b' (') or len(trailing) < 20 or not trailing[19].isdigit():
                fail()
            return trailing[19]

        began = start()
        spec = ('/usr/bin/python3', '-I', launcher, '--recovery-https-edge')
        if (read('cmdline', 4096) != b'\0'.join(os.fsencode(part) for part in spec) + b'\0'
                or [entry for entry in read('environ', 8192).split(b'\0') if entry.startswith(b'INVOCATION_ID=')]
                != [b'INVOCATION_ID=' + invocation.encode()]
                or not os.path.samestat(os.stat('exe', dir_fd=directory), Path('/usr/bin/python3').stat())):
            fail()
        status = read('status', 8192)
        ids = []
        for name in (b'Uid', b'Gid'):
            values = re.findall(rb'(?m)^' + name + rb':[ \t]+([0-9]+)[ \t]+\1[ \t]+\1[ \t]+\1$', status)
            if len(values) != 1:
                fail()
            ids.append(int(values[0]))
        dynamic_identity(*ids)
        for name in (b'CapInh', b'CapPrm', b'CapEff', b'CapBnd', b'CapAmb'):
            if len(re.findall(rb'(?m)^' + name + rb':[ \t]+0{16}$', status)) != 1:
                fail()
        if (len(re.findall(rb'(?m)^NoNewPrivs:[ \t]+1$', status)) != 1
                or began != start() or not os.path.samestat(os.fstat(directory), path.stat())):
            fail()
        return pid, invocation, began
    finally:
        os.close(directory)


class EdgeSystem:
    """Operate only the two fixed HTTPS units, using already approved files."""

    def show(self, name, fields):
        if name not in (SERVICE, SOCKET):
            fail()
        return self._show(name, fields)

    def listener_profile(self):
        from .credential_floor import RECOVERY_UNIT

        return self._show(RECOVERY_UNIT.name, (
            'LoadState','ActiveState','SubState','FragmentPath','DropInPaths','NeedDaemonReload','MainPID','ControlPID',
            'InvocationID','KillMode','ExecStart','User','Group','ProtectHome','ProtectProc','ProtectSystem',
            'NoNewPrivileges','CapabilityBoundingSet'))

    @staticmethod
    def _show(name, fields):
        output = _command(SYSTEMCTL, 'show', '--no-pager', '--all',
                          *('--property=' + field for field in fields), name, allowed=(0, 4)).decode('ascii')
        facts = {}
        for line in output.splitlines():
            key, sep, value = line.partition('=')
            if not sep or key in facts:
                fail()
            facts[key] = value
        if set(facts) != set(fields):
            fail()
        return facts

    def assert_vacant(self, request):
        for lookup in (pwd.getpwnam, grp.getgrnam):
            try:
                lookup(PRINCIPAL)
            except KeyError:
                continue
            fail()
        address, port = request['profile']['bind'], urlsplit(request['profile']['origin']).port
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind((address, port))
        for name in (SERVICE, SOCKET):
            current = self.show(name, ('LoadState', 'ActiveState', 'FragmentPath', 'DropInPaths'))
            if current != {'LoadState': 'not-found', 'ActiveState': 'inactive', 'FragmentPath': '', 'DropInPaths': ''}:
                fail()
        dropin = UNIT_ROOT / (SOCKET + '.d')
        if (any(os.path.lexists(path) for path in (UNIT_ROOT / SERVICE, UNIT_ROOT / SOCKET, ENV, dropin))
                or os.path.lexists(UNIT_ROOT / (SERVICE + '.d'))):
            fail()

    def configure(self, package, request):
        config = request['profile']
        dropin = UNIT_ROOT / (SOCKET + '.d')
        _make_protected_directory(ENV.parent, private=False)
        _make_protected_directory(dropin, private=False)
        with closing(publisher._Pins()) as pins:
            names = set(directory_entries(pins.directory(dropin)))
            if names - {'10-installation.conf', '.10-installation.conf.pending'}:
                fail()
        _new_file(dropin / '10-installation.conf', self.dropin(config), 0o644)
        for name in (SERVICE, SOCKET):
            _new_file(UNIT_ROOT / name, package['units'][name], 0o644)
        _new_file(ENV, self.environment(package), 0o600)
        self.verify_files(package, request)

    @staticmethod
    def environment(package):
        return f'ORBIS_SENTINEL_EDGE_RUNTIME={package["launcher"]}\n'.encode('ascii')

    @staticmethod
    def dropin(config):
        port = urlsplit(config['origin']).port
        return f'[Socket]\nListenStream={config["bind"]}:{port}\nIPAddressAllow={config["allow"]}\n'.encode('ascii')

    def verify_files(self, package, request):
        dropin = UNIT_ROOT / (SOCKET + '.d')
        protected = [(UNIT_ROOT / name, package['units'][name], 0o644) for name in (SERVICE, SOCKET)]
        protected.extend(((ENV, self.environment(package), 0o600),
                          (dropin / '10-installation.conf', self.dropin(request['profile']), 0o644)))
        with closing(publisher._Pins()) as pins:
            if set(directory_entries(pins.directory(dropin))) != {'10-installation.conf'}:
                fail()
            for path, value, mode in protected:
                if _read_fixed(pins, path, mode) != value:
                    fail()
            pins.verify()

    def observe_socket(self, package, request, *, active):
        self.verify_files(package, request)
        config = request['profile']
        socket_fields = ('LoadState', 'ActiveState', 'FragmentPath', 'DropInPaths', 'NeedDaemonReload', 'Listen', 'Accept',
                         'FileDescriptorName')
        endpoint = f'{config["bind"]}:{urlsplit(config["origin"]).port} (Stream)'
        endpoint_dropin = str(UNIT_ROOT / (SOCKET + '.d') / '10-installation.conf')
        listener = self.show(SOCKET, socket_fields)
        if (listener != {'LoadState': 'loaded', 'ActiveState': 'active' if active else 'inactive',
                         'FragmentPath': str(UNIT_ROOT / SOCKET), 'DropInPaths': endpoint_dropin, 'NeedDaemonReload': 'no',
                         'Listen': endpoint, 'Accept': 'no', 'FileDescriptorName': 'recovery-https'}):
            fail()

    def loaded(self, package, request, *, socket_active, attachment=None):
        self.observe_socket(package, request, active=socket_active)
        fields = ('LoadState', 'ActiveState', 'FragmentPath', 'DropInPaths', 'NeedDaemonReload',
                  'ExecStart', 'DynamicUser', 'User', 'Group', 'NoNewPrivileges', 'CapabilityBoundingSet', 'MainPID',
                  'InvocationID', 'ProtectHome', 'ProtectSystem')
        service = self.show(SERVICE, fields)
        expected = {'LoadState': 'loaded', 'FragmentPath': str(UNIT_ROOT / SERVICE), 'DropInPaths': '',
                    'NeedDaemonReload': 'no', 'DynamicUser': 'yes', 'User': 'orbis-sentinel-https',
                    'Group': 'orbis-sentinel-https', 'NoNewPrivileges': 'yes', 'CapabilityBoundingSet': '',
                    'ProtectHome': 'yes', 'ProtectSystem': 'strict'}
        launcher = package['launcher']
        adopted = False
        if attachment is not None:
            if type(attachment) is not EdgeAttachment:
                fail()
            attachment.verify_files()
            expected['DropInPaths'] = ' '.join(map(str,attachment.dropin_paths))
            launcher = attachment.launcher
            adopted = attachment.runtime is not None
        command = re.fullmatch(
            r'\{ path=/usr/bin/python3 ; argv\[\]=([^;\r\n]+) ; ignore_errors=no'
            r'(?: ; start_time=\[[^\[\];{}\r\n]+\] ; stop_time=\[[^\[\];{}\r\n]+\]'
            r' ; pid=[0-9]+ ; code=[^;{}\r\n]+ ; status=[^;{}\r\n]+)? \}',
            service['ExecStart'])
        launch = f'/usr/bin/python3 -I {launcher} --recovery-https-edge'
        literal = '/usr/bin/python3 -I ${ORBIS_SENTINEL_EDGE_RUNTIME} --recovery-https-edge'
        if (any(service[key] != item for key, item in expected.items()) or command is None
                or command[1] not in ((launch,) if adopted else (literal, launch))):
            fail()
        # PID 1 can clear ExecStatus during daemon-reload while the worker stays live.
        return {**service, 'ExecStart': launch}

    def start(self, package, request):
        current = self.show(SOCKET, ('ActiveState',))['ActiveState']
        if current == 'active':
            self.loaded(package, request, socket_active=True)
            return
        if current != 'inactive':
            fail()
        _command(SYSTEMCTL, 'daemon-reload')
        self.loaded(package, request, socket_active=False)
        _command(SYSTEMCTL, 'start', SOCKET)
        self.loaded(package, request, socket_active=True)

    def restart(self, package, request):
        active = self.loaded(package, request, socket_active=True)
        if active['ActiveState'] not in ('active', 'failed', 'inactive'):
            fail()
        _command(SYSTEMCTL, 'restart', SERVICE)

    def enable(self, package, request):
        self.loaded(package, request, socket_active=True)
        state = self.show(SOCKET, ('UnitFileState',))['UnitFileState']
        if state == 'disabled':
            _command(SYSTEMCTL, 'enable', SOCKET)
        if self.show(SOCKET, ('UnitFileState',))['UnitFileState'] != 'enabled':
            fail()

    def prove(self, package, request, directory, *, retry=False):
        return self._prove(package, request, _cert_context(directory, request['mode']), retry)

    def prove_expired(self, package, request, directory, metadata):
        """Observe the already owned expired leaf, without sending HTTP or granting trust."""
        if not _expired(metadata) or _certificate_sha(_read_generation(directory, 'chain.pem')) != metadata['certificateSha256']:
            fail()
        identity = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        identity.check_hostname = False
        identity.verify_mode = ssl.CERT_NONE
        observed = self._prove(package, request, identity, True)
        if observed != metadata['certificateSha256']:
            fail()
        return observed

    def _prove(self, package, request, context, retry):
        before = self.loaded(package, request, socket_active=True)
        previous = _worker_identity(before, package['launcher']) if before['ActiveState'] == 'active' else None
        end = time.monotonic() + (8 if retry else 3)
        while True:
            now = time.monotonic()
            if now >= end:
                raise TimeoutError('Recovery HTTPS proof expired')
            try:
                certificate = _wire_fingerprint(request['profile'], context, min(now + 3, end))
                break
            except (ConnectionRefusedError, ConnectionResetError, TimeoutError):
                remaining = end - time.monotonic()
                if not retry or remaining <= 0:
                    raise
                time.sleep(min(0.1, remaining))
        service = self.loaded(package, request, socket_active=True)
        current = _worker_identity(service, package['launcher'])
        if previous is not None and previous != current:
            fail()
        return certificate


def _binding(request, checked):
    return {'schema': 'orbis.sentinel-recovery-https-intent.v1', 'operationId': request['operationId'],
            'installationId': request['installationId'], 'reviewSha256': digest(checked[0]),
            'approvalSha256': digest(checked[1])}


def _approve(value, request, review_sha):
    if (value != {'schema': APPROVAL, 'operationId': request['operationId'],
                  'installationId': request['installationId'], 'reviewSha256': review_sha,
                  'approvalId': value.get('approvalId')} or not hash_value(value.get('approvalId'))):
        fail()


def _result(intent, checked, metadata):
    return {'schema': RESULT, 'scope': 'https-transport-only',
            'operationId': intent['operationId'], 'installationId': intent['installationId'],
            'reviewSha256': intent['reviewSha256'], 'approvalSha256': intent['approvalSha256'],
            'profileSha256': digest(encoded(checked['profile'])), 'mode': checked['mode'], **metadata}


def _previous(root, installation, prior_id, prior_sha, *, request=None):
    with (_subdirectory(root, 'operations') as operations, _subdirectory(operations, prior_id) as previous,
          _subdirectory(root, 'generations') as generations, _subdirectory(generations, prior_id) as generation):
        prev_request_body, prev_review_body, prev_approval_body = (_read(previous, name) for name in
                                                                  ('request.json', 'review.json', 'approval.json'))
        earlier = _check_request(_canonical(prev_request_body), prior_id)
        review, approval = _canonical(prev_review_body), _canonical(prev_approval_body)
        _approve(approval, earlier, digest(prev_review_body))
        if earlier['schema'] == TAILSCALE_REQUEST:
            if digest(_read(previous, relay_units.PLAN_FILE)) != review.get('tailscaleRelayUnitsSha256'):
                fail()
        intent = _binding(earlier, (prev_review_body, prev_approval_body))
        receipt = _read(previous, 'complete.json')
        metadata = _canonical(_read(generation, 'facts.json'))
        if ((prior_sha is not None and digest(receipt) != prior_sha)
                or receipt != encoded(_result(intent, earlier, metadata))
                or earlier['installationId'] != installation or review.get('schema') != REVIEW
                or review.get('requestSha256') != digest(prev_request_body)
                or _read(previous, 'intent.json') != encoded(intent)
                or _read(previous, 'credential-generation.json') != encoded(metadata)
                or (request is not None and any(earlier.get(key) != request.get(key)
                                                for key in ('profile', 'mode', 'tailscale', 'boot')))):
            fail()
        _validate_retained(generation, earlier, metadata)
        return earlier, review, metadata, _canonical(receipt)


def _runtime_closure_path(binding):
    if (type(binding) is not dict or set(binding) != {'version', 'packageSha256', 'sourceCommit', 'profileSha256'}
            or not hash_value(binding['packageSha256']) or not hash_value(binding['profileSha256'])):
        fail()
    return STATE / RUNTIME_CLOSURES / (binding['packageSha256'] + '.json')


def _edge_package_binding(installation):
    members = installation['files']
    if not set(EDGE_PACKAGE_MEMBERS) <= members.keys():
        fail()
    return {'version':installation['version'],'packageSha256':installation['sha256'],
            'sourceCommit':installation['sourceCommit'],
            'profileSha256':digest(encoded({name:members[name] for name in EDGE_PACKAGE_MEMBERS}))}


def _require_compatible_local_edge(retained, current):
    from .credential_floor import _version_order

    previous_files = retained['producer']['installation']['files']
    current_files = current['producer']['installation']['files']
    if (_version_order(retained['binding']['version']) >= _version_order(current['binding']['version'])
            or any(member not in previous_files or previous_files[member] != current_files.get(member)
                   for member in LOCAL_ENROLLMENT_MEMBERS)):
        fail()


def _retained_runtime(pins, binding, *, require_launcher=False):
    """Read the exact previously installed payload for this recovery approval."""
    path = _runtime_closure_path(binding)
    body = _read_fixed(pins, path, 0o600, maximum=publisher.MAX_FILE, optional=True)
    if body is None:
        registered = publisher._archived_producer(pins,binding['version'],binding['packageSha256'],binding['sourceCommit'])
        if registered is None:
            return None
    else:
        evidence = _canonical(body)
        activation = evidence.get('activationId')
        if not isinstance(activation, str) or not re.fullmatch(r'[a-f0-9]{32}', activation):
            fail()
        # Keep the proof anchored to an immutable result across collector activation.
        outcome = _read_fixed(pins, publisher.STATE / ('result-' + activation + '.json'), 0o600,
                              maximum=publisher.MAX_FILE)
        if digest(outcome) != evidence.get('activationSha256'):
            fail()
        registered = publisher._producer(pins, recorded=evidence)
    installed = registered['installation']
    if _edge_package_binding(installed) != binding:
        fail()
    if require_launcher:
        publisher._running_from(publisher.ROOT / 'releases' / installed['version'])
    pins.verify()
    return registered


def _retain_runtime(root, package):
    evidence = package.get('producer')
    if evidence is None:
        return
    binding = package['binding']
    with _subdirectory(root, RUNTIME_CLOSURES, create=True), closing(publisher._Pins()) as pins:
        if os.path.lexists(_runtime_closure_path(binding)):
            if _retained_runtime(pins, binding) is None:
                fail()
            return
        if _edge_package_binding(publisher._producer(pins,recorded=evidence)['installation']) != binding:
            fail()
        activation = evidence['activationId']
        outcome = publisher.STATE / ('result-' + activation + '.json')
        body = _read_fixed(pins,outcome,0o600,maximum=publisher.MAX_FILE,optional=True)
        if body is None:
            body = _read_fixed(pins,publisher.STATE/'activation.json',0o600,maximum=publisher.MAX_FILE)
        if digest(body) != evidence['activationSha256']:
            fail()
        pins.verify()
        _new_file(outcome, body, 0o600, maximum=publisher.MAX_FILE)
        _new_file(_runtime_closure_path(binding), encoded(evidence), 0o600, maximum=publisher.MAX_FILE)
        pins.verify()


def _runtime_override(launcher, arguments):
    command = ('/usr/bin/python3','-I',launcher,*arguments)
    if any(not part or any(ord(char) <= 32 or ord(char) >= 127 or char in '\\"\'%$' for char in part) for part in command):
        fail()
    return ('[Service]\nExecStart=\nExecStart='+' '.join(command)+'\n').encode('ascii')


def _runtime_adoption_record(marker,public_package,listener_plan,successor,edge_body,listener_body):
    return {'schema':ADOPTED_RUNTIME,'attachmentSha256':digest(marker),'publicPackage':public_package,
            'listenerPlanSha256':digest(encoded(listener_plan)),'successor':successor,
            'edgeDropinSha256':digest(edge_body),'listenerDropinSha256':digest(listener_body)}


def _adopted_runtime(root,pins,*,verify_overrides=True):
    """Verify the selected launchers without changing the original approvals."""
    from . import bootstrap_source, recovery_listener_install as listener
    _absence(root,'.'+RUNTIME_ADOPTION+'.pending')
    body = _read_fixed(pins,root.path/RUNTIME_ADOPTION,0o600,optional=True)
    if body is None:
        def absent():
            _absence(root,RUNTIME_ADOPTION)
            _absence(root,'.'+RUNTIME_ADOPTION+'.pending')

        pins.held_checks.append(absent)
        return None
    record = _canonical(body)
    marker_raw = _read_fixed(pins,root.path/ATTACHMENT,0o600)
    marker = _canonical(marker_raw)
    operation, generation = marker.get('operationId'),marker.get('generation')
    if not hash_value(operation) or not hash_value(generation) or not hash_value(marker.get('installationId')):
        fail()
    anchor = _canonical(_read_fixed(pins,root.path/ATTACHMENTS/operation/'public.json',0o600))
    if anchor.get('generation') != generation or not hash_value(anchor.get('receiptSha256')):
        fail()
    public_dir = root.path/'operations'/generation
    request_body = _read_fixed(pins,public_dir/'request.json',0o600,maximum=65536)
    request = _check_request(_canonical(request_body),generation)
    review_body = _read_fixed(pins,public_dir/'review.json',0o600,maximum=65536)
    review = _canonical(review_body)
    approval_body = _read_fixed(pins,public_dir/'approval.json',0o600)
    _approve(_canonical(approval_body),request,digest(review_body))
    public_intent = _binding(request,(review_body,approval_body))
    intent_body = _read_fixed(pins,public_dir/'intent.json',0o600)
    facts_body = _read_fixed(pins,public_dir/'credential-generation.json',0o600)
    complete = _read_fixed(pins,public_dir/'complete.json',0o600)
    if (digest(complete) != anchor['receiptSha256'] or intent_body != encoded(public_intent)
            or complete != encoded(_result(public_intent,request,_canonical(facts_body)))
            or review.get('schema') != REVIEW or review.get('requestSha256') != digest(request_body)
            or request['installationId'] != marker['installationId']
            or request['schema'] not in RENEWABLE_INGRESS):
        fail()
    namespace = bootstrap_source.HOST_STATE/'installations'/digest(os.fsencode(request['root']))
    planned = namespace/listener.OPERATIONS/operation
    plan_raw = _read_fixed(pins,planned/'review.json',0o600,maximum=65536)
    plan = _canonical(plan_raw)
    approval = _canonical(_read_fixed(pins,planned/'approval.json',0o600))
    listener._approval(approval,plan,digest(plan_raw))
    if (plan.get('schema') != listener.BUILTIN_PLAN or plan.get('operationId') != operation
            or plan.get('markerSha256') != marker['markerSha256'] or plan['scope']['installationId'] != marker['installationId']
            or plan['transport']['origin']['publicEdge'] != anchor or plan['transport']['pairId'] != marker['pairId']
            or digest(_read_fixed(pins,listener.SETUP_CONFIG,0o600)) != plan['markerSha256']
            or digest(_read_fixed(pins,listener.RECOVERY_CONFIG,0o600)) != plan['configSha256']
            or digest(_read_fixed(pins,listener.floor.RECOVERY_ENV,0o600)) != plan['environmentSha256']
            or digest(_read_fixed(pins,listener.floor.RECOVERY_UNIT,0o644)) != plan['unitSha256']):
        fail()
    previous = record.get('previousRuntimeSha256')
    selected = _runtime_candidate(pins,marker_raw,plan,review['package'],record.get('successor'),previous=previous)
    if selected is None or body != selected.receipt:
        fail()
    if previous is not None:
        _read_runtime_predecessor(root,pins,record)
    if verify_overrides:
        if (_read_fixed(pins,selected.edge_path,0o644) != selected.edge_body
                or _read_fixed(pins,selected.listener_path,0o644) != selected.listener_body
                or pins.children(selected.listener_path.parent,None) != {RUNTIME_DROPIN}):
            fail()
    pins.held_checks.append(lambda: _absence(root,'.'+RUNTIME_ADOPTION+'.pending'))
    return selected


def _runtime_candidate(pins,marker,plan,public_binding,successor,*,previous=None):
    from . import recovery_listener_install as listener
    from .credential_floor import _version_order

    old = _retained_runtime(pins,public_binding)
    new = _retained_runtime(pins,successor)
    if old is None or new is None:
        return None
    target = new['installation']
    binding = _edge_package_binding(target)
    listener_version = _version_order(plan['runtime']['version'])
    target_version = _version_order(binding['version'])
    if (_version_order(binding['version']) <= _version_order(public_binding['version'])
            or target_version < listener_version
            or (target_version == listener_version and
                (binding['packageSha256'], binding['sourceCommit'])
                != (plan['runtime']['artifactSha256'], plan['runtime']['sourceCommit']))
            or target['files'].get(LISTENER_UNIT_MEMBER,{}).get('sha256') != plan['unitSha256']
            or any(target['files'][member] != old['installation']['files'][member] for member in EDGE_PACKAGE_MEMBERS[:2])):
        return None
    launcher = str(publisher.ROOT/'releases'/binding['version']/'bin/orbis-sentinel')
    edge_path = UNIT_ROOT/(SERVICE+'.d')/RUNTIME_DROPIN
    listener_path = listener.floor.RECOVERY_UNIT.parent/(listener.floor.RECOVERY_UNIT.name+'.d')/RUNTIME_DROPIN
    edge_body = _runtime_override(launcher,('--recovery-https-edge',))
    listener_body = _runtime_override(launcher,('--recovery-profile',str(listener.RECOVERY_CONFIG)))
    record = _runtime_adoption_record(marker,public_binding,plan,binding,edge_body,listener_body)
    if previous is not None:
        if not hash_value(previous):
            fail()
        record['previousRuntimeSha256'] = previous
    return SimpleNamespace(launcher=launcher,edge_path=edge_path,listener_path=listener_path,binding=binding,
                           listener_plan_sha256=digest(encoded(plan)),public_package=public_binding,
                           edge_body=edge_body,listener_body=listener_body,receipt=encoded(record))


def _read_runtime_predecessor(root,pins,record):
    from .credential_floor import _version_order

    identity = record['previousRuntimeSha256']
    if not hash_value(identity):
        fail()
    body = _read_fixed(pins,root.path/RUNTIME_SWITCH/RUNTIME_HISTORY/(identity+'.json'),0o600)
    previous = _canonical(body)
    if (digest(body) != identity or previous.get('schema') != ADOPTED_RUNTIME
            or any(previous.get(name) != record[name] for name in ('attachmentSha256','listenerPlanSha256','publicPackage'))
            or _version_order(previous['successor']['version']) >= _version_order(record['successor']['version'])):
        fail()
    return previous


def _renewal_pending(root,name):
    if not os.path.lexists(root.path/name):
        return False
    with _subdirectory(root,name) as journal:
        candidates = tuple(publisher._exists(journal.fd,file) for file in ('candidate.json','.candidate.json.pending'))
        if all(candidates):
            fail()
        journal.verify()
        return any(candidates)


def _maintenance_route(root,pins):
    marker = _read_fixed(pins,root.path/ATTACHMENT,0o600,optional=True)
    if marker is None:
        return None
    attachment = _canonical(marker)
    schema = attachment.get('schema')
    if schema not in (ATTACH_SCHEMA,*RENEWABLE_ATTACHMENTS):
        return None
    schema = _renewal_layout(root,pins,marker)
    if schema not in RENEWABLE_ATTACHMENTS:
        return None
    active = _prior_link(root)
    if not hash_value(active) or not hash_value(attachment.get('operationId')):
        fail()
    request = _check_request(_canonical(_read_fixed(
        pins,root.path/'operations'/active/'request.json',0o600,maximum=65536)),active)
    route = request['schema']
    if route not in RENEWABLE_INGRESS or attachment.get('installationId') != request['installationId']:
        fail()
    if route == TAILSCALE_REQUEST and schema != BUNDLED_ATTACH_SCHEMA:
        return None
    local_pending = _renewal_pending(root,LOCAL_RENEWAL)
    tailnet_pending = _renewal_pending(root,'automatic-renewal')
    private_pending = _renewal_pending(root,PRIVATE_RENEWAL)
    if (local_pending and tailnet_pending or private_pending and (local_pending or tailnet_pending)
            or local_pending and route != LOCAL_REQUEST or tailnet_pending and route != TAILSCALE_REQUEST
            or private_pending and schema != BUNDLED_ATTACH_SCHEMA):
        fail()
    return attachment,route,local_pending,tailnet_pending,schema


def retained_transport_runtime(pins, *, renewal=False, local_renewal=False, private_renewal=False, maintenance=False):
    """Hold the approved package for relay and the selected implementation for renewal."""
    selectors = (local_renewal,private_renewal,maintenance)
    if sum(selectors) > 1 or any(selectors) and not renewal:
        fail()
    if renewal and not os.path.lexists(STATE / ATTACHMENT) and not os.path.lexists(STATE / ('.'+ATTACHMENT+'.pending')):
        return None
    with PrivateDirectory(STATE) as root:
        active = _prior_link(root)
        if maintenance:
            scope = _maintenance_route(root,pins)
            if scope is None:
                return None
            _,route,local_pending,tailnet_pending,_ = scope
            generation,previous_receipt = (_local_renewal_predecessor(root,active) if local_pending else
                                           _renewal_predecessor(root,active) if tailnet_pending else (active,None))
        elif local_renewal:
            generation, previous_receipt = _local_renewal_predecessor(root, active)
        elif not private_renewal:
            generation, previous_receipt = _renewal_predecessor(root, active) if renewal else (active, None)
        else:
            generation, previous_receipt = active,None
        if not renewal:
            for name in ('writer-fence.json', '.writer-fence.json.pending', '.active.pending'):
                _absence(root, name)
        if generation is None:
            fail()
        operation = root.path / 'operations' / generation
        request_raw = _read_fixed(pins, operation / 'request.json', 0o600)
        request = _check_request(_canonical(request_raw), generation)
        expected_schema = LOCAL_REQUEST if local_renewal else TAILSCALE_REQUEST
        if maintenance:
            expected_schema = route
        elif private_renewal:
            if request['schema'] not in RENEWABLE_INGRESS:
                return None
            expected_schema = request['schema']
        if renewal and request['schema'] != expected_schema and previous_receipt is None:
            return None
        reviewed = _read_fixed(pins, operation / 'review.json', 0o600)
        approved = _read_fixed(pins, operation / 'approval.json', 0o600)
        review = _canonical(reviewed)
        _approve(_canonical(approved), request, digest(reviewed))
        intent = _binding(request, (reviewed, approved))
        facts = _canonical(_read_fixed(pins, root.path / 'generations' / generation / 'facts.json', 0o600))
        receipt = _read_fixed(pins, operation / 'complete.json', 0o600)
        if (request['schema'] != expected_schema or review.get('schema') != REVIEW
                or review.get('requestSha256') != digest(request_raw)
                or previous_receipt is not None and digest(receipt) != previous_receipt
                or _read_fixed(pins, operation / 'intent.json', 0o600) != encoded(intent)
                or receipt != encoded(_result(intent, request, facts))):
            fail()
        adopted = _adopted_runtime(root,pins) if renewal else None
        if adopted is not None and adopted.public_package != review['package']:
            fail()
        executable = adopted.binding if adopted is not None else review['package']
        runtime = _retained_runtime(pins, executable, require_launcher=True)
        if runtime is None:
            # Installations created before runtime retention can still use
            # their approved package while it is the installed runtime.
            publisher._activation_lock(pins)
            runtime = publisher._producer(pins)
            if _edge_package_binding(runtime['installation']) != executable:
                fail()
        pins.verify()
        if _prior_link(root) != active:
            fail()
        return runtime


def _automatic_operation(previous, certificate, attempt_day=None):
    if attempt_day is None:
        return digest(encoded([AUTOMATIC_RENEWAL, previous, certificate]))
    return digest(encoded([DAILY_AUTOMATIC_RENEWAL, previous, certificate, attempt_day]))


def _checked_renewal_candidate(document):
    if type(document) is not dict:
        fail()
    required = {'schema', 'operationId', 'certificateSha256', 'requestSha256', 'previous'}
    schema = document.get('schema')
    attempt_day = None
    if schema == DAILY_AUTOMATIC_RENEWAL:
        required.add('attemptDay')
        attempt_day = document.get('attemptDay')
        if type(attempt_day) is not int or attempt_day < 0:
            fail()
    elif schema != AUTOMATIC_RENEWAL:
        fail()
    operation = document.get('operationId')
    before = document.get('previous')
    certificate = document.get('certificateSha256')
    if (set(document) != required or not all(hash_value(item) for item in
                                             (operation, certificate, document.get('requestSha256')))
            or type(before) is not dict or set(before) != {'generation', 'receiptSha256'}
            or not all(hash_value(item) for item in before.values())
            or operation != _automatic_operation(before, certificate, attempt_day)):
        fail()
    return operation, before, certificate


def _renewal_predecessor(root, active):
    directory = root.path / 'automatic-renewal'
    candidate = None
    if os.path.lexists(directory):
        with _subdirectory(root, directory.name) as journal:
            candidate = _read(journal, 'candidate.json', optional=True)
    if candidate is None:
        for name in ('writer-fence.json', '.writer-fence.json.pending', '.active.pending'):
            _absence(root, name)
        return active, None
    operation, before, _ = _checked_renewal_candidate(_canonical(candidate))
    if active not in (operation, before['generation']):
        fail()
    for name in ('writer-fence.json', '.writer-fence.json.pending'):
        fence = _read(root, name, optional=True)
        if fence is not None and _canonical(fence).get('operationId') != operation:
            fail()
    return before['generation'], before['receiptSha256']


def _local_renewal_predecessor(root, active):
    candidate = None
    if os.path.lexists(root.path / LOCAL_RENEWAL):
        with _subdirectory(root, LOCAL_RENEWAL) as journal:
            candidate = _read(journal, 'candidate.json', optional=True)
    if candidate is None:
        for name in ('writer-fence.json', '.writer-fence.json.pending', '.active.pending'):
            _absence(root, name)
        return active, None
    request = _canonical(candidate)
    operation = request.get('operationId')
    if not hash_value(operation) or request.get('schema') != LOCAL_REQUEST or 'renewalDay' not in request:
        fail()
    previous = _check_request(request, operation)['previous']
    if active not in (operation, previous['generation']):
        fail()
    for name in ('writer-fence.json', '.writer-fence.json.pending'):
        fence = _read(root, name, optional=True)
        if fence is not None and _canonical(fence).get('operationId') != operation:
            fail()
    return previous['generation'], previous['receiptSha256']


def _validate_retained(directory, request, metadata):
    hashes = {'certificateSha256', 'publicKeySha256', 'chainSha256'}
    if (set(metadata) != hashes | {'trustSha256', 'leafExpiresAtSec'}
            or not all(hash_value(metadata[key]) for key in hashes)
            or type(metadata['leafExpiresAtSec']) is not int or metadata['leafExpiresAtSec'] <= 0):
        fail()
    chain = _read_generation(directory, 'chain.pem')
    _read_generation(directory, 'key.pem', MAX_KEY)
    hostname = urlsplit(request['profile']['origin']).hostname
    local = request['mode'] == 'local'
    trust = _read_generation(directory, 'trust.pem') if local else None
    if request['schema'] == LOCAL_REQUEST:
        _local_ca_scope(trust)
    if (metadata['trustSha256'] != (_certificate_sha(trust) if local else None)
            or _read_generation(directory, 'profile.json', 2048) != encoded(request['profile'])
            or metadata['certificateSha256'] != _certificate_sha(chain) or metadata['chainSha256'] != digest(chain)
            or metadata['leafExpiresAtSec'] != _certificate_expiry(_certificates(chain)[0])
            or metadata['publicKeySha256'] != digest(_public_key(directory.path / 'key.pem'))):
        fail()
    server_context(str(directory.path / 'chain.pem'), str(directory.path / 'key.pem'), hostname)


def _role_paths(packet):
    from .recovery_backend_tls import AUTHORITY_ROOT
    from .recovery_https_edge import PAIR_SCHEMA, SUCCESSOR_PAIR_SCHEMA

    schema = packet.get('schema')
    if schema not in (PAIR_SCHEMA,SUCCESSOR_PAIR_SCHEMA):
        fail()
    identifier = packet.get('generationId') if schema == SUCCESSOR_PAIR_SCHEMA else packet.get('pairId')
    if not hash_value(identifier):
        fail()
    directory = AUTHORITY_ROOT/identifier
    return directory/'ca.pem',directory/'client.pem',directory/'client-key.pem'


def _backend_hashes(credential):
    packet = _canonical(credential)
    names = ('caFileSha256','clientFileSha256','clientKeySha256')
    hashes = tuple(packet.get(name) for name in names)
    if not all(hash_value(item) for item in hashes):
        fail()
    return (digest(credential),*hashes)


def _bundle_path(generation,identifier):
    if not hash_value(identifier):
        fail()
    return generation/BACKEND_BUNDLES/identifier


def _verify_backend_bundle(pins,generation,credential):
    expected = _backend_hashes(credential)
    directory = _bundle_path(generation,expected[0])
    pins.directory(generation,0o700)
    pins.directory(directory.parent,0o700)
    if (pins.children(directory,0o700) != set(BACKEND_FILES)
            or any(pins.directories[parent][2] != pins.directories[generation][2] for parent in (directory.parent,directory))):
        fail()
    for name, sha, limit in zip(BACKEND_FILES,expected,(4096,MAX_KEY,MAX_KEY,MAX_KEY)):
        if digest(_read_fixed(pins,directory/name,0o600,maximum=limit)) != sha:
            fail()


def _verify_selected_backend(pins,generation,schema,credential):
    if schema == SELECTED_ATTACH_SCHEMA:
        path = generation/SELECTED_ATTACH_CREDENTIAL
        if (_read_fixed(pins,path,0o600) != credential
                or _read_fixed(pins,path.with_name('.'+path.name+'.pending'),0o600,optional=True) is not None):
            fail()
        return
    if schema != BUNDLED_ATTACH_SCHEMA:
        fail()
    identifier = digest(credential)
    fd = pins.directory(generation,0o700)

    def link():
        selected = os.stat(BACKEND_SELECTOR,dir_fd=fd,follow_symlinks=False)
        if (not stat.S_ISLNK(selected.st_mode) or selected.st_uid != os.fstat(fd).st_uid or selected.st_nlink != 1
                or os.readlink(BACKEND_SELECTOR,dir_fd=fd) != f'{BACKEND_BUNDLES}/{identifier}'
                or publisher._exists(fd,'.'+BACKEND_SELECTOR+'.pending')):
            fail()
        return seal(selected)

    identity = link()
    _verify_backend_bundle(pins,generation,credential)

    def verify():
        if link() != identity:
            fail()

    pins.held_checks.append(verify)


def _stage_backend_bundle(generation,credential,authorize):
    """Create one immutable edge credential directory for both TLS identities."""
    packet = _canonical(credential)
    expected = _backend_hashes(credential)
    identifier = expected[0]
    with (closing(publisher._Pins()) as sources,
          _subdirectory(generation,BACKEND_BUNDLES,create=True) as bundles,
          _subdirectory(bundles,identifier,create=True) as directory):
        role = tuple(_read_fixed(sources,path,0o600,maximum=MAX_KEY) for path in _role_paths(packet))
        if tuple(digest(item) for item in role) != expected[1:]:
            fail()
        for name, body in zip(BACKEND_FILES,(credential,*role)):
            authorize()
            sources.verify()
            _exact_component(directory,name,body)
        if set(directory_entries(directory.fd)) != set(BACKEND_FILES):
            fail()
        sources.verify()
        directory.verify()
    return identifier


def _prepare_selected_backend(generation,schema,credential,authorize):
    if schema == SELECTED_ATTACH_SCHEMA:
        _exact_component(generation,SELECTED_ATTACH_CREDENTIAL,credential)
        return
    if schema != BUNDLED_ATTACH_SCHEMA:
        fail()
    identifier = _stage_backend_bundle(generation,credential,authorize)
    authorize()
    current = _prior_link(generation,name=BACKEND_SELECTOR,directory=BACKEND_BUNDLES)
    if current is None:
        _select(generation,identifier,None,name=BACKEND_SELECTOR,directory=BACKEND_BUNDLES)
    elif current != identifier:
        fail()
    with closing(publisher._Pins()) as pins:
        _verify_selected_backend(pins,generation.path,schema,credential)
        pins.verify()


def _same_backend_owner(original, packet):
    fields = ('operationId','installationId','pairId','pairSha256','markerSha256','origin','listenPort','profileSha256')
    return all(packet.get(name) == original[name] for name in fields)


def _private_commit(root,pins,marker_raw,original,*,allow_pending=False,migration=None):
    """Resolve the last completed private rotation under the original attachment approval."""
    if _canonical(marker_raw)['schema'] != BUNDLED_ATTACH_SCHEMA and migration is None:
        return None,original
    path = root.path/PRIVATE_RENEWAL
    if not os.path.lexists(path):
        return None,original
    fd = pins.directory(path,0o700)
    scope = SimpleNamespace(fd=fd,path=path)
    if not allow_pending:
        _absence(scope,'candidate.json')
        _absence(scope,'.candidate.json.pending')
        _absence(scope,'.active.pending')
    active = _prior_link(scope)
    previous = pins.children(path,0o700)
    if active is None:
        if 'selected-required.json' in previous:
            fail()
        return None,original
    packet = _retained_private_packet(pins,path,active,marker_raw,original)

    def check_link():
        if _prior_link(scope) != active:
            fail()

    pins.held_checks.append(check_link)
    return active,packet


def _retained_private_packet(pins,path,identifier,marker_raw,original):
    from .recovery_https_edge import SUCCESSOR_PAIR_SCHEMA

    if identifier is None:
        return original
    if not hash_value(identifier):
        fail()
    body = _read_fixed(pins,path/'generations'/identifier/'commit.json',0o600,maximum=16384)
    selected = _canonical(body)
    packet = selected.get('packet')
    if (set(selected) != {'schema','attachmentSha256','packet','previous','transactionSha256'}
            or selected['schema'] != PRIVATE_BACKEND or selected['attachmentSha256'] != digest(marker_raw)
            or digest(body) != identifier or not hash_value(selected['transactionSha256'])
            or selected['previous'] is not None and not hash_value(selected['previous'])
            or type(packet) is not dict or packet.get('schema') != SUCCESSOR_PAIR_SCHEMA
            or not _same_backend_owner(original,packet) or packet.get('publicLeafSha256') != original['publicLeafSha256']
            or not all(hash_value(packet.get(name)) for name in ('generationId','materialSha256'))
            or packet['generationId'] == original['pairId'] or packet['materialSha256'] == original['pairSha256']):
        fail()
    transaction = path/'operations'/selected['transactionSha256']
    if (_read_fixed(pins,transaction/'verified.json',0o600,maximum=16384) != body
            or _read_fixed(pins,transaction/'switch.json',0o600,maximum=16384) != body
            or _read_fixed(pins,transaction/'rollback.json',0o600,optional=True) is not None):
        fail()
    return packet


def _effective_backend(root,pins,marker_raw,original,*,migration=None):
    return _private_commit(root,pins,marker_raw,original,migration=migration)[1]


def _restored_private_edge(root,pins,marker_raw,*,migration=None):
    directory = root.path/PRIVATE_RENEWAL
    if (migration is None and _canonical(marker_raw)['schema'] != BUNDLED_ATTACH_SCHEMA) or not os.path.lexists(directory):
        return False
    body = _read_fixed(pins,directory/'rollback-verified.json',0o600,optional=True)
    if body is None:
        return False
    record = _canonical(body)
    operation = record.get('transactionSha256')
    if (record != {'attachmentSha256':digest(marker_raw),'transactionSha256':operation}
            or not hash_value(operation)):
        fail()
    journal = directory/'operations'/operation
    selected = _read_fixed(pins,journal/'rolled-back.json',0o600,maximum=16384)
    restore = _canonical(selected)
    if (_read_fixed(pins,journal/'rollback.json',0o600,maximum=16384) != selected
            or _read_fixed(pins,journal/'verified.json',0o600,optional=True) is not None
            or restore.get('schema') != PRIVATE_BACKEND or restore.get('attachmentSha256') != digest(marker_raw)
            or restore.get('transactionSha256') != operation):
        fail()
    return True


def _credential_for_leaf(packet, leaf):
    return encoded({**packet,'publicLeafSha256':leaf})


def _backend_dropin(root, schema, packet):
    active = root/'active'
    if schema == BUNDLED_ATTACH_SCHEMA:
        paths = tuple(active/BACKEND_SELECTOR/name for name in BACKEND_FILES)
    elif schema in (ATTACH_SCHEMA,SELECTED_ATTACH_SCHEMA):
        source = (active/SELECTED_ATTACH_CREDENTIAL if schema == SELECTED_ATTACH_SCHEMA
                  else root/ATTACHMENTS/packet['operationId']/'edge.json')
        paths = (source,*_role_paths(packet))
    else:
        fail()
    return ('[Service]\n'+''.join(f'LoadCredential={name}:{path}\n' for name,path in zip(BACKEND_FILES,paths))).encode('ascii')


def _layout_receipt(root,marker_raw,packet,public):
    return {'schema':MIGRATED_LAYOUT,'attachmentSha256':digest(marker_raw),'public':public,
            'dropinSha256':digest(_backend_dropin(root.path,BUNDLED_ATTACH_SCHEMA,packet)),
            'credentialSha256':digest(_credential_for_leaf(packet,public['certificateSha256']))}


def _migrated_layout(root,pins,marker_raw,packet=None):
    """Hold the new layout independently of the original paired approval."""
    _absence(root,'.'+BACKEND_LAYOUT+'.pending')
    body = _read_fixed(pins,root.path/BACKEND_LAYOUT,0o600,optional=True)
    if body is None:
        def still_unmigrated():
            _absence(root,BACKEND_LAYOUT)
            _absence(root,'.'+BACKEND_LAYOUT+'.pending')

        pins.held_checks.append(still_unmigrated)
        return None
    record = _canonical(body)
    marker = _canonical(marker_raw)
    schema = marker.get('schema')
    if schema not in (ATTACH_SCHEMA,SELECTED_ATTACH_SCHEMA) or not hash_value(marker.get('operationId')):
        fail()
    if packet is None:
        packet = _canonical(_read_fixed(pins,root.path/ATTACHMENTS/marker['operationId']/'edge.json',0o600))
    if (loopback_ingress(packet['origin']) not in RENEWABLE_INGRESS.values()
            or marker.get('edgeSha256') != digest(encoded(packet))
            or marker.get('dropinSha256') != digest(_backend_dropin(root.path,schema,packet))):
        fail()
    public = record.get('public')
    if (type(public) is not dict or set(public) != {'generation','receiptSha256','profileSha256','certificateSha256'}
            or not all(hash_value(value) for value in public.values()) or public['profileSha256'] != packet['profileSha256']
            or schema == ATTACH_SCHEMA and public['generation'] != marker['generation']):
        fail()
    credential = _credential_for_leaf(packet,public['certificateSha256'])
    if record != _layout_receipt(root,marker_raw,packet,public):
        fail()
    origin = root.path/'operations'/public['generation']
    receipt = _read_fixed(pins,origin/'complete.json',0o600)
    approved = _canonical(receipt)
    if (digest(receipt) != public['receiptSha256'] or approved.get('operationId') != public['generation']
            or approved.get('installationId') != marker['installationId']
            or any(approved.get(name) != public[name] for name in ('profileSha256','certificateSha256'))):
        fail()
    _verify_backend_bundle(pins,root.path/'generations'/public['generation'],credential)
    pins.held_checks.append(lambda: _absence(root,'.'+BACKEND_LAYOUT+'.pending'))
    return record


def _restored_layout(root,pins,marker_raw):
    body = _read_fixed(pins,root.path/LAYOUT_MIGRATION/'restored.json',0o600,optional=True)
    if body is None:
        return False
    marker = _canonical(marker_raw)
    if marker.get('schema') not in (ATTACH_SCHEMA,SELECTED_ATTACH_SCHEMA) or body != _restored_layout_receipt(marker_raw):
        fail()
    return True


def _restored_layout_receipt(marker_raw):
    return encoded({'schema':MIGRATED_LAYOUT,'attachmentSha256':digest(marker_raw),
                    'originalDropinSha256':_canonical(marker_raw)['dropinSha256']})


def _replace_layout_file(staged,path,mode,body,previous,authorize):
    """Replace only the exact held predecessor using a durable staged file."""
    with closing(publisher._Pins()) as pins:
        if (_read_fixed(pins,staged,mode) != body
                or _read_fixed(pins,path,mode,optional=True) != previous):
            fail()
        src, dst = pins.directory(staged.parent),pins.directory(path.parent)
        if pins.directories[staged.parent][2] != pins.directories[path.parent][2]:
            fail()
        authorize()
        pins.verify()
        if previous is None and publisher._exists(dst,path.name):
            fail()
        os.replace(staged.name,path.name,src_dir_fd=src,dst_dir_fd=dst)
        os.fsync(dst)
        if src != dst:
            os.fsync(src)


def _staged_member(directory,name,body):
    current = _read(directory,name,optional=True)
    pending = _read(directory,'.'+name+'.pending',optional=True)
    if (current is not None and pending is not None
            or current not in (None,body) or pending not in (None,body)):
        fail()
    return current is not None or pending is not None


def _restored_runtime(root,pins,marker):
    transition,journal,_ = _runtime_transition(root,pins)
    restored = _read_fixed(pins,journal/'restored.json',0o600,optional=True)
    if restored is None:
        return False
    record = _canonical(restored)
    if (record.get('schema') != ADOPTED_RUNTIME or record.get('attachmentSha256') != digest(marker)
            or transition is not None and restored != transition
            or _read_fixed(pins,journal/'candidate.json',0o600) != restored
            or _read_fixed(pins,journal/'rollback.json',0o600) != restored):
        fail()
    return True


def _runtime_switch_pending(root):
    with closing(publisher._Pins()) as pins:
        _,_,pending = _runtime_transition(root,pins)
        pins.verify()
        return pending


def _runtime_transition(root,pins):
    path = root.path/RUNTIME_SWITCH
    transition = _read_fixed(pins,path/RUNTIME_TRANSITION,0o600,optional=True)
    if transition is None:
        # Legacy journals prepared without a separate transition record.
        candidate = _read_fixed(pins,path/'candidate.json',0o600,optional=True)
        pending = _read_fixed(pins,path/'.candidate.json.pending',0o600,optional=True)
        if candidate is not None and pending is not None:
            fail()
        expected = candidate if candidate is not None else pending
    else:
        expected = transition
        path = path/'operations'/digest(transition)
    if expected is None:
        return transition,path,False
    record = _canonical(expected)
    complete = _read_fixed(pins,root.path/RUNTIME_ADOPTION,0o600,optional=True)
    restored = _read_fixed(pins,path/'restored.json',0o600,optional=True)
    if record.get('schema') != ADOPTED_RUNTIME or restored not in (None,expected):
        fail()
    if complete == expected:
        if restored is not None:
            fail()
        return transition,path,False
    previous = record.get('previousRuntimeSha256')
    if (digest(complete) if complete is not None else None) != previous:
        fail()
    if restored is not None and _read_fixed(pins,path/'rollback.json',0o600) != expected:
        fail()
    return transition,path,restored is None


@contextmanager
def _begin_runtime_switch(root,previous,target,authorize):
    with (_subdirectory(root,RUNTIME_SWITCH,create=True) as state,
          _subdirectory(state,'operations',create=True) as operations,
          _subdirectory(operations,digest(target.receipt),create=True) as journal):
        with closing(publisher._Pins()) as pins:
            recorded,legacy,pending = _runtime_transition(root,pins)
            if pending and recorded not in (None,target.receipt):
                fail()
            pins.verify()
        if pending and recorded is None:
            # Finish an already staged first cutover using its original journal.
            if legacy != state.path or previous is not None:
                fail()
            yield state
            return
        if previous is not None:
            with _subdirectory(state,RUNTIME_HISTORY,create=True) as history:
                authorize()
                _exact_component(history,digest(previous.receipt)+'.json',previous.receipt)
        if recorded != target.receipt:
            staged = journal.path/RUNTIME_TRANSITION
            authorize()
            _new_file(staged,target.receipt,0o600)
            _replace_layout_file(staged,state.path/RUNTIME_TRANSITION,0o600,target.receipt,recorded,authorize)
        yield journal


def _remove_runtime_file(path,body,authorize):
    with closing(publisher._Pins()) as pins:
        current = _read_fixed(pins,path,0o644,optional=True)
        if current is None:
            return
        if current != body:
            fail()
        directory = pins.directory(path.parent)
        authorize()
        pins.verify()
        os.unlink(path.name,dir_fd=directory)
        os.fsync(directory)


def _set_runtime_overrides(old,target,authorize,*,restore):
    preceding = getattr(old,'runtime',None)
    files = ((target.edge_path,target.edge_body,getattr(preceding,'edge_body',None),{old.dropin.name}),
             (target.listener_path,target.listener_body,getattr(preceding,'listener_body',None),set()))
    existing = {}
    with closing(publisher._Pins()) as pins:
        for path,body,previous,required in files:
            if not os.path.lexists(path.parent):
                if required or previous is not None:
                    fail()
                continue
            names = pins.children(path.parent,None)
            if names not in (required,required | {path.name}):
                fail()
            installed = _read_fixed(pins,path,0o644,optional=True)
            if installed not in (previous,body):
                fail()
            existing[path] = installed
        authorize()
        pins.verify()
    for path,body,previous,_ in files:
        staged = path.parent.parent/('.'+path.parent.name+'-runtime-'+digest(body))
        if restore:
            for owned in (staged,staged.with_name('.'+staged.name+'.pending')):
                _remove_runtime_file(owned,body,authorize)
        wanted = previous if restore else body
        current = existing.get(path)
        if wanted is None:
            _remove_runtime_file(path,body,authorize)
        elif wanted != current:
            authorize()
            _make_protected_directory(path.parent,private=False)
            temporary = path.parent.parent/('.'+path.parent.name+'-runtime-'+digest(wanted))
            _new_file(temporary,wanted,0o644)
            _replace_layout_file(temporary,path,0o644,wanted,current,authorize)


def _migration_dropin(attachment,previous,authorize):
    path, body = attachment.dropin,attachment.bytes()
    with closing(publisher._Pins()) as pins:
        if pins.children(path.parent,None) != {entry.name for entry in attachment.dropin_paths}:
            fail()
        current = _read_fixed(pins,path,0o644)
        if current == body:
            pins.verify()
            return False
        if current != previous:
            fail()
        # Keep unfinished writes out of the live systemd drop-in directory.
        staged = UNIT_ROOT/('.'+SERVICE+'-layout-'+digest(body))

        def verify():
            authorize()
            pins.verify()

        verify()
        _new_file(staged,body,0o644)
        _replace_layout_file(staged,path,0o644,body,previous,verify)
        return True


def _renewal_layout(root,pins,marker_raw):
    if _migrated_layout(root,pins,marker_raw) is not None:
        return BUNDLED_ATTACH_SCHEMA
    return _canonical(marker_raw).get('schema')


def _attachment_source(root, request, package, pins, *, private_transition=False):
    """Retain the original setup and its exact approved pair during renewal."""
    from .recovery_listener_install import BUILTIN_MARKER, SETUP_CONFIG

    _absence(root, '.' + ATTACHMENT + '.pending')
    raw = _read_fixed(pins, root.path / ATTACHMENT, 0o600, optional=True)
    if raw is None:
        return None
    marker = _canonical(raw)
    previous = request['previous']
    ingress = RENEWABLE_INGRESS.get(request['schema'])
    schema = marker.get('schema')
    if (ingress is None or previous is None
            or schema not in (ATTACH_SCHEMA,*RENEWABLE_ATTACHMENTS) or not hash_value(marker.get('operationId'))
            or marker.get('installationId') != request['installationId']):
        fail()
    directory = root.path / ATTACHMENTS / marker['operationId']
    anchor = _canonical(_read_fixed(pins, directory / 'public.json', 0o600))
    packet_raw = _read_fixed(pins, directory / 'edge.json', 0o600)
    packet = _canonical(packet_raw)
    if (set(anchor) != {'generation', 'receiptSha256', 'profileSha256', 'certificateSha256'}
            or not all(hash_value(item) for item in anchor.values())
            or marker.get('generation') != anchor['generation'] or not hash_value(marker.get('markerSha256'))
            or not hash_value(marker.get('pairId')) or not hash_value(marker.get('pairSha256'))
            or marker.get('edgeSha256') != digest(packet_raw)
            or any(packet.get(key) != marker[key] for key in ('operationId','installationId','pairId','pairSha256','markerSha256'))
            or packet.get('publicLeafSha256') != anchor['certificateSha256']
            or packet.get('profileSha256') != anchor['profileSha256']
            or verify_listener_route(request, packet.get('origin'), packet.get('listenPort')) != ingress):
        fail()
    setup = _read_fixed(pins, SETUP_CONFIG, 0o600)
    descriptor = _canonical(setup)
    if (digest(setup) != marker['markerSha256'] or descriptor.get('schema') != BUILTIN_MARKER
            or descriptor.get('origin') != packet['origin']
            or any(descriptor.get(key) != packet[key] for key in ('operationId','installationId'))
            or descriptor.get('transport', {}).get('pairId') != packet['pairId']):
        fail()
    base, review, facts, result = _previous(root, request['installationId'], anchor['generation'],
                                           anchor['receiptSha256'], request=request)
    if (base['schema'] != request['schema'] or review['package'] != package['binding']
            or (ingress == LOCAL_INGRESS and base['provisioning'] != request['provisioning'])
            or result['profileSha256'] != anchor['profileSha256'] or facts['certificateSha256'] != anchor['certificateSha256']):
        fail()
    migration = _migrated_layout(root,pins,raw,packet)
    if schema == ATTACH_SCHEMA and migration is None:
        fail()
    original_binding = {'attachmentSha256': digest(raw), 'publicAnchor': anchor}
    binding = original_binding.copy()
    if migration is not None or schema == BUNDLED_ATTACH_SCHEMA:
        binding['attachmentSchema'] = BUNDLED_ATTACH_SCHEMA
    if schema == BUNDLED_ATTACH_SCHEMA:
        _verify_backend_bundle(pins,root.path/'generations'/anchor['generation'],packet_raw)
    elif schema == SELECTED_ATTACH_SCHEMA:
        _verify_selected_backend(pins,root.path/'generations'/anchor['generation'],schema,packet_raw)
    effective = packet if private_transition else _effective_backend(root,pins,raw,packet,migration=migration)
    if previous['generation'] != anchor['generation']:
        _, prior_review, prior_facts, prior_result = _previous(
            root, request['installationId'], previous['generation'], previous['receiptSha256'], request=request)
        sealed = root.path / 'operations' / previous['generation'] / ATTACHED_RENEWAL
        prior_binding = (original_binding if migration is not None and migration['public']['generation'] in
                         (previous['generation'],request['operationId']) else binding)
        if (prior_review.get('attachedRenewal') != prior_binding or prior_facts['leafExpiresAtSec'] <= facts['leafExpiresAtSec']
                or prior_facts['trustSha256'] != facts['trustSha256']):
            fail()
        _verify_attached_receipt(pins,root.path/'generations'/previous['generation'],sealed,prior_binding,prior_result,packet)
    elif previous['receiptSha256'] != anchor['receiptSha256']:
        fail()
    return binding, packet, effective


def _attached_result(binding, result, credential):
    return {'schema': 'orbis.sentinel-recovery-https-attached-renewal.v1', 'attachment': binding,
            'publicReceiptSha256': digest(encoded(result)), 'credentialSha256': digest(credential)}


def _verify_attached_receipt(pins,generation,path,binding,result,packet):
    record = _canonical(_read_fixed(pins,path,0o600))
    if binding.get('attachmentSchema') == BUNDLED_ATTACH_SCHEMA:
        bundle = _bundle_path(generation,record.get('credentialSha256'))
        credential = _read_fixed(pins,bundle/BACKEND_FILES[0],0o600,maximum=4096)
        contents = _canonical(credential)
        if (not _same_backend_owner(packet,contents) or contents.get('publicLeafSha256') != result['certificateSha256']
                or digest(credential) != record['credentialSha256']):
            fail()
        _verify_backend_bundle(pins,generation,credential)
    else:
        credential = _credential_for_leaf(packet,result['certificateSha256'])
        _verify_selected_backend(pins,generation,SELECTED_ATTACH_SCHEMA,credential)
    if record != _attached_result(binding,result,credential):
        fail()
    return record


def _validate_attached_selection(root, pins, edge, lineage, *, private_transition=False):
    operation = root.path / 'operations' / edge.request['operationId']
    reviewed = _canonical(_read_fixed(pins, operation / 'review.json', 0o600))
    if 'attachedRenewal' not in reviewed:
        return False
    source = _attachment_source(root,edge.request,edge.package,pins,private_transition=private_transition)
    if source is None:
        fail()
    binding, packet, effective = source
    marker = _read_fixed(pins,root.path/ATTACHMENT,0o600)
    migration = _migrated_layout(root,pins,marker,packet)
    historical = binding.copy()
    if migration is not None:
        if migration['public']['generation'] not in lineage:
            fail()
        if migration['public']['generation'] == edge.request['operationId']:
            historical.pop('attachmentSchema')
    if historical != reviewed['attachedRenewal']:
        fail()
    result = _canonical(_read_fixed(pins, operation / 'complete.json', 0o600))
    credential = _credential_for_leaf(effective,edge.facts['certificateSha256'])
    generation = root.path/'generations'/edge.request['operationId']
    if digest(encoded(result)) != edge.reference['receiptSha256']:
        fail()
    _verify_attached_receipt(pins,generation,operation/ATTACHED_RENEWAL,historical,result,packet)
    if not private_transition:
        _verify_selected_backend(pins,generation,binding.get('attachmentSchema',SELECTED_ATTACH_SCHEMA),credential)
    return True


@contextmanager
def _held_attachment_generation(root, package, request, facts, result, source, check):
    binding, packet, effective = source
    generation_id = request['operationId']
    with (_subdirectory(root, 'generations') as generations,
          _subdirectory(generations, generation_id) as generation,
          closing(publisher._Pins()) as pins):
        _validate_retained(generation, request, facts)
        leaf = _read_fixed(pins, generation.path / 'chain.pem', 0o600, maximum=MAX_CHAIN)
        key = _read_fixed(pins, generation.path / 'key.pem', 0o600, maximum=MAX_KEY)
        trust = (_read_fixed(pins, generation.path / 'trust.pem', 0o600, maximum=MAX_CHAIN)
                 if request['mode'] == 'local' else None)
        profile_body = _read_fixed(pins, generation.path / 'profile.json', 0o600)
        if (digest(leaf) != facts['chainSha256'] or profile_body != encoded(request['profile'])
                or (trust is not None and _certificate_sha(trust) != facts['trustSha256'])):
            fail()
        reference = {'generation': generation_id, 'receiptSha256': digest(encoded(result)),
                     'profileSha256': result['profileSha256'], 'certificateSha256': facts['certificateSha256']}

        def verify():
            check()
            generations.verify()
            generation.verify()
            pins.verify()
            if _prior_link(root) != generation_id or digest(_read(root, ATTACHMENT)) != binding['attachmentSha256']:
                fail()

        runtime = _adopted_runtime(root,pins)
        if runtime is not None and runtime.public_package != package['binding']:
            fail()
        edge = RetainedEdge(package, request, facts, trust, reference, verify, key_sha256=digest(key),runtime=runtime)
        attachment = EdgeAttachment(packet,edge,root,anchor=binding['publicAnchor'],effective=effective)
        if digest(encoded(attachment.value())) != binding['attachmentSha256']:
            fail()
        attachment.verify_files()
        yield attachment
        attachment.verify_files()


@contextmanager
def _held_private_listener(public,reference,marker_raw,packet):
    from . import bootstrap_source, recovery_listener_install as listener

    request = public.request
    operation = packet['operationId']
    namespace_path = bootstrap_source.HOST_STATE/'installations'/digest(os.fsencode(request['root']))
    with (PrivateDirectory(namespace_path) as namespace,
          _subdirectory(namespace,listener.OPERATIONS) as operations,
          _subdirectory(operations,operation) as journal,
          PrivateFile(journal,'review.json',65536) as reviewed,
          PrivateFile(journal,'approval.json',16384) as approved,
          PrivateFile(journal,'intent.json',32768) as source,
          listener.RecoveryConfig(listener.RECOVERY_CONFIG) as config,
          PrivateDirectory(Path(config.data['directory'])) as storage,
          PrivateFile(storage,listener.PAIRED_FILE,32768) as paired_file,
          closing(publisher._Pins()) as pins):
        plan = _canonical(reviewed.body)
        if (plan['schema'] != listener.BUILTIN_PLAN or plan['operationId'] != operation
                or any(plan['scope'][key] != request[key] for key in ('root','context','daemon','installationId'))
                or plan['scope']['origin'] != request['profile']['origin']
                or plan['transport']['origin']['publicEdge'] != reference
                or plan['transport']['pairId'] != packet['pairId']
                or plan['markerSha256'] != packet['markerSha256']
                or plan['configSha256'] != digest(encoded(dict(config.data)))):
            fail()
        listener._approval(_canonical(approved.body),plan,digest(reviewed.body))
        intent = listener._v2_intent(source.body,listener._builtin_plan_intent(plan,reviewed.body,approved.body),plan)
        paired = _canonical(paired_file.body)
        result = listener._v2_result(plan,intent,paired)
        if (intent['phase'] != 'complete' or intent['pairSha256'] != packet['pairSha256']
                or encoded(intent['attachment']) != marker_raw or digest(paired_file.body) != intent['pairedSha256']):
            fail()
        listener._read_attempt(journal,plan,intent,paired,historical=intent['boot'] != boot_identity())

        def verify():
            listener._consumer_fence(namespace,{},operation)
            listener._terminal_files(storage,journal,source.body,paired,result)
            setup = _read_fixed(pins,listener.SETUP_CONFIG,0o600)
            if (_canonical(setup) != {'schema':listener.BUILTIN_MARKER,'operationId':operation,
                     'installationId':packet['installationId'],'origin':packet['origin'],
                     'configSha256':plan['configSha256'],
                     'transport':{name:plan['transport'][name] for name in ('mode','pairId')}}
                    or digest(setup) != packet['markerSha256']
                    or digest(_read_fixed(pins,listener.floor.RECOVERY_ENV,0o600)) != plan['environmentSha256']
                    or digest(_read_fixed(pins,listener.floor.RECOVERY_UNIT,0o644)) != plan['unitSha256']):
                fail()
            for item in (reviewed,approved,source,paired_file):
                item.verify()
            config.verify()
            pins.verify()
            public.verify()

        verify()
        yield plan,intent,verify
        verify()


@dataclass(frozen=True)
class LocalRecoveryPredecessor:
    installation_id: str
    attachment_sha256: str
    setup_sha256: str
    primary_pair_sha256: str
    anchor_generation: str
    anchor_receipt_sha256: str
    active_generation: str
    active_receipt_sha256: str
    certificate_sha256: str
    ca_sha256: str
    listener_plan_sha256: str
    worker_receipt_sha256: str
    main_sha256: str
    edge_observation_sha256: str
    worker_observation_sha256: str


class EdgeInstall:
    def __init__(self, verify_package, system=None, *, renewal_runtime=None):
        self.verify_package = verify_package
        self.system = EdgeSystem() if system is None else system
        self.renewal_runtime = renewal_runtime

    @contextmanager
    def _package(self, *, recovery_binding=None):
        with closing(publisher._Pins()) as pins:
            evidence = _retained_runtime(pins, recovery_binding) if recovery_binding is not None else None
            if evidence is None:
                evidence = publisher._producer(pins, recorded=self.renewal_runtime)
            installed = evidence['installation']
            binding = _edge_package_binding(installed)
            if recovery_binding is not None and binding != recovery_binding:
                fail()
            version = installed['version']
            root = publisher.ROOT / 'releases' / version
            members = installed['files']
            def signed_member(name):
                match = members.get(name)
                if not match or not 0 < match['bytes'] <= 262144:
                    fail()
                body = _read_fixed(pins, root / name, 0o644, maximum=262144)
                if len(body) != match['bytes'] or digest(body) != match['sha256']:
                    fail()
                return body
            payload = {name: signed_member(name) for name in EDGE_PACKAGE_MEMBERS}
            units = {name: payload[f'packaging/systemd/{name}'] for name in (SOCKET, SERVICE)}
            package = {'launcher': str(root / 'bin' / 'orbis-sentinel'), 'units': units, 'binding': binding}
            package['producer'] = evidence
            if any(f'packaging/systemd/{name}' in members for name in relay_units.NAMES):
                package['relayTemplates'] = {name: signed_member(f'packaging/systemd/{name}') for name in relay_units.NAMES}
                boot_member = f'packaging/systemd/{relay_units.BOOT}'
                if boot_member in members:
                    package['relayTemplates'][relay_units.BOOT] = signed_member(boot_member)
            if any(f'packaging/systemd/{name}' in members for name in relay_units.RENEWAL_UNITS):
                package['renewalTemplates'] = {
                    name: signed_member(f'packaging/systemd/{name}') for name in relay_units.RENEWAL_UNITS}
            if any(f'packaging/systemd/{name}' in members for name in relay_units.MAINTENANCE_UNITS):
                package['maintenanceTemplates'] = {
                    name: signed_member(f'packaging/systemd/{name}') for name in relay_units.MAINTENANCE_UNITS}
            from .recovery_secondary_maintenance import TEMPLATE, UNIT
            member = f'packaging/systemd/{UNIT}'
            if member in members:
                package[TEMPLATE] = signed_member(member)
            def check():
                self.verify_package()
                pins.verify()
            check()
            yield package, check
            check()

    def prepare_online(self, inputs, selection, copy_sha):
        """Consume opted-in installer inputs and stage a separate HTTPS approval."""
        if not hash_value(copy_sha):
            fail()
        with (self._package() as (_, package_check), PrivateDirectory(inputs) as source_dir,
              PrivateFile(source_dir, 'provisioning.json', 4096) as profile_source,
              PrivateFile(source_dir, 'chain.pem', MAX_CHAIN) as chain,
              PrivateFile(source_dir, 'key.pem', MAX_KEY) as key, closing(publisher._Pins()) as pins):
            value = _canonical(profile_source.body)
            config = _online_profile(value)
            source = {'selectionDirectory': str(selection), 'hostCopySha256': copy_sha,
                      'dashboardHost': value['dashboardHost']}
            imported = {'import-chain.pem': chain.body, 'import-key.pem': key.body}
            operation = _online_operation(config, source, imported)
            plan, _, copied = publisher._selected_copy(pins, operation, selection, copy_sha)
            _require_recovery_dns(config)
            daemon, names, ports = _online_site(plan, copied, value['dashboardHost'], config)
            binding = {'root': plan['root'], 'context': plan['context'], 'daemon': daemon}
            request = _check_request({'schema': ONLINE_REQUEST, 'operationId': operation, **binding,
                                      'installationId': digest(encoded({**binding, 'rootIdentity': copied['installationRoot']})),
                                      'profile': config, 'mode': 'import', 'previous': None, 'dashboardHosts': names,
                                      'dashboardHttpsPorts': ports, 'provisioning': source}, operation)
            _make_protected_directory(STATE, private=True)
            with PrivateDirectory(STATE) as root:
                fcntl.flock(root.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with tempfile.TemporaryDirectory(prefix='.online-tls-', dir=root.path) as temporary:
                    with PrivateDirectory(Path(temporary)) as candidate:
                        _validate_pair(candidate, urlsplit(config['origin']).hostname, 'import', chain.body, None,
                                       material=(chain, key))
                for check in (package_check, root.verify, pins.verify, profile_source.verify, chain.verify, key.verify):
                    check()
                active = _prior_link(root)
                if active is not None:
                    for name in ('writer-fence.json', '.writer-fence.json.pending', '.active.pending'):
                        _absence(root, name)
                    _, _, _, retained = _previous(root, request['installationId'], active, None, request=request)
                    with (_subdirectory(root, 'generations') as generations,
                          _subdirectory(generations, active) as current):
                        if (_read_generation(current, 'chain.pem') != chain.body
                                or _read_generation(current, 'key.pem', MAX_KEY) != key.body):
                            fail()
                    return {'phase': 'https-transport-configured', 'operationId': active,
                            'receiptSha256': digest(encoded(retained))}
                with (_subdirectory(root, 'operations', create=True) as operations,
                      _subdirectory(operations, operation, create=True) as directory):
                    for name, body in imported.items():
                        _new_file(directory.path / name, body, 0o600)
                    _new_file(directory.path / 'request.json', encoded(request), 0o600)
        return self.review(operation)

    def prepare_local(self, selection, copy_sha):
        """Stage the fixed localhost edge for independent Root approval."""
        source = _local_source(selection, copy_sha)
        operation = _local_operation(source)
        with (self._package() as (package, package_check), closing(publisher._Pins()) as pins, ExitStack() as resources):
            binding = _local_installation(pins, operation, source)
            request = _check_request({'schema': LOCAL_REQUEST, 'operationId': operation, **binding,
                                      'profile': _local_profile(), 'mode': 'local', 'previous': None,
                                      'provisioning': source}, operation)
            _make_protected_directory(STATE, private=True)
            with PrivateDirectory(STATE) as root:
                fcntl.flock(root.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                for name in ('writer-fence.json', '.writer-fence.json.pending', '.active.pending'):
                    _absence(root, name)
                active = _prior_link(root)
                package_check()
                pins.verify()
                root.verify()
                if active is not None:
                    earlier, review, facts, retained = _previous(root, binding['installationId'], active, None)
                    if (earlier['schema'] != LOCAL_REQUEST
                            or any(os.path.lexists(root.path / name) for name in
                                   (ATTACHMENT, '.' + ATTACHMENT + '.pending'))):
                        return {'phase': 'https-existing-configuration'}
                    edge_package, edge_check = package, package_check
                    if review['package'] != package['binding']:
                        edge_package, edge_check = resources.enter_context(
                            self._package(recovery_binding=review['package']))
                        _require_compatible_local_edge(edge_package, package)
                    self._prove_previous(root, earlier, edge_package, (active, earlier, facts))
                    edge_check()
                    package_check()
                    pins.verify()
                    root.verify()
                    return {'phase': 'https-transport-configured', 'operationId': active,
                            'receiptSha256': digest(encoded(retained))}
                with (_subdirectory(root, 'operations', create=True) as operations,
                      _subdirectory(operations, operation, create=True) as directory):
                    _new_file(directory.path / 'request.json', encoded(request), 0o600)
        return self.review(operation)

    def activate_local(self, selection, copy_sha):
        """Configure the fixed first localhost transport under verified installer custody."""
        source = _local_source(selection, copy_sha)
        operation = _local_operation(source)
        retained = None
        try:
            with (PrivateDirectory(STATE) as root, _subdirectory(root, 'operations') as operations,
                  _subdirectory(operations, operation) as directory):
                fcntl.flock(root.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                active = _prior_link(root)
                if active is None or active == operation and _read(root, 'writer-fence.json', optional=True) is not None:
                    retained = _read(directory, 'approval.json', optional=True)
        except FileNotFoundError:
            pass
        if retained is None:
            prepared = self.prepare_local(selection, copy_sha)
            if prepared['phase'] != 'https-awaits-approval':
                return prepared

        with self._scope(operation) as (root, directory, request, _, review, _, verify, _, _):
            if (request['schema'] != LOCAL_REQUEST or request['mode'] != 'local' or request['previous'] is not None
                    or request['profile'] != _local_profile() or request['provisioning'] != source
                    or _prior_link(root) not in (None, operation)):
                fail()
            reviewed = _read(directory, 'review.json')
            if reviewed != encoded(review):
                fail()
            review_sha = digest(reviewed)
            approval = _read(directory, 'approval.json', optional=True)
            if approval is None:
                approval = encoded({'schema': APPROVAL, 'operationId': operation, 'installationId': request['installationId'],
                                    'reviewSha256': review_sha,
                                    'approvalId': digest(encoded(['orbis.sentinel-default-local-approval.v1', review_sha]))})
                verify()
                _exact_component(directory, 'approval.json', approval)
            else:
                _approve(_canonical(approval), request, review_sha)
            verify()
        result = self.apply(operation, review_sha, digest(approval))
        if result['phase'] != 'https-transport-verified':
            fail()
        return {**result, 'phase': 'https-transport-configured'}

    def prepare_tailscale(self, inputs, selection, copy_sha):
        """Prepare a first HTTPS review for an independently enrolled recovery node."""
        if not hash_value(copy_sha) or not selection.is_absolute():
            fail()
        with (self._package() as (package, package_check), PrivateDirectory(inputs) as private,
              PrivateFile(private, 'provisioning.json', 4096) as source_file, closing(publisher._Pins()) as pins):
            config, node = _tailscale_input(_canonical(source_file.body))
            source = {'selectionDirectory': str(selection), 'hostCopySha256': copy_sha}

            def verify_preparation():
                package_check()
                private.verify()
                source_file.verify()
                pins.verify()

            _make_protected_directory(STATE, private=True)
            with PrivateDirectory(STATE) as root:
                fcntl.flock(root.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                for name in ('writer-fence.json', '.writer-fence.json.pending', '.active.pending'):
                    _absence(root, name)
                verify_preparation()
                active = _prior_link(root)
                if active is not None:
                    if any(os.path.lexists(root.path / name) for name in
                           (ATTACHMENT, '.' + ATTACHMENT + '.pending')):
                        return {'phase': 'https-existing-configuration'}
                    with (_subdirectory(root, 'operations') as operations,
                          _subdirectory(operations, active) as current):
                        prior = _check_request(_canonical(_read(current, 'request.json')), active)
                    if (prior['schema'] != TAILSCALE_REQUEST or prior['profile'] != config
                            or prior['tailscale'] != node):
                        return {'phase': 'https-existing-configuration'}
                    binding = _local_installation(pins, active, source)
                    earlier, review, facts, retained = _previous(root, binding['installationId'], active, None)
                    if earlier != prior or review['package'] != package['binding']:
                        fail()
                    self._prove_previous(root, earlier, package, (active, earlier, facts))
                    verify_preparation()
                    root.verify()
                    return {'phase': 'https-transport-configured', 'operationId': active,
                            'receiptSha256': digest(encoded(retained))}
                _attachment_clear(root)
                seed = digest(encoded([TAILSCALE_INPUT, config, node, source]))
                with _held_installation(pins, seed, source) as (installation, selected, product, observed):
                    names, ports = _tailscale_dashboard(selected, product, observed, config, node['relayPort'])
                request = {'schema': TAILSCALE_REQUEST, **installation, 'profile': config, 'mode': 'import',
                           'previous': None, 'dashboardHosts': names, 'dashboardHttpsPorts': ports,
                           'tailscale': node, 'nativeCertificate': True, 'boot': True}
                operation = digest(encoded([request, package['binding']]))
                request = _check_request({**request, 'operationId': operation}, operation)
                verify_preparation()
                root.verify()
                with (_subdirectory(root, 'operations', create=True) as operations,
                      _subdirectory(operations, operation, create=True) as directory):
                    _new_file(directory.path / 'request.json', encoded(request), 0o600)
            return self.review(operation, verify_preparation=verify_preparation)

    def inspect_local_predecessor(self):
        """Read bound localhost custody without preparing or authorizing a route."""
        return self._inspect_local_predecessor(probe=True)

    def inspect_local_startup_owner(self):
        """Read the original recovery owner from files, services and procfs."""
        return self._inspect_local_predecessor(probe=False)

    def inspect_local_startup_scope(self):
        """Return the verified owner and its exact host installation directory key."""
        with self._held_local_predecessor(probe=False) as (predecessor, plan, _):
            return predecessor, digest(os.fsencode(plan['scope']['root']))

    def _inspect_local_predecessor(self, *, probe):
        with self._held_local_predecessor(probe=probe) as (predecessor, _, _):
            return predecessor

    @contextmanager
    def hold_local_setup_pair(self):
        """Read the retained original pair identity for disjoint secondary key preparation."""
        from .recovery_backend_tls import held_prepared_pair

        with self._held_local_predecessor(probe=False) as (_, plan, intent):
            with held_prepared_pair(plan, intent, current=False) as pair:
                yield pair

    @contextmanager
    def _held_local_predecessor(self, *, probe):
        from .recovery_listener_install import _observe_root_listener

        publisher._root()
        with (PrivateDirectory(STATE) as root, closing(publisher._Pins()) as pins,
              ExitStack() as resources):
            journal = None
            journal_exists = os.path.lexists(root.path / LOCAL_RENEWAL)
            # The local renewal writer holds this journal before taking the state lock.
            if journal_exists:
                journal = resources.enter_context(_subdirectory(root, LOCAL_RENEWAL))
                fcntl.flock(journal.fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            fcntl.flock(root.fd, fcntl.LOCK_SH | fcntl.LOCK_NB)

            def verify_idle():
                for name in ('writer-fence.json', '.writer-fence.json.pending', '.active.pending',
                             '.' + ATTACHMENT + '.pending', '.' + RUNTIME_ADOPTION + '.pending'):
                    _absence(root, name)
                if (os.path.lexists(root.path / LOCAL_RENEWAL) != journal_exists
                        or _runtime_switch_pending(root)
                        or any(_renewal_pending(root, name) for name in
                               (LOCAL_RENEWAL, 'automatic-renewal', PRIVATE_RENEWAL, LAYOUT_MIGRATION))):
                    fail()
                if journal is not None:
                    journal.verify()
                root.verify()
                pins.verify()

            verify_idle()
            active = _prior_link(root)
            marker_raw = _read_fixed(pins, root.path / ATTACHMENT, 0o600)
            marker = _canonical(marker_raw)
            operation, installation = marker.get('operationId'), marker.get('installationId')
            if not all(hash_value(value) for value in (active, operation, installation)):
                fail()
            directory = root.path / ATTACHMENTS / operation
            packet = _canonical(_read_fixed(pins, directory / 'edge.json', 0o600))
            anchor = _canonical(_read_fixed(pins, directory / 'public.json', 0o600))
            if (packet.get('origin') != LOCAL_ORIGIN
                    or set(anchor) != {'generation', 'receiptSha256', 'profileSha256', 'certificateSha256'}
                    or not all(hash_value(value) for value in anchor.values())):
                fail()

            with (held_renewed_public_edge(anchor, installation, self.verify_package, ingress=LOCAL_INGRESS,
                                           require_attachment=active != anchor['generation']) as public,
                  _held_private_listener(public, anchor, marker_raw, packet) as (plan, intent, check_listener)):
                attachment = EdgeAttachment(packet, public, root, anchor=anchor)
                if (encoded(attachment.value()) != marker_raw or public.reference['generation'] != active
                        or public.request['profile'] != _local_profile() or not hash_value(public.facts['trustSha256'])):
                    fail()
                edge = attachment.observe(self.system)
                worker = _observe_root_listener(plan, intent, self.system)
                if probe:
                    # Compare the live, hostname-checked leaf without touching a session.
                    public.probe()
                check_listener()
                if (attachment.observe(self.system) != edge
                        or _observe_root_listener(plan, intent, self.system) != worker
                        or _prior_link(root) != active):
                    fail()
                verify_idle()
                predecessor = LocalRecoveryPredecessor(
                    installation_id=installation, attachment_sha256=digest(marker_raw),
                    setup_sha256=plan['markerSha256'], primary_pair_sha256=intent['pairSha256'],
                    anchor_generation=anchor['generation'], anchor_receipt_sha256=anchor['receiptSha256'],
                    active_generation=active, active_receipt_sha256=public.reference['receiptSha256'],
                    certificate_sha256=public.facts['certificateSha256'], ca_sha256=public.facts['trustSha256'],
                    listener_plan_sha256=digest(encoded(plan)), worker_receipt_sha256=plan['workerReceiptSha256'],
                    main_sha256=digest(encoded(plan['main'])), edge_observation_sha256=digest(encoded(edge)),
                    worker_observation_sha256=digest(encoded(worker)),
                )
                yield predecessor, plan, intent
                verify_idle()

    def renew_tailscale(self):
        """Advance the dedicated native certificate on its previously approved route."""
        return self._renew('automatic-renewal', self._stage_renewal, self._renewal_result)

    def renew_local(self):
        """Renew the approved localhost leaf with its original CA and recovery worker."""
        return self._renew(LOCAL_RENEWAL, self._stage_local_renewal, self._local_renewal_result)

    def adopt_runtime(self):
        """Move both recovery services to the new, already admitted package."""
        from .recovery_listener_install import _observe_root_listener, _observed_root_listener
        from .credential_floor import _version_order

        if not os.path.lexists(STATE/ATTACHMENT):
            return {'phase':'runtime-inactive'}
        with PrivateDirectory(STATE) as root, closing(publisher._Pins()) as pins:
            marker_raw = _read_fixed(pins,root.path/ATTACHMENT,0o600)
            marker = _canonical(marker_raw)
            if not hash_value(marker.get('operationId')):
                fail()
            directory = root.path/ATTACHMENTS/marker['operationId']
            packet = _canonical(_read_fixed(pins,directory/'edge.json',0o600))
            anchor = _canonical(_read_fixed(pins,directory/'public.json',0o600))
            ingress = loopback_ingress(packet['origin'])
            if ingress not in RENEWABLE_INGRESS.values():
                return {'phase':'runtime-inactive'}
            renewal = LOCAL_RENEWAL if ingress == LOCAL_INGRESS else 'automatic-renewal'
            with (self._package() as (package,package_check),
                  _subdirectory(root,renewal,create=True) as renewal_journal):
                fcntl.flock(renewal_journal.fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(root.fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
                for name in ('writer-fence.json','.writer-fence.json.pending','.active.pending','.'+ATTACHMENT+'.pending',
                             '.'+RUNTIME_ADOPTION+'.pending'):
                    _absence(root,name)
                if any(_renewal_pending(root,name) for name in (LOCAL_RENEWAL,'automatic-renewal',PRIVATE_RENEWAL)):
                    return {'phase':'runtime-renewal-pending'}
                active = _prior_link(root)
                if not hash_value(active):
                    fail()

                def authorize():
                    package_check()
                    pins.verify()
                    root.verify()
                    renewal_journal.verify()
                    if _prior_link(root) != active:
                        fail()

                with (held_renewed_public_edge(anchor,marker['installationId'],self.verify_package,ingress=ingress,
                                               require_attachment=active != anchor['generation'],runtime_switch=True) as public,
                      _held_private_listener(public,anchor,marker_raw,packet) as (plan,intent,verify)):
                    old = EdgeAttachment(packet,public,root,anchor=anchor)
                    if encoded(old.value()) != marker_raw:
                        fail()
                    previous = old.runtime
                    if previous is not None and previous.binding == package['binding']:
                        self._prove_attachment(old)
                        _observe_root_listener(plan,intent,self.system)
                        return {'phase':'runtime-current'}
                    if (previous is None and plan['launch'] == package['launcher']
                            and public.package['binding'] == package['binding']):
                        return {'phase':'runtime-current'}
                    if ('maintenanceTemplates' not in package or previous is not None
                            and _version_order(package['binding']['version']) <= _version_order(previous.binding['version'])):
                        return {'phase':'runtime-upgrade-required'}
                    # The installer archives the previous activation. Retain
                    # the verified current one before reviewing its runtime.
                    authorize()
                    verify()
                    _retain_runtime(root, package)
                    prior = previous.receipt if previous is not None else None
                    target = _runtime_candidate(pins,marker_raw,plan,public.package['binding'],package['binding'],
                                                previous=digest(prior) if prior is not None else None)
                    if target is None or target.launcher != package['launcher']:
                        return {'phase':'runtime-upgrade-required'}
                    adopted = EdgeAttachment(packet,public,root,anchor=anchor)
                    adopted.runtime = target

                    def held():
                        authorize()
                        verify()

                    with _begin_runtime_switch(root,previous,target,held) as journal:
                        result = self._apply_runtime_switch(journal,old,adopted,plan,intent,held)
                        staged = journal.path/'verified.json'
                    if result is None:
                        return {'phase':'runtime-rolled-back'}
                    worker,edge = result
                    held()

                def publish_check():
                    authorize()
                    with (held_renewed_public_edge(anchor,marker['installationId'],self.verify_package,ingress=ingress,
                                                   require_attachment=active != anchor['generation'],runtime_switch=True) as current,
                          _held_private_listener(current,anchor,marker_raw,packet) as (review,intention,check)):
                        attachment = EdgeAttachment(packet,current,root,anchor=anchor)
                        attachment.runtime = target
                        if (_observed_root_listener(review,intention,self.system,target) != worker
                                or self._prove_attachment(attachment) != edge):
                            fail()
                        check()

                _replace_layout_file(staged,root.path/RUNTIME_ADOPTION,0o600,target.receipt,prior,publish_check)
                with closing(publisher._Pins()) as installed:
                    selected = _adopted_runtime(root,installed)
                    if selected is None or selected.receipt != target.receipt:
                        fail()
                    installed.verify()
                return {'phase':'runtime-verified'}

    def _apply_runtime_switch(self,journal,old,adopted,plan,intent,authorize):
        from .recovery_listener_install import _observe_root_listener

        target = adopted.runtime
        recorded = _staged_member(journal,'candidate.json',target.receipt)
        if not recorded:
            self._prove_attachment(old)
            _observe_root_listener(plan,intent,self.system)
        authorize()
        _exact_component(journal,'candidate.json',target.receipt)
        if _read(journal,'restored.json',optional=True) is not None:
            if (not _staged_member(journal,'restored.json',target.receipt)
                    or not _staged_member(journal,'rollback.json',target.receipt)):
                fail()
            self._prove_attachment(old)
            _observe_root_listener(plan,intent,self.system)
            return None
        if not _staged_member(journal,'rollback.json',target.receipt):
            _set_runtime_overrides(old,target,authorize,restore=False)
            try:
                worker,edge = self._reload_recovery_runtime(adopted,plan,intent,authorize)
                if self._prove_attachment(adopted) != edge:
                    fail()
            except (OSError,ValueError,subprocess.SubprocessError) as error:
                authorize()
                if not isinstance(error,(ValueError,ssl.SSLCertVerificationError)):
                    if not _staged_member(journal,'retry.json',target.receipt):
                        _exact_component(journal,'retry.json',target.receipt)
                        raise
                _exact_component(journal,'rollback.json',target.receipt)
            else:
                authorize()
                _exact_component(journal,'verified.json',target.receipt)
                return worker,edge
        authorize()
        _exact_component(journal,'rollback.json',target.receipt)
        _set_runtime_overrides(old,target,authorize,restore=True)
        _,edge = self._reload_recovery_runtime(old,plan,intent,authorize)
        if self._prove_attachment(old) != edge:
            fail()
        authorize()
        _exact_component(journal,'restored.json',target.receipt)
        return None

    def _reload_recovery_runtime(self,attachment,plan,intent,authorize):
        from .recovery_listener_install import _approved_root_listener_profile, _observed_root_listener, floor

        def observe_listener():
            return _observed_root_listener(plan,intent,self.system,attachment.runtime)

        def observe_edge():
            return attachment.observe(self.system,ready=attachment._ready_worker(self.system,attachment))

        authorize()
        attachment.verify_files()
        self.system.verify_files(attachment.public.package,attachment.public.request)
        _command(SYSTEMCTL,'daemon-reload')
        profile = self.system.listener_profile()
        if profile['ActiveState'] == 'active':
            _approved_root_listener_profile(plan,intent,profile,attachment.runtime)
        elif (profile['ActiveState'] not in ('inactive','failed') or profile['LoadState'] != 'loaded'
              or profile['MainPID'] != '0' or profile['FragmentPath'] != str(floor.RECOVERY_UNIT)
              or profile['NeedDaemonReload'] != 'no'
              or profile['DropInPaths'] != (str(attachment.runtime.listener_path) if attachment.runtime else '')):
            fail()
        try:
            worker = observe_listener()
        except (OSError,ValueError):
            authorize()
            _command(SYSTEMCTL,'restart',floor.RECOVERY_UNIT.name)
            deadline = time.monotonic()+4
            while True:
                try:
                    worker = observe_listener()
                    break
                except (OSError,ValueError):
                    if time.monotonic() >= deadline:
                        raise TimeoutError('The approved recovery listener did not start.') from None
                    time.sleep(.05)

        self.system.loaded(attachment.public.package,attachment.public.request,socket_active=True,attachment=attachment)
        try:
            edge = observe_edge()
        except (OSError,ValueError):
            authorize()
            attachment.verify_files()
            _command(SYSTEMCTL,'restart',SERVICE)
            edge = observe_edge()
        authorize()
        if observe_listener() != worker:
            fail()
        return worker,edge

    def migrate_layout(self):
        """Move an enrolled edge to the bundled layout under its approved runtime."""
        from .recovery_listener_install import _observe_root_listener

        path = STATE/ATTACHMENT
        if not os.path.lexists(path) and not os.path.lexists(path.with_name('.'+path.name+'.pending')):
            return {'phase':'layout-inactive'}
        with PrivateDirectory(STATE) as root, closing(publisher._Pins()) as pins:
            marker_raw = _read_fixed(pins,path,0o600)
            marker = _canonical(marker_raw)
            if marker.get('schema') == BUNDLED_ATTACH_SCHEMA:
                return {'phase':'layout-current'}
            if marker.get('schema') not in (ATTACH_SCHEMA,SELECTED_ATTACH_SCHEMA) or not hash_value(marker.get('operationId')):
                fail()
            directory = root.path/ATTACHMENTS/marker['operationId']
            packet = _canonical(_read_fixed(pins,directory/'edge.json',0o600))
            anchor = _canonical(_read_fixed(pins,directory/'public.json',0o600))
            ingress = loopback_ingress(packet['origin'])
            if ingress not in RENEWABLE_INGRESS.values():
                return {'phase':'layout-inactive'}
            renewal = LOCAL_RENEWAL if ingress == LOCAL_INGRESS else 'automatic-renewal'
            with (self._package() as (package,package_check),
                  _subdirectory(root,renewal,create=True) as renewal_journal):
                # This is the same lock order as the automatic public writer.
                fcntl.flock(renewal_journal.fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(root.fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
                for name in ('writer-fence.json','.writer-fence.json.pending','.active.pending','.'+ATTACHMENT+'.pending'):
                    _absence(root,name)
                if (_runtime_switch_pending(root)
                        or any(_renewal_pending(root,name) for name in (LOCAL_RENEWAL,'automatic-renewal',PRIVATE_RENEWAL))):
                    return {'phase':'layout-renewal-pending'}
                active = _prior_link(root)
                if not hash_value(active):
                    fail()
                _,review,_,_ = _previous(root,marker['installationId'],active,None)
                retained_binding = review['package']
                needs_new_runtime = retained_binding != package['binding']
                if ('maintenanceTemplates' not in package
                        or needs_new_runtime and _retained_runtime(pins,retained_binding) is None):
                    return {'phase':'layout-runtime-upgrade-required'}
                with (_subdirectory(root,LAYOUT_MIGRATION,create=True) as journal,
                      held_renewed_public_edge(anchor,marker['installationId'],self.verify_package,ingress=ingress,
                                               require_attachment=active != anchor['generation']) as public,
                      _held_private_listener(public,anchor,marker_raw,packet) as (plan,intent,verify),
                      _subdirectory(root,'generations') as generations,
                      _subdirectory(generations,active) as generation):
                    if public.package['binding'] != retained_binding:
                        fail()
                    receiver = _observe_root_listener(plan,intent,self.system)

                    def authorize():
                        package_check()
                        pins.verify()
                        renewal_journal.verify()
                        journal.verify()
                        generation.verify()
                        verify()
                        if _observe_root_listener(plan,intent,self.system) != receiver:
                            fail()

                    receipt = _layout_receipt(root,marker_raw,packet,public.reference)
                    attachment = EdgeAttachment(packet,public,root,anchor=anchor)
                    if encoded(attachment.value()) != marker_raw:
                        fail()
                    selected = attachment.runtime
                    needs_adoption = ((needs_new_runtime or plan['launch'] != package['launcher'])
                                      if selected is None else selected.binding != package['binding'])
                    if needs_adoption:
                        self._prove_attachment(attachment)
                        authorize()
                        _retain_runtime(root,public.package)
                        authorize()
                        return {'phase':'layout-runtime-upgrade-required'}
                    if attachment.migration is not None:
                        observed = self._prove_attachment(attachment)
                        authorized = _read(journal,'candidate.json',optional=True)
                        if authorized is None:
                            _absence(journal,'.candidate.json.pending')
                            return {'phase':'layout-current'}
                        self._check_layout_candidate(authorized,receipt)
                        if attachment.migration != receipt:
                            fail()
                        staged = None
                        status = 'layout-verified'
                    else:
                        status,authorized,staged,attachment,observed = self._apply_layout_migration(
                            attachment,generation,journal,receipt,marker_raw,authorize)
                    authorize()
                    if _read_fixed(pins,attachment.dropin,0o644) != attachment.bytes():
                        fail()
                    # The held public view describes the old receipt's presence
                    # or absence. Close those pins before publishing the new one.
                    def publish_check():
                        package_check()
                        pins.verify()
                        renewal_journal.verify()
                        if _prior_link(root) != active or _observe_root_listener(plan,intent,self.system) != receiver:
                            fail()
                        fields = ('LoadState','ActiveState','MainPID','InvocationID','DropInPaths','NeedDaemonReload')
                        expected = {'LoadState':'loaded','ActiveState':'active','MainPID':str(observed['pid']),
                                    'InvocationID':observed['invocationId'],
                                    'DropInPaths':' '.join(map(str,attachment.dropin_paths)),
                                    'NeedDaemonReload':'no'}
                        if self.system.show(SERVICE,fields) != expected:
                            fail()
                        attachment.loaded_credentials(observed['pid'],attachment)

                with _subdirectory(root,LAYOUT_MIGRATION) as journal:
                    if staged is not None:
                        _replace_layout_file(staged,root.path/BACKEND_LAYOUT,0o600,encoded(receipt),None,publish_check)
                        with closing(publisher._Pins()) as installed:
                            if _migrated_layout(root,installed,marker_raw,packet) != receipt:
                                fail()
                            installed.verify()
                    publish_check()
                    if _read(journal,'candidate.json') != authorized:
                        fail()
                    os.unlink('candidate.json',dir_fd=journal.fd)
                    os.fsync(journal.fd)
                return {'phase':status}

    @staticmethod
    def _check_layout_candidate(body,receipt):
        value = _canonical(body)
        worker = value.get('edgeBefore')
        day = value.get('day')
        if (value != {'schema':LAYOUT_CANDIDATE,'receiptSha256':digest(encoded(receipt)),'edgeBefore':worker,'day':day}
                or type(day) is not int or not 0 < day <= int(time.time() // SECONDS_PER_DAY)
                or type(worker) is not list or len(worker) != 3 or type(worker[0]) is not int or worker[0] <= 1
                or type(worker[1]) is not str or not re.fullmatch(r'[a-f0-9]{32}',worker[1])
                or type(worker[2]) is not int or worker[2] <= 0):
            fail()
        return worker

    def _apply_layout_migration(self,old,generation,journal,receipt,marker_raw,authorize):
        saved = _read(journal,'candidate.json',optional=True)
        staged = _read(journal,'.candidate.json.pending',optional=True)
        if saved is not None and staged is not None:
            fail()
        candidate = saved if saved is not None else staged
        if candidate is None:
            before = self._prove_attachment(old)
            candidate = encoded({'schema':LAYOUT_CANDIDATE,'receiptSha256':digest(encoded(receipt)),
                                 'edgeBefore':[before['pid'],before['invocationId'],before['startTicks']],
                                 'day':int(time.time() // SECONDS_PER_DAY)})
        prior = self._check_layout_candidate(candidate,receipt)
        authorize()
        _exact_component(journal,'candidate.json',candidate)
        target = EdgeAttachment(old.packet,old.public,old.root,anchor=old.anchor,effective=old.packet)
        target.layout = BUNDLED_ATTACH_SCHEMA
        target.selected_generation = generation.path
        with (_subdirectory(journal,'operations',create=True) as operations,
              _subdirectory(operations,digest(candidate),create=True) as operation):
            _prepare_selected_backend(generation,BUNDLED_ATTACH_SCHEMA,target.credential(),authorize)
            rollback = _read(operation,'rollback.json',optional=True)
            if rollback is None:
                rollback = _read(operation,'.rollback.json.pending',optional=True)
            ready = operation.path/'verified.json'
            if rollback is None:
                # A foreign unit or drop-in must fail before a systemd action.
                self.system.verify_files(old.public.package,old.public.request)
                if old._reload_state(self.system)['DropInPaths'] != ' '.join(map(str,old.dropin_paths)):
                    fail()
                _migration_dropin(target,old.bytes(),authorize)
                try:
                    self._reload_layout(target,authorize)
                    target.activate(self.system,prior,authorize)
                    verified = self._prove_attachment(target)
                except (OSError,ValueError,subprocess.SubprocessError) as error:
                    # The first missing systemd reply may have succeeded.
                    # Retry the precise target before choosing rollback.
                    authorize()
                    if not isinstance(error,(ValueError,ssl.SSLCertVerificationError)):
                        retry = _read(operation,'retry.json',optional=True)
                        if retry is None:
                            _exact_component(operation,'retry.json',candidate)
                            raise
                        if retry != candidate:
                            fail()
                    _exact_component(operation,'rollback.json',candidate)
                    rollback = candidate
                else:
                    authorize()
                    _exact_component(operation,'verified.json',encoded(receipt))
                    return 'layout-verified',candidate,ready,target,verified
            if rollback != candidate:
                fail()
            with closing(publisher._Pins()) as evidence:
                for path in (ready,ready.with_name('.verified.json.pending')):
                    if _read_fixed(evidence,path,0o600,optional=True) not in (None,encoded(receipt)):
                        fail()
                evidence.verify()
            authorize()
            _exact_component(operation,'rollback.json',candidate)
            _migration_dropin(old,target.bytes(),authorize)
            self._reload_layout(old,authorize)
            state = self.system.loaded(old.public.package,old.public.request,socket_active=True,attachment=old)
            if state['ActiveState'] != 'active':
                old.activate(self.system,prior,authorize)
            else:
                old._ready_worker(self.system,old)
            restored = self._prove_attachment(old)
            authorize()
            _exact_component(journal,'restored.json',_restored_layout_receipt(marker_raw))
            return 'layout-rolled-back',candidate,None,old,restored

    def _reload_layout(self,attachment,authorize):
        authorize()
        attachment.verify_files()
        self.system.verify_files(attachment.public.package,attachment.public.request)
        if attachment._reload_state(self.system)['DropInPaths'] != ' '.join(map(str,attachment.dropin_paths)):
            fail()
        _command(SYSTEMCTL,'daemon-reload')

    def schedule_maintenance(self):
        """Enable maintenance only after the retained edge proves the published recovery owner."""
        from .recovery_tailscale_boot import RelayBoot
        from .recovery_secondary_maintenance import schedule_owner

        marker_path = STATE/ATTACHMENT
        if not os.path.lexists(marker_path):
            return {'phase':'maintenance-inactive'}
        with PrivateDirectory(STATE) as root, closing(publisher._Pins()) as pins, ExitStack() as resources:
            if _renewal_pending(root,LAYOUT_MIGRATION) or _runtime_switch_pending(root):
                return {'phase':'maintenance-renewal-pending'}
            scope = _maintenance_route(root,pins)
            if scope is None:
                return {'phase':'maintenance-inactive'}
            marker,route,local_pending,tailnet_pending,_ = scope
            if local_pending or tailnet_pending or _renewal_pending(root,PRIVATE_RENEWAL):
                return {'phase':'maintenance-renewal-pending'}
            directory = root.path/ATTACHMENTS/marker['operationId']
            reference = _canonical(_read_fixed(pins,directory/'public.json',0o600))
            packet = _canonical(_read_fixed(pins,directory/'edge.json',0o600))
            changed = _prior_link(root) != reference['generation']
            with held_renewed_public_edge(reference,marker['installationId'],self.verify_package,
                                          ingress=RENEWABLE_INGRESS[route],require_attachment=changed) as public:
                package,check_package = public.package,public.verify
                selected = public.runtime
                if selected is not None:
                    package,check_package = resources.enter_context(self._package(recovery_binding=selected.binding))
                    if package['binding'] != selected.binding or package['launcher'] != selected.launcher:
                        fail()
                if 'maintenanceTemplates' not in package:
                    return {'phase':'maintenance-incompatible'}
                attachment = EdgeAttachment(packet,public,root,anchor=reference)
                if attachment.value() != marker:
                    fail()
                observed = self._prove_attachment(attachment)

                def verify():
                    check_package()
                    pins.verify()
                    if attachment.observe(self.system) != observed:
                        fail()
                    attachment.verify_files()

                scheduler = RelayBoot(directory=UNIT_ROOT,state=STATE)
                if selected is None:
                    schedule_owner(package, verify)
                    scheduler.schedule_maintenance(package,verify)
                else:
                    predecessor = self._timer_predecessor(root,pins,resources,package,public,scheduler,maintenance=True)
                    schedule_owner(package, verify, predecessor=predecessor)
                    scheduler.schedule_maintenance(package,verify,predecessor=predecessor)
                    if route == TAILSCALE_REQUEST and public.request.get('nativeCertificate') and public.request.get('boot'):
                        predecessor = self._timer_predecessor(root,pins,resources,package,public,scheduler,maintenance=False)
                        scheduler.schedule_renewal(package,verify,predecessor=predecessor)
                return {'phase':'maintenance-scheduled'}

    def _timer_predecessor(self,root,pins,resources,package,public,scheduler,*,maintenance):
        """Find the approved earlier package that supplied the installed timer service."""
        kind = 'maintenanceTemplates' if maintenance else 'renewalTemplates'
        name = relay_units.MAINTENANCE_SERVICE if maintenance else relay_units.RENEWAL_SERVICE
        template = package.get(kind,{}).get(name)
        if template is None:
            return public.package
        with closing(publisher._Pins()) as observed:
            current = _read_fixed(observed,UNIT_ROOT/name,0o644,optional=True)
            observed.verify()
        record = _canonical(public.runtime.receipt)
        while current is not None and 'previousRuntimeSha256' in record:
            record = _read_runtime_predecessor(root,pins,record)
            binding = record['successor']
            launcher = str(publisher.ROOT/'releases'/binding['version']/'bin/orbis-sentinel')
            body,_ = scheduler._timer_service({'launcher':launcher},template,maintenance)
            if current == body:
                previous,verify = resources.enter_context(self._package(recovery_binding=binding))
                verify()
                return previous
        return public.package

    def maintain_certificates(self):
        """Resume the current local/public or private renewal before starting the next one."""
        if not os.path.lexists(STATE/ATTACHMENT):
            return {'phase':'maintenance-inactive'}
        with PrivateDirectory(STATE) as root, closing(publisher._Pins()) as pins:
            if _renewal_pending(root,LAYOUT_MIGRATION) or _runtime_switch_pending(root):
                return {'phase':'maintenance-renewal-pending'}
            scope = _maintenance_route(root,pins)
            pins.verify()
        if scope is None:
            return {'phase':'maintenance-inactive'}
        _,route,local_pending,tailnet_pending,layout = scope
        # The existing dedicated provider timer owns Tailscale public issuance.
        if tailnet_pending:
            return {'phase':'maintenance-renewal-pending'}
        result = {'phase':'maintenance-complete','private':None,'localHttps':None}
        if local_pending:
            result['localHttps'] = self.renew_local()
            if result['localHttps']['phase'].startswith('https-rotation-rolled-back'):
                return {**result,'phase':'maintenance-rolled-back'}
        if layout == BUNDLED_ATTACH_SCHEMA:
            result['private'] = self.renew_private()
            if result['private']['phase'] == 'private-renewal-rolled-back':
                return {**result,'phase':'maintenance-rolled-back'}
        if route == LOCAL_REQUEST and not local_pending:
            result['localHttps'] = self.renew_local()
            if result['localHttps']['phase'].startswith('https-rotation-rolled-back'):
                return {**result,'phase':'maintenance-rolled-back'}
        if route == LOCAL_REQUEST:
            from .recovery_secondary_admission import STORE
            if os.path.lexists(STORE / 'active'):
                from .recovery_secondary_maintenance import request_maintenance
                with self._package() as (package, verify):
                    if request_maintenance(package, verify):
                        result['secondaryPublic'] = 'requested'
        return result

    def renew_private(self):
        """Rotate the bundled internal TLS pair while preserving the published worker."""
        marker = STATE/ATTACHMENT
        if not os.path.lexists(marker) and not os.path.lexists(marker.with_name('.'+marker.name+'.pending')):
            return {'phase':'private-renewal-inactive'}
        with PrivateDirectory(STATE) as root, closing(publisher._Pins()) as pins:
            fcntl.flock(root.fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
            if _renewal_pending(root,LAYOUT_MIGRATION) or _runtime_switch_pending(root):
                fail()
            for name in ('writer-fence.json','.writer-fence.json.pending','.active.pending','.'+ATTACHMENT+'.pending'):
                _absence(root,name)
            marker_raw = _read_fixed(pins,marker,0o600)
            owner = _canonical(marker_raw)
            if _renewal_layout(root,pins,marker_raw) != BUNDLED_ATTACH_SCHEMA:
                return {'phase':'private-renewal-inactive'}
            if not hash_value(owner.get('operationId')):
                fail()
            directory = root.path/ATTACHMENTS/owner['operationId']
            original = _canonical(_read_fixed(pins,directory/'edge.json',0o600))
            reference = _canonical(_read_fixed(pins,directory/'public.json',0o600))
            ingress = loopback_ingress(original['origin'])
            if ingress not in RENEWABLE_INGRESS.values():
                fail()
            with (held_renewed_public_edge(reference,owner['installationId'],self.verify_package,ingress=ingress,
                                          require_attachment=_prior_link(root) != reference['generation'],
                                          private_transition=True) as public,
                  _held_private_listener(public,reference,marker_raw,original) as (plan,intent,verify),
                  _subdirectory(root,PRIVATE_RENEWAL,create=True) as private):
                def guard():
                    self.verify_package()
                    pins.verify()
                    private.verify()
                    verify()
                return self._renew_private(root,private,public,reference,marker_raw,original,plan,intent,guard)

    def _renew_private(self, root, private, public, reference, marker_raw, original, plan, intent, guard):
        from . import recovery_backend_tls as backend
        from .recovery_listener_install import _observe_root_listener

        operation = public.request['operationId']
        common = {'schema':PRIVATE_TRANSACTION,'attachmentSha256':digest(marker_raw),'publicGeneration':operation}
        active_body = _read(private,'candidate.json',optional=True)
        pending = _read(private,'.candidate.json.pending',optional=True)
        if active_body is not None and pending is not None:
            fail()
        candidate = active_body if active_body is not None else pending
        with closing(publisher._Pins()) as pins:
            migration = _migrated_layout(root,pins,marker_raw,original)
            active, current = _private_commit(root,pins,marker_raw,original,allow_pending=True,migration=migration)
            if candidate is None:
                expiry = current['notAfterSec']
                if expiry - time.time() > RENEWAL_WINDOW_SECONDS:
                    return {'phase':'private-renewal-not-due','leafExpiresAtSec':expiry}
                candidate = encoded({**common,'previous':active,'day':int(time.time() // SECONDS_PER_DAY)})
            reviewed = _canonical(candidate)
            previous_id,day = reviewed.get('previous'),reviewed.get('day')
            if (reviewed != {**common,'previous':previous_id,'day':day}
                    or type(day) is not int or not 0 < day <= int(time.time() // SECONDS_PER_DAY)):
                fail()
            previous = _retained_private_packet(pins,private.path,previous_id,marker_raw,original)
            pins.verify()
        prior = None if previous == original else backend.GenerationReceipt(previous['generationId'],previous['materialSha256'])
        current_receipt = prior if prior is not None else backend.GenerationReceipt(original['pairId'],original['pairSha256'])
        guard()
        _exact_component(private,'candidate.json',candidate)
        stamp = digest(candidate)
        with (_subdirectory(private,'operations',create=True) as operations,
              _subdirectory(operations,stamp,create=True) as journal,
              _subdirectory(root,'generations') as generations,
              _subdirectory(generations,operation) as generation):
            saved = _read(journal,'pair.json',optional=True)
            if saved is None:
                staged = _read(journal,'.pair.json.pending',optional=True)
                saved = staged
            receipt = backend.prepare_successor(plan,intent,prior,day,guard,
                expected_sha=None if saved is None else _canonical(saved).get('materialSha256'))
            _exact_component(journal,'pair.json',encoded({'generationId':receipt.generation,
                                                        'materialSha256':receipt.material_sha256}))
            with backend.held_successor_pair(plan,intent,receipt) as successor:
                packet = successor.envelope(original['profileSha256'],original['publicLeafSha256'])
                committed = encoded({'schema':PRIVATE_BACKEND,'attachmentSha256':digest(marker_raw),
                                     'packet':packet,'previous':previous_id,'transactionSha256':stamp})
                if active not in (previous_id,digest(committed)):
                    fail()
                old = EdgeAttachment(original,public,root,anchor=reference,effective=previous)
                new = EdgeAttachment(original,public,root,anchor=reference,effective=packet)
                if encoded(old.value()) != marker_raw:
                    fail()
                receiver = _observe_root_listener(plan,intent,self.system)

                def owned():
                    guard()
                    successor.verify()
                    if _observe_root_listener(plan,intent,self.system) != receiver:
                        fail()

                result = self._switch_private(private,journal,generation,plan,intent,(current_receipt,receipt),
                                              old,new,previous_id,committed,owned)
        guard()
        if _read(private,'candidate.json') != candidate:
            fail()
        os.unlink('candidate.json',dir_fd=private.fd)
        os.fsync(private.fd)
        return result

    def _switch_private(self, private, journal, generation, plan, intent, peers, old, new, previous_id, record, guard):
        from .recovery_backend_tls import publish_listener_selection
        from .recovery_https_edge import PendingBackendTLS

        current,successor = peers
        previous,overlap,committed = (current,None),(current,successor),(successor,None)
        before,after = digest(old.credential()),digest(new.credential())
        selector = {'name':BACKEND_SELECTOR,'directory':BACKEND_BUNDLES}
        selected = _prior_link(generation,**selector)
        if selected not in (before,after):
            fail()
        if _stage_backend_bundle(generation,new.credential(),guard) != after:
            fail()
        verified = _read(journal,'verified.json',optional=True)
        rollback = _read(journal,'rollback.json',optional=True)
        snapshot = _read(journal,'edge-before.json',optional=True)
        if snapshot is None:
            if selected != before:
                fail()
            observed = self._prove_attachment(old)
            snapshot = encoded({name:observed[name] for name in ('pid','invocationId','startTicks')})
            _exact_component(journal,'edge-before.json',snapshot)
        worker = _canonical(snapshot)
        if (set(worker) != {'pid','invocationId','startTicks'} or type(worker['pid']) is not int or worker['pid'] <= 1
                or type(worker['startTicks']) is not int or worker['startTicks'] <= 0
                or type(worker['invocationId']) is not str or not re.fullmatch(r'[a-f0-9]{32}',worker['invocationId'])):
            fail()
        prior = [worker['pid'],worker['invocationId'],worker['startTicks']]
        if verified is None and rollback is None:
            publish_listener_selection(plan,intent,previous,overlap,guard)
            attempted = _read(journal,'switch.json',optional=True)
            if attempted is not None and attempted != record:
                fail()
            _exact_component(journal,'switch.json',record)
            try:
                if selected == before:
                    # Verify the successor through the existing private socket
                    # before PID 1 is allowed to read the new edge bundle.
                    with closing(publisher._Pins()) as pins:
                        directory = _bundle_path(generation.path,after)
                        files = [directory/name for name in BACKEND_FILES]
                        values = [_read_fixed(pins,path,0o600,maximum=MAX_KEY) for path in files]
                        credentials = [(pins.files[path][0],value) for path,value in zip(files,values)]
                        chain = _read_fixed(pins,generation.path/'chain.pem',0o600,maximum=MAX_CHAIN)
                        profile_body = encoded(new.public.request['profile'])
                        peer = PendingBackendTLS(_canonical(values[0]),credentials,new.public.request['profile'],
                                                 profile_body,chain,pins.verify)
                        with socket.create_connection((LOCAL_BIND,plan['listenPort']),timeout=4) as raw, peer.authenticate(raw):
                            peer.verify()
                    guard()
                    _select(generation,after,before,**selector)
                elif os.path.lexists(generation.path/('.'+BACKEND_SELECTOR+'.pending')):
                    fail()
                new.activate(self.system,prior,guard)
                self._prove_attachment(new)
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                if attempted is None and not isinstance(error,(ValueError,ssl.SSLCertVerificationError)):
                    raise
                guard()
                _exact_component(journal,'rollback.json',record)
                rollback = record
            else:
                guard()
                _exact_component(journal,'verified.json',record)
                verified = record
        if rollback is not None:
            if rollback != record or verified is not None or _prior_link(private) != previous_id:
                fail()
            selected = _prior_link(generation,**selector)
            if selected == after:
                guard()
                _select(generation,before,after,**selector)
            elif selected != before:
                fail()
            else:
                guard()
                _discard_pending_selection(generation,after,before,**selector)
            try:
                self._prove_attachment(old)
            except (OSError,ValueError,subprocess.SubprocessError):
                guard()
                self.system.loaded(old.public.package,old.public.request,socket_active=True,attachment=old)
                _command(SYSTEMCTL,'restart',SERVICE)
                old._ready_worker(self.system,old)
                self._prove_attachment(old)
            publish_listener_selection(plan,intent,overlap,previous,guard)
            _exact_component(journal,'rolled-back.json',record)
            with closing(publisher._Pins()) as pins:
                marker = encoded(old.value())
                if not _restored_private_edge(old.root,pins,marker,migration=old.migration):
                    _exact_component(private,'rollback-verified.json',encoded({
                        'attachmentSha256':digest(marker),'transactionSha256':journal.path.name}))
                pins.verify()
            return {'phase':'private-renewal-rolled-back'}
        if verified != record or _prior_link(generation,**selector) != after:
            fail()
        self._prove_attachment(new)
        publish_listener_selection(plan,intent,overlap,committed,guard)
        identifier = digest(record)
        with (_subdirectory(private,'generations',create=True) as generations,
              _subdirectory(generations,identifier,create=True) as receipt):
            _exact_component(receipt,'commit.json',record)
        active = _prior_link(private)
        if active == previous_id:
            guard()
            _select(private,identifier,previous_id)
        elif active != identifier or os.path.lexists(private.path/'.active.pending'):
            fail()
        _exact_component(private,'selected-required.json',encoded({'attachmentSha256':digest(encoded(old.value()))}))
        guard()
        return {'phase':'private-renewal-verified','generationId':successor.generation}

    def _renew(self, journal_name, stage, apply):
        marker = STATE / ATTACHMENT
        if not os.path.lexists(marker) and not os.path.lexists(marker.with_name('.'+marker.name+'.pending')):
            return {'phase': 'https-renewal-inactive'}
        with (PrivateDirectory(STATE) as root, _subdirectory(root,journal_name,create=True) as journal,
              closing(publisher._Pins()) as pins, ExitStack() as resources):
            fcntl.flock(journal.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if _renewal_pending(root,LAYOUT_MIGRATION) or _runtime_switch_pending(root):
                fail()
            adopted = _adopted_runtime(root,pins)
            package, verify_package = resources.enter_context(
                self._package(recovery_binding=adopted.public_package) if adopted is not None else self._package())

            def package_check():
                verify_package()
                pins.verify()

            package_check()
            current = _read(journal, 'candidate.json', optional=True)
            staged = _read(journal, '.candidate.json.pending', optional=True)
            if current is not None and staged is not None:
                fail()
            if current is None and staged is None:
                candidate = stage(root, package, package_check)
                if 'phase' in candidate:
                    return candidate
                current = encoded(candidate)
            else:
                current = current if current is not None else staged
            journal.verify()
            _exact_component(journal, 'candidate.json', current)
            candidate = _canonical(current)
            result = apply(root, package, package_check, candidate)
            journal.verify()
            if _read(journal, 'candidate.json') != current:
                fail()
            os.unlink('candidate.json', dir_fd=journal.fd)
            os.fsync(journal.fd)
            return result

    def _stage_local_renewal(self, root, package, package_check):
        with (closing(publisher._Pins()) as pins, _subdirectory(root, 'operations') as operations):
            fcntl.flock(root.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                for name in ('writer-fence.json', '.writer-fence.json.pending', '.active.pending', '.' + ATTACHMENT + '.pending'):
                    _absence(root, name)
                active = _prior_link(root)
                if active is None:
                    fail()
                with _subdirectory(operations, active) as current:
                    request = _check_request(_canonical(_read(current, 'request.json')), active)
                attachment = _read_fixed(pins, root.path / ATTACHMENT, 0o600)
                if request['schema'] != LOCAL_REQUEST or _renewal_layout(root,pins,attachment) not in RENEWABLE_ATTACHMENTS:
                    return {'phase': 'https-renewal-inactive'}
                _, review, facts, receipt = _previous(root, request['installationId'], active, None)
                if review['package'] != package['binding']:
                    fail()
                now = time.time()
                expires = facts['leafExpiresAtSec']
                if expires - now > RENEWAL_WINDOW_SECONDS:
                    return {'phase': 'https-renewal-not-due', 'leafExpiresAtSec': expires}
                previous = {'generation': active, 'receiptSha256': digest(encoded(receipt))}
                day = int(now // SECONDS_PER_DAY)
                operation = _local_operation(request['provisioning'], previous, day)
                successor = _check_request({**request, 'operationId': operation, 'previous': previous, 'renewalDay': day}, operation)
                if _attachment_source(root, successor, package, pins) is None:
                    fail()
                package_check()
                root.verify()
                pins.verify()
                with _subdirectory(operations, operation, create=True) as directory:
                    _exact_component(directory, 'request.json', encoded(successor))
                return successor
            finally:
                fcntl.flock(root.fd, fcntl.LOCK_UN)

    def _local_renewal_result(self, root, package, package_check, candidate):
        operation = candidate.get('operationId')
        if not hash_value(operation):
            fail()
        request = _check_request(candidate, operation)
        if request['schema'] != LOCAL_REQUEST or 'renewalDay' not in request:
            fail()
        with (_subdirectory(root, 'operations') as operations, _subdirectory(operations, operation) as directory,
              closing(publisher._Pins()) as pins):
            body = _read_fixed(pins, directory.path / 'request.json', 0o600)
            if body != encoded(request):
                fail()
            source = _attachment_source(root, request, package, pins)
            if source is None:
                fail()
            pins.verify()
            return self._apply_renewal_review(directory, request, package, source[0], digest(body),
                                              digest(encoded(candidate)), package_check)

    def _stage_renewal(self, root, package, package_check):
        from .recovery_tailscale import request_recovery_certificate, split_certificate_pair

        with (closing(publisher._Pins()) as pins, _subdirectory(root, 'operations') as operations):
            fcntl.flock(root.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                for name in ('writer-fence.json', '.writer-fence.json.pending', '.active.pending', '.'+ATTACHMENT+'.pending'):
                    _absence(root, name)
                active = _prior_link(root)
                if active is None:
                    fail()
                with _subdirectory(operations, active) as current:
                    request = _check_request(_canonical(_read(current, 'request.json')), active)
                attachment = _read_fixed(pins, root.path / ATTACHMENT, 0o600)
                if (request['schema'] != TAILSCALE_REQUEST or not request.get('nativeCertificate')
                        or not request.get('boot') or _renewal_layout(root,pins,attachment) not in RENEWABLE_ATTACHMENTS):
                    return {'phase': 'https-renewal-inactive'}
                _, review, facts, receipt = _previous(root, request['installationId'], active, None)
                if review['package'] != package['binding']:
                    fail()
                expires = facts['leafExpiresAtSec']
                now = time.time()
                if expires - now > RENEWAL_WINDOW_SECONDS:
                    return {'phase': 'https-renewal-not-due', 'leafExpiresAtSec': expires}
                previous = {'generation': active, 'receiptSha256': digest(encoded(receipt))}
                pair = request_recovery_certificate(request['tailscale'], request['profile'])
                chain, key = split_certificate_pair(pair)
                certificate = _certificate_sha(chain)
                # Preserve the prior attempt and bound restarts to one per
                # approved predecessor, provider leaf and UTC day.
                attempt_day = int(now // SECONDS_PER_DAY)
                operation = _automatic_operation(previous, certificate, attempt_day)
                successor = _check_request({**request, 'operationId': operation, 'previous': previous}, operation)
                source = _attachment_source(root, successor, package, pins)
                if source is None:
                    fail()
                with tempfile.TemporaryDirectory(prefix='.automatic-tls-', dir=root.path) as temporary:
                    with PrivateDirectory(Path(temporary)) as material:
                        _exact_component(material, 'chain.pem', chain)
                        _exact_component(material, 'key.pem', key)
                        validated = _validate_pair(material, urlsplit(request['profile']['origin']).hostname,
                                                   'import', chain, None)
                if validated['leafExpiresAtSec'] <= expires:
                    return {'phase': 'https-renewal-waiting-for-provider', 'leafExpiresAtSec': expires}
                package_check()
                root.verify()
                pins.verify()
                with _subdirectory(operations, operation, create=True) as directory:
                    _exact_component(directory, 'request.json', encoded(successor))
                    _exact_component(directory, NATIVE_CERTIFICATE_PAIR, pair)
                return {'schema': DAILY_AUTOMATIC_RENEWAL, 'operationId': operation, 'certificateSha256': certificate,
                        'requestSha256': digest(encoded(successor)), 'previous': previous, 'attemptDay': attempt_day}
            finally:
                fcntl.flock(root.fd, fcntl.LOCK_UN)

    def _renewal_result(self, root, package, package_check, candidate):
        from .recovery_tailscale import split_certificate_pair

        operation, previous, certificate = _checked_renewal_candidate(candidate)
        with (_subdirectory(root, 'operations') as operations, _subdirectory(operations, operation) as directory):
            raw = _read(directory, 'request.json')
            request = _check_request(_canonical(raw), operation)
            chain, _ = split_certificate_pair(_read(directory, NATIVE_CERTIFICATE_PAIR))
            if (digest(raw) != candidate['requestSha256'] or request['previous'] != previous
                    or _certificate_sha(chain) != certificate or request['schema'] != TAILSCALE_REQUEST
                    or not request.get('nativeCertificate') or not request.get('boot') or previous is None):
                fail()
            with closing(publisher._Pins()) as pins:
                source = _attachment_source(root, request, package, pins)
                if source is None:
                    fail()
                pins.verify()
            return self._apply_renewal_review(directory, request, package, source[0], digest(raw),
                                              digest(encoded(candidate)), package_check)

    def _apply_renewal_review(self, directory, request, package, attachment, request_sha, approval_id, package_check):
        operation = request['operationId']
        if _read(directory, 'review.json', optional=True) is None:
            self.review(operation)
        reviewed = _read(directory, 'review.json')
        review = _canonical(reviewed)
        if (review.get('requestSha256') != request_sha or review.get('attachedRenewal') != attachment
                or review.get('package') != package['binding']):
            fail()
        approval = encoded({'schema': APPROVAL, 'operationId': operation, 'installationId': request['installationId'],
                            'reviewSha256': digest(reviewed), 'approvalId': approval_id})
        package_check()
        directory.verify()
        _exact_component(directory, 'approval.json', approval)
        return self.apply(operation, digest(reviewed), digest(approval))

    @contextmanager
    def _scope(self, operation, *, check_local_custody=True, prepare_certificate=False, verify_preparation=None):
        if not hash_value(operation):
            fail()
        with (PrivateDirectory(STATE) as root, _subdirectory(root,'operations') as operations,
              _subdirectory(operations,operation) as directory, closing(publisher._Pins()) as pins,
              ExitStack() as resources):
            fcntl.flock(root.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if _renewal_pending(root,LAYOUT_MIGRATION) or _runtime_switch_pending(root):
                fail()
            body = _read_fixed(pins, directory.path / 'request.json', 0o600)
            request = _check_request(_canonical(body), operation)
            retained = request['schema'] in RENEWABLE_INGRESS and (request['previous'] is not None or not check_local_custody)
            adopted = _adopted_runtime(root,pins) if retained else None
            recovery_binding = adopted.public_package if adopted is not None else None
            if not check_local_custody and recovery_binding is None:
                # A read-only trust export can use the approval's exact retained package after a collector upgrade.
                recovery_binding = _canonical(_read_fixed(pins, directory.path / 'review.json', 0o600))['package']
                if type(recovery_binding) is not dict:
                    fail()
            package,package_check = resources.enter_context(self._package(recovery_binding=recovery_binding))
            installation = _InstallationDirectory(Path(request['root']))
            try:
                bound = {key: request[key] for key in ('root', 'context', 'daemon')}
                if digest(encoded({**bound, 'rootIdentity': installation.identity})) != request['installationId']:
                    fail()

                def verify():
                    if verify_preparation is not None:
                        verify_preparation()
                    package_check()
                    root.verify()
                    directory.verify()
                    installation.verify()
                    pins.verify()

                attached = _attachment_source(root, request, package, pins) if check_local_custody else None
                imported = {}
                if request['mode'] == 'import' and not request.get('nativeCertificate'):
                    for name, limit in (('import-chain.pem', MAX_CHAIN), ('import-key.pem', MAX_KEY)):
                        imported[name] = _read_fixed(pins, directory.path / name, 0o600, maximum=limit)
                relay_plan = None
                if request['schema'] == ONLINE_REQUEST:
                    source = request['provisioning']
                    config = request['profile']
                    if _online_operation(config, source, imported) != operation:
                        fail()
                    plan, _, copied = publisher._selected_copy(
                        pins, operation, Path(source['selectionDirectory']), source['hostCopySha256'])
                    if (copied['installationRoot'] != list(installation.identity)
                            or (plan['root'], plan['context']) != (request['root'], request['context'])):
                        fail()
                    _require_recovery_dns(config)
                    facts = _online_site(plan, copied, source['dashboardHost'], config)
                    if facts != (request['daemon'], request['dashboardHosts'], request['dashboardHttpsPorts']):
                        fail()
                elif request['schema'] == TAILSCALE_REQUEST:
                    from .recovery_tailscale import verify_transport_binding
                    if attached is None or prepare_certificate or _read(directory, 'intent.json', optional=True) is None:
                        verify_transport_binding(request['tailscale'], request['profile'])
                    relay_plan = encoded(relay_units.plan(package.get('relayTemplates'), package['launcher'],
                                                          request['tailscale']['relayPort'],
                                                          boot=request.get('boot', False)))
                    if request.get('nativeCertificate'):
                        imported = self._native_imports(root, directory, request, package, pins,
                                                        verify, prepare=prepare_certificate)
                elif request['schema'] == LOCAL_REQUEST and check_local_custody:
                    if 'renewalDay' in request:
                        if (attached is None or
                                _read_fixed(pins, root.path / LOCAL_RENEWAL / 'candidate.json', 0o600) != body):
                            fail()
                    else:
                        selected = _local_installation(pins, operation, request['provisioning'])
                        if any(request[key] != item for key, item in selected.items()):
                            fail()
                review = {'schema': REVIEW, 'operationId': operation, 'installationId': request['installationId'],
                          'requestSha256': digest(body), 'package': package['binding'],
                          'imports': {name: digest(data) for name, data in imported.items()}}
                if relay_plan is not None:
                    review['tailscaleRelayUnitsSha256'] = digest(relay_plan)
                if attached is not None:
                    review['attachedRenewal'] = attached[0]

                verify()
                yield root, directory, request, package, review, imported, verify, relay_plan, attached
                verify()
            finally:
                installation.close()

    def _native_imports(self, root, directory, request, package, pins, verify, *, prepare):
        from .recovery_tailscale import MAX_CERTIFICATE_PAIR, request_recovery_certificate, split_certificate_pair

        for name in ('import-chain.pem', 'import-key.pem'):
            _absence(directory, name)
            _absence(directory, '.' + name + '.pending')

        def fetch():
            for name in ('writer-fence.json', '.writer-fence.json.pending', '.active.pending'):
                _absence(root, name)
            prior = self._prior(root, request, package)
            if _prior_link(root) != (prior[0] if prior else None):
                fail()
            if prior is None:
                self.system.assert_vacant(request)
            else:
                self.system.verify_files(package, request)
            verify()
            body = request_recovery_certificate(request['tailscale'], request['profile'])
            chain, key = split_certificate_pair(body)
            with tempfile.TemporaryDirectory(prefix='.native-tls-', dir=root.path) as temporary:
                with PrivateDirectory(Path(temporary)) as candidate:
                    _exact_component(candidate, 'chain.pem', chain)
                    _exact_component(candidate, 'key.pem', key)
                    facts = _validate_pair(candidate, urlsplit(request['profile']['origin']).hostname,
                                           'import', chain, None)
            if prior is not None and facts['leafExpiresAtSec'] <= prior[2]['leafExpiresAtSec']:
                raise ValueError('The dedicated Tailscale recovery certificate has not been renewed.')
            verify()
            return body

        # Once review bytes exist, the exact certificate is part of that approval.
        # A missing stage must fail closed instead of silently fetching a replacement.
        if prepare and _read(directory, 'review.json', optional=True) is None:
            _component(directory, NATIVE_CERTIFICATE_PAIR, fetch, maximum=MAX_CERTIFICATE_PAIR)
        _absence(directory, '.' + NATIVE_CERTIFICATE_PAIR + '.pending')
        body = _read_fixed(pins, directory.path / NATIVE_CERTIFICATE_PAIR, 0o600, maximum=MAX_CERTIFICATE_PAIR)
        chain, key = split_certificate_pair(body)
        return {'import-chain.pem': chain, 'import-key.pem': key}

    @staticmethod
    def _prior(root, request, package):
        preceding = request['previous']
        if preceding is None:
            return None
        generation = preceding['generation']
        earlier, review, metadata, _ = _previous(root, request['installationId'], generation,
                                                 preceding['receiptSha256'], request=request)
        if review['package'] != package['binding']:
            fail()
        return generation, earlier, metadata

    def review(self, operation, *, verify_preparation=None):
        with self._scope(operation, prepare_certificate=True, verify_preparation=verify_preparation) as (
                root, directory, request, package, review, _, verify, relay_plan, attached):
            _absence(root, 'writer-fence.json')
            _absence(root, '.writer-fence.json.pending')
            _absence(root, '.active.pending')
            prior = self._prior(root, request, package)
            if _prior_link(root) != (prior[0] if prior else None):
                fail()
            if prior is None:
                self.system.assert_vacant(request)
            elif attached is not None:
                with self._previous_attachment(root, request, package, prior, attached, verify) as current:
                    self._prove_attachment(current, allow_expired=True)
            else:
                self.system.verify_files(package, request)
            verify()
            result = encoded(review)
            _retain_runtime(root, package)
            if relay_plan is not None:
                _new_file(directory.path / relay_units.PLAN_FILE, relay_plan, 0o600)
            _new_file(directory.path / 'review.json', result, 0o600)
            return {'operationId': operation, 'reviewSha256': digest(result), 'phase': 'https-awaits-approval'}

    def _generate(self, root, generation, request, imported, prior):
        _exact_component(generation, 'profile.json', encoded(request['profile']))
        if request['mode'] == 'local':
            with _subdirectory(root, 'authority', create=prior is None) as authority:
                ca = _ca(authority, request)
                if prior is not None and _certificate_sha(ca) != prior[2]['trustSha256']:
                    fail()
                _component(generation, 'key.pem', _key, maximum=MAX_KEY)
                chain = _component(generation, 'chain.pem', lambda: _issue(generation, authority, request))
        else:
            ca = None
            chain = imported['import-chain.pem']
            _leaf_scope(_certificates(chain)[0], urlsplit(request['profile']['origin']).hostname)
            # The approved input bytes define both imported components.
            _exact_component(generation, 'key.pem', imported['import-key.pem'])
            _exact_component(generation, 'chain.pem', chain)
        facts = _validate_pair(generation, urlsplit(request['profile']['origin']).hostname, request['mode'], chain, ca)
        _exact_component(generation, 'facts.json', encoded(facts))
        _validate_retained(generation, request, facts)
        return facts

    @staticmethod
    def _clear(root, fence, check):
        check()
        if _read(root, 'writer-fence.json', optional=True) != fence:
            fail()
        os.unlink('writer-fence.json', dir_fd=root.fd)
        os.fsync(root.fd)
        root.verify()

    def apply(self, operation, review_sha, approval_sha):
        if not all(hash_value(value) for value in (review_sha, approval_sha)):
            fail()
        with (self._scope(operation) as (root, directory, request, package, review, imported, verify, relay_plan, attached),
              closing(publisher._Pins()) as approvals):
            read = lambda name: _read_fixed(approvals, directory.path / name, 0o600)
            reviewed, approved = read('review.json'), read('approval.json')
            if reviewed != encoded(review) or digest(reviewed) != review_sha or digest(approved) != approval_sha:
                fail()
            if relay_plan is not None and read(relay_units.PLAN_FILE) != relay_plan:
                fail()
            _approve(_canonical(approved), request, review_sha)
            intent = _binding(request, (reviewed, approved))
            fence = encoded(intent)
            prior = self._prior(root, request, package)
            previous_id = prior[0] if prior is not None else None
            completed = _read(directory, 'complete.json', optional=True)
            rolled_back = _read(directory, 'rolled-back.json', optional=True)
            held = _read(root, 'writer-fence.json', optional=True)

            def verify_approval():
                verify()
                approvals.verify()

            def guard():
                verify_approval()
                if _read(root, 'writer-fence.json', optional=True) != fence:
                    fail()

            if held is not None and held != fence:
                fail()
            if completed is not None or rolled_back is not None:
                if attached is not None:
                    return self._completed_attachment(root, directory, request, package, intent, prior, attached,
                                                      completed, rolled_back, held, verify_approval)
                return self._completed(root, directory, request, package, intent, prior, completed,
                                       rolled_back, held, verify_approval)
            if _read(directory, 'intent.json', optional=True) is None:
                if (prior is not None and request['schema'] == TAILSCALE_REQUEST
                        and _certificate_expiry(_certificates(imported['import-chain.pem'])[0]) <= prior[2]['leafExpiresAtSec']):
                    raise ValueError('The dedicated Tailscale recovery certificate has not been renewed.')
                verify_approval()
                if _prior_link(root) != previous_id or os.path.lexists(root.path / '.active.pending'):
                    fail()
                if prior is None:
                    self.system.assert_vacant(request)
                _new_file(root.path / 'writer-fence.json', fence, 0o600)
                guard()
                _new_file(directory.path / 'intent.json', fence, 0o600)
            elif _read(directory, 'intent.json') != fence or held != fence:
                fail()
            guard()
            with (_subdirectory(root, 'generations', create=True) as generations,
                  _subdirectory(generations, operation, create=True) as generation):
                return self._apply_generation(root, directory, generation, request, package, imported,
                                              intent, prior, guard, attached=attached)

    def _apply_generation(self, root, directory, generation, request, package, imported, intent, prior, guard, *, attached=None):
        operation = request['operationId']
        previous_id = prior[0] if prior else None
        fence = encoded(intent)
        generation_body = _read(directory, 'credential-generation.json', optional=True)
        if generation_body is None:
            if _prior_link(root) != previous_id:
                fail()
            guard()
            metadata = self._generate(root, generation, request, imported, prior)
            _exact_component(directory, 'credential-generation.json', encoded(metadata))
        else:
            metadata = _canonical(generation_body)
            if _read(generation, 'facts.json') != generation_body:
                fail()
            _validate_retained(generation, request, metadata)
        if prior is not None:
            if metadata['certificateSha256'] == prior[2]['certificateSha256']:
                fail()
            if request['schema'] in RENEWABLE_INGRESS and metadata['leafExpiresAtSec'] <= prior[2]['leafExpiresAtSec']:
                fail()
        if attached is not None:
            return self._apply_attachment(root, directory, generation, request, package, intent, prior, attached, metadata, guard)
        staged = _read(directory, 'selection.json', optional=True)
        selection = encoded({'generation': operation, 'previousGeneration': previous_id, 'factsSha256': digest(encoded(metadata))})
        if staged is None:
            if _prior_link(root) != previous_id:
                fail()
            guard()
            if prior is None:
                self.system.configure(package, request)
            else:
                self._prove_previous(root, request, package, prior, allow_expired=True)
            _exact_component(directory, 'selection.json', selection)
        elif staged != selection:
            fail()

        rollback = _read(directory, 'rolling-back.json', optional=True)
        if rollback is not None:
            if prior is None or rollback != selection:
                fail()
            return self._rollback(root, directory, request, package, prior, selection, fence, guard)

        guard()
        active = _prior_link(root)
        if active == previous_id:
            _select(root, operation, previous_id)
        elif active != operation or os.path.lexists(root.path / '.active.pending'):
            fail()

        if prior is None:
            self.system.start(package, request)
        certificate = self._presented(package, request, generation, retry=prior is None)
        if certificate is None and prior is not None and _expired(prior[2]):
            try:
                self._prove_previous(root, request, package, prior, allow_expired=True)
                certificate = prior[2]['certificateSha256']
            except (OSError, ValueError, subprocess.SubprocessError):
                pass
        if prior is not None and certificate == prior[2]['certificateSha256']:
            guard()
            _exact_component(directory, 'restart-attempt.json', selection)
            # An uncertain command reply leaves this exact selection in place.
            # Replay observes the new leaf before deciding whether to restart.
            self.system.restart(package, request)
            certificate = self._presented(package, request, generation, retry=True)
        if certificate != metadata['certificateSha256']:
            if prior is None:
                fail()
            guard()
            _exact_component(directory, 'rolling-back.json', selection)
            return self._rollback(root, directory, request, package, prior, selection, fence, guard)

        guard()
        self.system.enable(package, request)
        result = encoded(_result(intent, request, metadata))
        _exact_component(directory, 'complete.json', result)
        self._clear(root, fence, guard)
        return {'phase': 'https-transport-verified', 'operationId': operation, 'receiptSha256': digest(result)}

    def _presented(self, package, request, generation, *, retry):
        try:
            return self.system.prove(package, request, generation, retry=retry)
        except (OSError, ValueError, subprocess.SubprocessError):
            return None

    def _previous_attachment(self, root, request, package, prior, source, check):
        reference = request['previous']
        earlier, _, facts, result = _previous(root, request['installationId'], prior[0], reference['receiptSha256'], request=request)
        if (earlier, facts) != (prior[1], prior[2]):
            fail()
        return _held_attachment_generation(root, package, earlier, facts, result, source, check)

    def _prove_attachment(self, attachment, *, allow_expired=False):
        edge = attachment.public
        observed = attachment.observe(self.system)
        if _expired(edge.facts):
            if not allow_expired:
                fail()
            # An expired owned leaf can prove rollback custody only. Send no
            # HTTP and grant no trust to the old certificate.
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            if _wire_fingerprint(edge.request['profile'], context, time.monotonic()+3) != edge.facts['certificateSha256']:
                fail()
        else:
            attachment.prove_owner()
        if attachment.observe(self.system) != observed:
            fail()
        return observed

    def _apply_attachment(self, root, directory, generation, request, package, intent, prior, source, metadata, guard):
        operation = request['operationId']
        previous_id = prior[0]
        fence = encoded(intent)
        binding, _, effective = source
        credential = _credential_for_leaf(effective,metadata['certificateSha256'])
        result = _result(intent, request, metadata)
        record = encoded(_attached_result(binding, result, credential))
        guard()
        _prepare_selected_backend(generation,binding.get('attachmentSchema',SELECTED_ATTACH_SCHEMA),credential,guard)
        staged = _read(directory, 'selection.json', optional=True)
        before = {'generation': operation, 'previousGeneration': previous_id,
                  'factsSha256': digest(encoded(metadata)), 'credentialSha256': digest(credential)}
        if staged is None:
            with self._previous_attachment(root, request, package, prior, source, guard) as current:
                observed = self._prove_attachment(current, allow_expired=True)
            worker = [observed['pid'], observed['invocationId'], observed['startTicks']]
            staged = encoded({**before, 'previousWorker': worker})
            guard()
            _exact_component(directory, 'selection.json', staged)
        else:
            selected = _canonical(staged)
            worker = selected.get('previousWorker')
            if (selected != {**before, 'previousWorker': worker} or not isinstance(worker,list) or len(worker) != 3
                    or type(worker[0]) is not int or worker[0] <= 1 or type(worker[2]) is not int or worker[2] <= 0
                    or type(worker[1]) is not str or not re.fullmatch(r'[a-f0-9]{32}',worker[1])):
                fail()

        rollback = _read(directory, 'rolling-back.json', optional=True)
        if rollback is None:
            guard()
            active = _prior_link(root)
            if active == previous_id:
                _select(root, operation, previous_id)
            elif active != operation or os.path.lexists(root.path / '.active.pending'):
                fail()
            attempted = _read(directory, 'restart-attempt.json', optional=True)
            if attempted is not None and attempted != staged:
                fail()
            guard()
            _exact_component(directory, 'restart-attempt.json', staged)
            try:
                with _held_attachment_generation(root, package, request, metadata, result, source, guard) as new:
                    new.activate(self.system, worker, guard)
                    self._prove_attachment(new)
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                # Observe one uncertain restart on replay before deciding to
                # restore. A checked certificate or owner rejection can roll
                # back immediately while no renewal receipt exists.
                if attempted is None and not isinstance(error, (ValueError, ssl.SSLCertVerificationError)):
                    raise
                guard()
                _absence(directory, ATTACHED_RENEWAL)
                _exact_component(directory, 'rolling-back.json', staged)
                rollback = staged
            else:
                guard()
                _exact_component(directory, ATTACHED_RENEWAL, record)
                _exact_component(directory, 'complete.json', encoded(result))
                self._clear(root, fence, guard)
                return {'phase': 'https-transport-verified', 'operationId': operation, 'receiptSha256': digest(encoded(result))}

        if rollback != staged:
            fail()
        _absence(directory, ATTACHED_RENEWAL)
        guard()
        active = _prior_link(root)
        if active == operation:
            _select(root, previous_id, operation)
        elif active != previous_id or os.path.lexists(root.path / '.active.pending'):
            fail()
        with self._previous_attachment(root, request, package, prior, source, guard) as current:
            try:
                self._prove_attachment(current, allow_expired=True)
            except (OSError, ValueError, subprocess.SubprocessError):
                self.system.loaded(package, current.public.request, socket_active=True, attachment=current)
                guard()
                _command(SYSTEMCTL, 'restart', SERVICE)
                self._prove_attachment(current, allow_expired=True)
        guard()
        _exact_component(directory, 'rolled-back.json', staged)
        self._clear(root, fence, guard)
        phase = 'https-rotation-rolled-back-expired' if _expired(prior[2]) else 'https-rotation-rolled-back'
        return {'phase': phase, 'operationId': operation, 'retainedGeneration': previous_id}

    def _completed_attachment(self, root, directory, request, package, intent, prior, source, complete, rolled_back, held, verify):
        if (complete is not None) == (rolled_back is not None) or _read(directory,'intent.json') != encoded(intent):
            fail()
        operation = request['operationId']
        if complete is None:
            _absence(directory, ATTACHED_RENEWAL)
            if rolled_back != _read(directory,'selection.json') or rolled_back != _read(directory,'rolling-back.json'):
                fail()
            with self._previous_attachment(root, request, package, prior, source, verify) as current:
                self._prove_attachment(current, allow_expired=True)
            phase = 'https-rotation-rolled-back-expired' if _expired(prior[2]) else 'https-rotation-rolled-back'
            result = {'phase': phase, 'operationId': operation, 'retainedGeneration': prior[0]}
        else:
            _, _, facts, receipt = _previous(root, request['installationId'], operation, digest(complete))
            with _held_attachment_generation(root, package, request, facts, receipt, source, verify) as current:
                with closing(publisher._Pins()) as pins:
                    _verify_attached_receipt(pins,current.selected_generation,directory.path/ATTACHED_RENEWAL,
                                             source[0],receipt,source[1])
                    pins.verify()
                self._prove_attachment(current)
            result = {'phase': 'https-transport-verified', 'operationId': operation, 'receiptSha256': digest(complete)}
        if held is not None:
            self._clear(root, held, verify)
        verify()
        return result

    def _prove_previous(self, root, request, package, prior, *, allow_expired=False):
        with (_subdirectory(root, 'generations') as generations, _subdirectory(generations, prior[0]) as old):
            metadata = prior[2]
            expired = allow_expired and _expired(metadata)
            leaf = (self.system.prove_expired(package, request, old, metadata) if expired
                    else self.system.prove(package, request, old))
            if leaf != metadata['certificateSha256']:
                fail()
            return expired

    def _rollback(self, root, directory, request, package, prior, selection, fence, guard):
        guard()
        operation = request['operationId']
        active = _prior_link(root)
        if active == operation:
            _select(root, prior[0], operation)
        elif active != prior[0] or os.path.lexists(root.path / '.active.pending'):
            fail()
        try:
            expired = self._prove_previous(root, request, package, prior, allow_expired=True)
        except (OSError, ValueError, subprocess.SubprocessError):
            guard()
            self.system.restart(package, request)
            expired = self._prove_previous(root, request, package, prior, allow_expired=True)
        guard()
        _exact_component(directory, 'rolled-back.json', selection)
        self._clear(root, fence, guard)
        phase = 'https-rotation-rolled-back-expired' if expired else 'https-rotation-rolled-back'
        return {'phase': phase, 'operationId': operation, 'retainedGeneration': prior[0]}

    def _completed(self, root, directory, request, package, intent, prior, complete, rolled_back, held, verify):
        if (complete is not None) == (rolled_back is not None) or _read(directory, 'intent.json') != encoded(intent):
            fail()
        if rolled_back is not None:
            if (prior is None or _prior_link(root) != prior[0] or rolled_back != _read(directory, 'rolling-back.json')
                    or rolled_back != _read(directory, 'selection.json')):
                fail()
            expired = self._prove_previous(root, request, package, prior, allow_expired=True)
            phase = 'https-rotation-rolled-back-expired' if expired else 'https-rotation-rolled-back'
            result = {'phase': phase, 'operationId': request['operationId'], 'retainedGeneration': prior[0]}
        else:
            operation = request['operationId']
            if _prior_link(root) != operation:
                fail()
            _, _, metadata, _ = _previous(root, request['installationId'], operation, digest(complete))
            self._prove_previous(root, request, package, (operation, request, metadata))
            result = {'phase': 'https-transport-verified', 'operationId': operation, 'receiptSha256': digest(complete)}
        if held is not None:
            self._clear(root, held, verify)
        verify()
        return result

    def export_ca(self, operation):
        # Public trust export checks retained approval and bytes. It can run
        # from the console while the original local Docker daemon is offline.
        with self._scope(operation, check_local_custody=False) as (root, directory, request, package, _, _, verify, _, _):
            _absence(root, 'writer-fence.json')
            if request['mode'] != 'local':
                fail()
            _, review, metadata, receipt = _previous(root, request['installationId'], operation, None)
            if _prior_link(root) != operation:
                if request['schema'] != LOCAL_REQUEST:
                    fail()
                anchor = {'generation': operation, 'receiptSha256': digest(encoded(receipt)),
                          'profileSha256': receipt['profileSha256'], 'certificateSha256': metadata['certificateSha256']}
                with held_renewed_public_edge(anchor, request['installationId'], self.verify_package,
                                              ingress=LOCAL_INGRESS, require_attachment=True) as edge:
                    result = self._export_ca_result(request, edge.facts, edge.trust, edge.reference['receiptSha256'])
                    verify()
                    return result
            if review['package'] != package['binding']:
                fail()
            with (_subdirectory(root, 'generations') as generations,
                  _subdirectory(generations, operation) as generation):
                ca = _read_generation(generation, 'trust.pem')
                result = self._export_ca_result(request, metadata, ca, digest(encoded(receipt)))
            verify()
            return result

    @staticmethod
    def _export_ca_result(request, metadata, ca, receipt_sha):
        if _certificate_sha(ca) != metadata['trustSha256']:
            fail()
        return {'origin': request['profile']['origin'], 'caCertificatePem': ca.decode('ascii'),
                'caCertificateSha256': metadata['trustSha256'], 'leafExpiresAtSec': metadata['leafExpiresAtSec'],
                'receiptSha256': receipt_sha}


def run(action, operation, review, approval, *, verify_package):
    if action == 'adopt-runtime':
        from . import recovery_https_install as canonical
        from .recovery_secondary_runtime_adoption import adopt_installed_secondary_runtime

        writer = EdgeInstall(verify_package)
        result = writer.adopt_runtime()
        if result['phase'] not in ('runtime-inactive', 'runtime-current', 'runtime-verified'):
            return result
        # The held primary writer has distinct class identities, including its system observer.
        secondary = adopt_installed_secondary_runtime(canonical.EdgeInstall(verify_package))
        if secondary == 'runtime-adopted':
            return {'phase': 'runtime-verified'}
        if secondary == 'runtime-restored':
            return {'phase': 'runtime-rolled-back'}
        if secondary not in (None, 'runtime-current'):
            fail()
        return result
    if action == 'migrate-layout':
        return EdgeInstall(verify_package).migrate_layout()
    if action == 'renew-tailscale':
        return EdgeInstall(verify_package, renewal_runtime=RENEWAL_RUNTIME).renew_tailscale()
    if action == 'renew-local':
        return EdgeInstall(verify_package, renewal_runtime=RENEWAL_RUNTIME).renew_local()
    if action == 'renew-private':
        return EdgeInstall(verify_package, renewal_runtime=RENEWAL_RUNTIME).renew_private()
    if action in ('maintain-certificates','schedule-maintenance'):
        writer = EdgeInstall(verify_package,renewal_runtime=RENEWAL_RUNTIME)
        return writer.maintain_certificates() if action == 'maintain-certificates' else writer.schedule_maintenance()
    writer = EdgeInstall(verify_package)
    if action == 'review':
        return writer.review(operation)
    if action == 'apply':
        return writer.apply(operation, review, approval)
    if action == 'export-ca':
        return writer.export_ca(operation)
    fail()


def run_online(inputs, selection, copy_sha, *, verify_package):
    return EdgeInstall(verify_package).prepare_online(Path(inputs), Path(selection), copy_sha)


def run_local(selection, copy_sha, *, verify_package):
    return EdgeInstall(verify_package).prepare_local(Path(selection), copy_sha)


def activate_local(selection, copy_sha, *, verify_package):
    return EdgeInstall(verify_package).activate_local(Path(selection), copy_sha)


def run_tailscale(inputs, selection, copy_sha, *, verify_package):
    return EdgeInstall(verify_package).prepare_tailscale(Path(inputs), Path(selection), copy_sha)


def _attachment_clear(root):
    for name in (ATTACHMENT,'.'+ATTACHMENT+'.pending'):
        _absence(root,name)


def socket_identity(pid, address, port, *, inherited=None):
    """Join one actual local TCP listener to its observed unit's held process."""
    pid = str(pid)
    if not re.fullmatch(r'[1-9][0-9]{0,9}',pid) or type(port) is not int or not 1024 <= port <= 65535:
        fail()
    path = Path('/proc')/pid
    fd = os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        def snapshot():
            table = os.open('net/tcp',os.O_RDONLY|os.O_CLOEXEC,dir_fd=fd)
            with os.fdopen(table,'rb') as body:
                rows = body.read(1024*1024+1)
            if len(rows) > 1024*1024:
                fail()
            token = IPv4Address(address).packed[::-1].hex().upper().encode()+f':{port:04X}'.encode()
            entries = [row.split() for row in rows.splitlines()[1:]]
            if any(len(row) < 10 for row in entries):
                fail()
            exact = [row[9] for row in entries if row[1] == token and row[3] == b'0A']
            if len(exact) != 1 or not exact[0].isdigit():
                fail()
            descriptors = os.open('fd',os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC,dir_fd=fd)
            try:
                matched = []
                names = tuple(directory_entries(descriptors)) if inherited is None else (str(inherited),)
                if len(names) > 512:
                    fail()
                for name in names:
                    try:
                        link = os.readlink(name,dir_fd=descriptors)
                    except FileNotFoundError:
                        continue
                    if link == 'socket:['+exact[0].decode('ascii')+']':
                        matched.append(int(name))
                if len(matched) != 1:
                    fail()
                return {'inode':int(exact[0]),'fd':matched[0],'address':address,'port':port}
            finally:
                os.close(descriptors)
        observed = snapshot()
        if observed != snapshot() or not os.path.samestat(os.fstat(fd),path.stat()):
            fail()
        return observed
    finally:
        os.close(fd)


def boot_identity():
    with Path('/proc/sys/kernel/random/boot_id').open('rb') as source:
        body = source.read(65)
    if not re.fullmatch(rb'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\n',body):
        fail()
    return digest(body)


class RetainedEdge:
    def __init__(self, package, request, facts, trust, reference, verify, *, key_sha256=None, relay_plan=None, runtime=None):
        self.package,self.request,self.facts,self.trust = package,request,facts,trust
        self.reference,self.verify = reference,verify
        self.key_sha256 = key_sha256
        self.relay_plan = relay_plan
        self.runtime = runtime

    def context(self):
        return ssl.create_default_context(cadata=self.trust.decode('ascii')) if self.trust is not None else ssl.create_default_context()

    def probe(self):
        self.verify()
        actual = _wire_fingerprint(self.request['profile'],self.context(),time.monotonic()+3)
        if actual != self.facts['certificateSha256']:
            fail()
        self.verify()


@contextmanager
def held_public_edge(public, installation, verify_package, *, retain_installed=False,runtime_switch=False):
    """The old selected public certificate and socket remain the only edge identity."""
    with (PrivateDirectory(STATE) as root, _subdirectory(root,'generations') as generations,
          closing(publisher._Pins()) as pins, ExitStack() as resources):
        generation = public['generation']
        if not hash_value(generation) or not hash_value(public['receiptSha256']):
            fail()
        request,review,facts,receipt = _previous(root,installation,generation,public['receiptSha256'])
        writer = EdgeInstall(verify_package)
        binding = review.get('package')
        package, package_check = resources.enter_context(
            writer._package(recovery_binding=binding) if retain_installed else writer._package())
        if (review.get('package') != package['binding'] or facts['certificateSha256'] != public['certificateSha256']
                or receipt['profileSha256'] != public['profileSha256'] or facts['leafExpiresAtSec'] <= time.time()):
            fail()
        runtime = _adopted_runtime(root,pins,verify_overrides=not runtime_switch) if request['schema'] in RENEWABLE_INGRESS else None
        if runtime is not None and runtime.public_package != package['binding']:
            fail()
        with _subdirectory(generations,generation) as retained:
            profile_bytes = _read_fixed(pins,retained.path/'profile.json',0o600)
            chain = _read_fixed(pins,retained.path/'chain.pem',0o600,maximum=MAX_CHAIN)
            trust = (_read_fixed(pins,retained.path/'trust.pem',0o600,maximum=MAX_CHAIN)
                     if request['mode'] == 'local' else None)
            key_sha = digest(_read_fixed(pins,retained.path/'key.pem',0o600,maximum=MAX_KEY))
            if _canonical(_read_fixed(pins,retained.path/'facts.json',0o600,maximum=MAX_CHAIN)) != facts:
                fail()
            if (profile_bytes != encoded(request['profile']) or _certificate_sha(chain) != facts['certificateSha256']
                    or facts['trustSha256'] != (_certificate_sha(trust) if trust is not None else None)):
                fail()
            with (_subdirectory(root,'operations') as operations,
                  _subdirectory(operations,generation) as operation):
                for name in ('request.json','review.json','approval.json','intent.json','complete.json','credential-generation.json'):
                    _read_fixed(pins,operation.path/name,0o600,maximum=65536)
                relay_plan = None
                if request['schema'] == TAILSCALE_REQUEST:
                    relay_plan = _read_fixed(pins, operation.path / relay_units.PLAN_FILE, 0o600)
                    expected = relay_units.plan(package.get('relayTemplates'), package['launcher'],
                                                request['tailscale']['relayPort'], boot=request.get('boot', False))
                    if digest(relay_plan) != review['tailscaleRelayUnitsSha256'] or relay_plan != encoded(expected):
                        fail()
                if digest(pins.file(operation.path/'complete.json',65536,0o600)) != public['receiptSha256']:
                    fail()
                def verify():
                    package_check()
                    root.verify()
                    pins.verify()
                    if (_prior_link(root) != generation or facts['leafExpiresAtSec'] <= time.time()
                            or _read(root,'writer-fence.json',optional=True) is not None):
                        fail()
                    for name in ('.active.pending','.writer-fence.json.pending'):
                        _absence(root,name)
                verify()
                yield RetainedEdge(package, request, facts, trust, public, verify,
                                   key_sha256=key_sha, relay_plan=relay_plan, runtime=runtime)
                verify()


@contextmanager
def held_enrollment_edge(reference, installation, origin, port, ingress, artifact_sha256, verify_package):
    with (held_public_edge(reference, installation, verify_package,
                          retain_installed=ingress == LOCAL_INGRESS) as public, ExitStack() as resources):
        if verify_listener_route(public.request, origin, port) != ingress:
            fail()
        if public.package['binding']['packageSha256'] != artifact_sha256:
            if ingress != LOCAL_INGRESS:
                fail()
            current, check = resources.enter_context(EdgeInstall(verify_package)._package())
            if current['binding']['packageSha256'] != artifact_sha256:
                fail()
            _require_compatible_local_edge(public.package, current)
            check()
        yield public


@contextmanager
def held_renewed_public_edge(anchor, installation, verify_package, *, ingress, require_attachment=False,
                             private_transition=False,runtime_switch=False):
    """Hold the active leaf on its originally approved loopback route."""
    if ingress not in RENEWABLE_INGRESS.values():
        fail()
    with (PrivateDirectory(STATE) as root, _subdirectory(root, 'operations') as operations,
          closing(publisher._Pins()) as pins):
        for name in ('writer-fence.json','.writer-fence.json.pending','.active.pending'):
            _absence(root,name)
        active = _prior_link(root)
        if active == anchor['generation']:
            if require_attachment:
                fail()
            with held_public_edge(anchor,installation,verify_package,retain_installed=True,runtime_switch=runtime_switch) as edge:
                if RENEWABLE_INGRESS.get(edge.request['schema']) != ingress:
                    fail()
                yield edge
            return
        if not hash_value(active) or not hash_value(anchor['generation']):
            fail()

        active_receipt = _read_fixed(pins, operations.path / active / 'complete.json', 0o600)
        facts = _canonical(active_receipt)
        selected = {'generation': active, 'receiptSha256': digest(active_receipt),
                    'profileSha256': facts['profileSha256'], 'certificateSha256': facts['certificateSha256']}
        if selected['profileSha256'] != anchor['profileSha256']:
            fail()
        with held_public_edge(selected,installation,verify_package,retain_installed=True,runtime_switch=runtime_switch) as edge:
            request = edge.request
            expires = edge.facts['leafExpiresAtSec']
            if RENEWABLE_INGRESS.get(request['schema']) != ingress:
                fail()
            trust_sha = edge.facts['trustSha256']
            lineage = {active}
            while request['operationId'] != anchor['generation']:
                previous = request['previous']
                if previous is None:
                    fail()
                parent = operations.path / previous['generation']
                # Hold the receipt and the reviewed predecessor link through live admission.
                packet = _read_fixed(pins, parent / 'request.json', 0o600)
                receipt = _read_fixed(pins, parent / 'complete.json', 0o600)
                for name in ('review.json', 'approval.json', 'intent.json', 'credential-generation.json'):
                    _read_fixed(pins, parent / name, 0o600)
                if ingress == TAILSCALE_INGRESS:
                    _read_fixed(pins, parent / relay_units.PLAN_FILE, 0o600)
                earlier, review, metadata, installed = _previous(
                    root, installation, previous['generation'], previous['receiptSha256'], request=request)
                if (earlier['schema'] != request['schema'] or earlier != _canonical(packet)
                        or digest(receipt) != previous['receiptSha256'] or review['package'] != edge.package['binding']
                        or metadata['leafExpiresAtSec'] >= expires or metadata['trustSha256'] != trust_sha
                        or (ingress == LOCAL_INGRESS and earlier['provisioning'] != request['provisioning'])):
                    fail()
                request = earlier
                lineage.add(earlier['operationId'])
                expires = metadata['leafExpiresAtSec']
            if (digest(receipt) != anchor['receiptSha256']
                    or installed['profileSha256'] != anchor['profileSha256']
                    or installed['certificateSha256'] != anchor['certificateSha256']):
                fail()
            attached = _validate_attached_selection(root,pins,edge,lineage,private_transition=private_transition)
            if require_attachment and not attached:
                fail()

            def verify():
                edge.verify()
                root.verify()
                operations.verify()
                pins.verify()

            verify()
            yield RetainedEdge(edge.package, edge.request, edge.facts, edge.trust, edge.reference, verify,
                               key_sha256=edge.key_sha256, relay_plan=edge.relay_plan, runtime=edge.runtime)
            verify()


def held_tailscale_public_edge(anchor, installation, verify_package, *, require_attachment=False):
    return held_renewed_public_edge(anchor, installation, verify_package, ingress=TAILSCALE_INGRESS,
                                    require_attachment=require_attachment)


class EdgeAttachment:
    """Retain the original approved attachment and verify its selected credential."""
    def __init__(self, packet, public, root, *, anchor=None, effective=None):
        operation = packet['operationId']
        if not hash_value(operation) or not hash_value(packet['pairId']):
            fail()
        self.root,self.packet,self.public = root,packet,public
        self.runtime = getattr(public,'runtime',None)
        self.anchor = anchor
        self.directory = root.path/ATTACHMENTS/operation
        self.profile = self.directory/'edge.json'
        self.dropin = UNIT_ROOT/(SERVICE+'.d')/ATTACH_DROPIN
        self.schema = ATTACH_SCHEMA
        self.layout = self.schema
        self.migration = None
        self.selected_generation = None
        self._approved_effective = effective
        if public.request.get('schema') in RENEWABLE_INGRESS:
            # Replay the layout already recorded by the owner approval.
            saved = _read(root,ATTACHMENT,optional=True)
            pending = _read(root,'.'+ATTACHMENT+'.pending',optional=True)
            if saved is not None and pending is not None:
                fail()
            existing = saved if saved is not None else pending
            self.schema = BUNDLED_ATTACH_SCHEMA if existing is None else _canonical(existing).get('schema')
            if self.schema not in (ATTACH_SCHEMA,*RENEWABLE_ATTACHMENTS):
                fail()
            self.layout = self.schema
            if existing is not None:
                with closing(publisher._Pins()) as pins:
                    self.migration = _migrated_layout(root,pins,existing,packet)
                    if self.migration is not None:
                        approved = _canonical(existing)['generation']
                        if public.request['operationId'] == approved and self.migration['public']['generation'] != approved:
                            fail()
                        self.layout = BUNDLED_ATTACH_SCHEMA
                    if self.layout == BUNDLED_ATTACH_SCHEMA and effective is None:
                        effective = _effective_backend(root,pins,existing,packet,migration=self.migration)
                    pins.verify()
            if self.layout in RENEWABLE_ATTACHMENTS:
                generation = public.request['operationId']
                if not hash_value(generation):
                    fail()
                self.selected_generation = root.path/'generations'/generation
        if anchor is not None and (self.selected_generation is None and public.request['operationId'] != anchor['generation']
                or anchor['profileSha256'] != public.reference['profileSha256']
                or packet['publicLeafSha256'] != anchor['certificateSha256']
                or packet['profileSha256'] != anchor['profileSha256']):
            fail()
        self.effective = packet if effective is None else effective
        if (self.effective != packet and (self.layout != BUNDLED_ATTACH_SCHEMA
                or not _same_backend_owner(packet,self.effective)
                or self.effective['publicLeafSha256'] != packet['publicLeafSha256'])):
            fail()

    def credential(self):
        leaf = self.packet['publicLeafSha256'] if self.anchor is None else self.public.facts['certificateSha256']
        return _credential_for_leaf(self.effective,leaf)

    def backend_changed(self):
        if self.runtime is not None or self.migration is not None or self.effective != self.packet:
            return True
        with closing(publisher._Pins()) as pins:
            marker = encoded(self.value())
            restored = (_restored_layout(self.root,pins,marker) or _restored_private_edge(self.root,pins,marker)
                        or _restored_runtime(self.root,pins,marker))
            pins.verify()
            return restored

    def bytes(self):
        return _backend_dropin(self.root.path,self.layout,self.packet)

    @property
    def launcher(self):
        return self.runtime.launcher if self.runtime is not None else self.public.package['launcher']

    @property
    def dropin_paths(self):
        return (self.dropin,self.runtime.edge_path) if self.runtime is not None else (self.dropin,)

    def value(self):
        return {'schema':self.schema,'operationId':self.packet['operationId'],'pairId':self.packet['pairId'],
                'installationId':self.packet['installationId'],'markerSha256':self.packet['markerSha256'],
                'pairSha256':self.packet['pairSha256'],'edgeSha256':digest(encoded(self.packet)),
                'dropinSha256':digest(_backend_dropin(self.root.path,self.schema,self.packet)),
                'generation':self.anchor['generation'] if self.anchor is not None else self.public.request['operationId']}

    def verify_files(self):
        value = self.value()
        self.public.verify()
        with closing(publisher._Pins()) as pins:
            marker = _read_fixed(pins,self.root.path/ATTACHMENT,0o600)
            if (marker != encoded(value)
                    or _read_fixed(pins,self.root.path/('.'+ATTACHMENT+'.pending'),0o600,optional=True) is not None
                    or _read_fixed(pins,self.profile,0o600) != encoded(self.packet)
                    or _read_fixed(pins,self.dropin,0o644) != self.bytes()
                    or pins.children(self.dropin.parent,None) != {path.name for path in self.dropin_paths}
                    or _read_fixed(pins,self.directory/'public.json',0o600) != encoded(
                        self.anchor if self.anchor is not None else self.public.reference)
                    or set(directory_entries(pins.directory(self.directory,0o700))) != {'edge.json','public.json'}):
                fail()
            if self.public.request.get('schema') in RENEWABLE_INGRESS and _migrated_layout(
                    self.root,pins,marker,self.packet) != self.migration:
                fail()
            if self.runtime is not None:
                if (_read_fixed(pins,self.runtime.edge_path,0o644) != self.runtime.edge_body
                        or _read_fixed(pins,self.runtime.listener_path,0o644) != self.runtime.listener_body
                        or pins.children(self.runtime.listener_path.parent,None) != {RUNTIME_DROPIN}):
                    fail()
            if (self._approved_effective is None and _effective_backend(
                    self.root,pins,marker,self.packet,migration=self.migration) != self.effective):
                fail()
            if self.selected_generation is not None:
                _verify_selected_backend(pins,self.selected_generation,self.layout,self.credential())
            pins.verify()

    def install(self, system, authorize):
        if self.anchor is not None or self.migration is not None:
            fail()
        authorize()
        self.public.verify()
        expected = encoded(self.value())
        existing = _read(self.root,ATTACHMENT,optional=True)
        if existing is None:
            if os.path.lexists(self.dropin) or os.path.lexists(self.directory):
                fail()
            system.loaded(self.public.package,self.public.request,socket_active=True)
        elif existing != expected:
            fail()
        _new_file(self.root.path/ATTACHMENT,expected,0o600)
        authorize()
        with (_subdirectory(self.root,ATTACHMENTS,create=True) as parent,
              _subdirectory(parent,self.packet['operationId'],create=True)):
            _new_file(self.profile,encoded(self.packet),0o600)
            authorize()
            _new_file(self.directory/'public.json',encoded(self.public.reference),0o600)
        if self.selected_generation is not None:
            with (_subdirectory(self.root,'generations') as generations,
                  _subdirectory(generations,self.public.request['operationId']) as selected):
                authorize()
                self.public.verify()
                _prepare_selected_backend(selected,self.schema,self.credential(),authorize)
                selected.verify()
        _make_protected_directory(self.dropin.parent,private=False)
        with closing(publisher._Pins()) as files:
            if set(directory_entries(files.directory(self.dropin.parent))) - {ATTACH_DROPIN,'.'+ATTACH_DROPIN+'.pending'}:
                fail()
            if self.schema == BUNDLED_ATTACH_SCHEMA:
                _verify_selected_backend(files,self.selected_generation,self.schema,self.credential())
            else:
                source = self.selected_generation/SELECTED_ATTACH_CREDENTIAL if self.selected_generation is not None else self.profile
                for path, sha in zip((source,*_role_paths(self.packet)),_backend_hashes(self.credential())):
                    if digest(_read_fixed(files,path,0o600,maximum=MAX_KEY)) != sha:
                        fail()
            files.verify()
            authorize()
            _new_file(self.dropin,self.bytes(),0o644)
            files.verify()
        self.verify_files()

    def loaded_credentials(self, pid, attachment):
        from .recovery_https_edge import TRUST_FILES
        if attachment is not None and attachment is not self:
            fail()
        path = Path('/proc')/str(pid)/'root/run/credentials'/SERVICE
        fd = os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            profile = digest(encoded(self.public.request['profile']))
            expected = dict(zip(TRUST_FILES,(profile,self.public.facts['chainSha256'],self.public.key_sha256)))
            if attachment is self:
                expected.update(zip(BACKEND_FILES,_backend_hashes(self.credential())))
            limits = dict(zip((*TRUST_FILES,*BACKEND_FILES),(2048,65536,MAX_KEY,4096,MAX_KEY,MAX_KEY,MAX_KEY)))
            if set(directory_entries(fd)) != set(expected):
                fail()
            for name, sha in expected.items():
                item = os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
                with os.fdopen(item,'rb') as stream:
                    observed = os.fstat(stream.fileno())
                    maximum = limits[name]
                    if not stat.S_ISREG(observed.st_mode) or not 0 < observed.st_size <= maximum:
                        fail()
                    if (digest(stream.read(maximum+1)) != sha
                            or seal(observed) != seal(os.stat(name,dir_fd=fd,follow_symlinks=False))):
                        fail()
        finally:
            os.close(fd)

    def _reload_state(self, system):
        service = system.show(SERVICE,('NeedDaemonReload','DropInPaths'))
        if service['NeedDaemonReload'] not in ('yes','no') or service['DropInPaths'] not in ('',' '.join(map(str,self.dropin_paths))):
            fail()
        return service

    def _ready_worker(self, system, attachment, *, expected=None):
        public = self.public
        reported = _reported_worker(system.loaded(public.package,public.request,socket_active=True,attachment=attachment))
        if expected is not None and reported != expected:
            fail()
        # Type=simple reports this invocation before exec and credentials are ready.
        # Wait for its fixed public TLS leg before reading procfs or sending HTTP.
        public.probe()
        return reported

    def activate(self, system, prior, authorize):
        authorize()
        self.verify_files()
        public = self.public
        service = self._reload_state(system)
        if service != {'NeedDaemonReload':'no','DropInPaths':' '.join(map(str,self.dropin_paths))}:
            authorize()
            self.verify_files()
            system.verify_files(public.package,public.request)
            if self._reload_state(system) != service:
                fail()
            _command(SYSTEMCTL,'daemon-reload')
        state = system.loaded(public.package,public.request,socket_active=True,attachment=self)
        restarting = None
        if state['ActiveState'] == 'active':
            pid, invocation = _reported_worker(state)
            if [int(pid),invocation] == prior[:2]:
                observed = _worker_identity(state,self.launcher)
                if [int(observed[0]),observed[1],int(observed[2])] != prior:
                    fail()
                authorize()
                _command(SYSTEMCTL,'restart',SERVICE)
            else:
                restarting = (pid,invocation)
        elif state['ActiveState'] in ('inactive','failed'):
            if state['MainPID'] != '0':
                fail()
            authorize()
            _command(SYSTEMCTL,'start',SERVICE)
        else:
            fail()
        ready = self._ready_worker(system,self,expected=restarting)
        authorize()
        observed = self.observe(system,ready=ready)
        if [observed['pid'],observed['invocationId']] == prior[:2]:
            fail()
        return observed

    def observe(self, system, *, ready=None):
        return self._observe(system,self,ready=ready)

    def prove_owner(self):
        from .recovery_gateway import API
        from .recovery_listener_install import _tls_get

        # This unauthenticated read traverses the backend's publication check.
        # The edge requires the exact private acknowledgment, and the Gateway
        # only returns it for the published recovery owner over the pinned pair.
        status,body,headers,leaf = _tls_get(self.public.request['profile']['origin'],self.public.context(),
            API+'/handoff-status','application/json; charset=utf-8',retained=self.public)
        if (status != 401 or body != b'{"error":"Sign in to recovery."}'
                or leaf != self.public.facts['certificateSha256']
                or any(name.lower() in ('set-cookie','x-orbis-sentinel-local-edge') for name,_ in headers)):
            fail()

    def _observe(self, system, attachment, *, ready=None):
        public = self.public
        state = system.loaded(public.package,public.request,socket_active=True,attachment=attachment)
        if ready is not None and _reported_worker(state) != ready:
            fail()
        pid, invocation, began = _worker_identity(state,self.launcher)
        config = public.request['profile']
        port = urlsplit(config['origin']).port
        # A pre-projection receipt cannot authorize this observation or its rollback.
        effective = {'schema':'orbis.sentinel-recovery-edge-effective.v1','profile':state}
        details = {'pid':int(pid),'startTicks':int(began),'invocationId':invocation,'effectiveSha256':digest(encoded(effective)),
                   'socket':socket_identity(pid,config['bind'],port,inherited=3)}
        self.loaded_credentials(int(pid),attachment)
        if attachment is self:
            self.verify_files()
        if _worker_identity(system.loaded(public.package,public.request,socket_active=True,attachment=attachment),
                            self.launcher) != (pid,invocation,began):
            fail()
        return details

    def rollback(self,system,expected,authorize,*,restored=None):
        """Remove only our exact drop-in; leave the selector and source evidence held."""
        from .recovery_gateway import BASE
        from .recovery_listener_install import _tls_get

        def ordinary():
            profile = self.public.request['profile']
            reported = (str(restored[0]),restored[1]) if restored is not None else None
            ready = self._ready_worker(system,None,expected=reported)
            authorize()
            current = self._observe(system,None,ready=ready)
            identity = [current['pid'],current['invocationId'],current['startTicks']]
            if (identity == [expected['pid'],expected['invocationId'],expected['startTicks']]
                    or restored is not None and identity != restored):
                fail()
            status,_,headers,_ = _tls_get(profile['origin'],self.public.context(),BASE+'/',
                                           'application/json; charset=utf-8',retained=self.public)
            if status != 503 or any(name.lower() == 'set-cookie' for name,_ in headers):
                fail()
            if self._observe(system,None,ready=ready) != current:
                fail()
            return identity

        authorize()
        if _read(self.root,ATTACHMENT) != encoded(self.value()):
            fail()
        public = self.public
        system.verify_files(public.package,public.request)
        if restored is not None:
            if os.path.lexists(self.dropin) or ordinary() != restored:
                fail()
            return restored
        with closing(publisher._Pins()) as pins:
            content = _read_fixed(pins,self.dropin,0o644,optional=True)
            names = set(directory_entries(pins.directory(self.dropin.parent)))
            if names != ({ATTACH_DROPIN} if content is not None else set()):
                fail()
            if content is not None:
                if content != self.bytes() or self.observe(system) != expected:
                    fail()
                pins.verify()
                authorize()
                os.unlink(self.dropin.name,dir_fd=pins.directory(self.dropin.parent))
                os.fsync(pins.directory(self.dropin.parent))
        try:
            return ordinary()
        except (OSError,ValueError):
            authorize()
        system.verify_files(public.package,public.request)
        self._reload_state(system)
        with closing(publisher._Pins()) as pins:
            if directory_entries(pins.directory(self.dropin.parent)):
                fail()
            pins.verify()
        _command(SYSTEMCTL,'daemon-reload')
        service = system.loaded(public.package,public.request,socket_active=True)
        if service['ActiveState'] == 'active':
            observed = _worker_identity(service,public.package['launcher'])
            if [int(observed[0]),observed[1],int(observed[2])] != [expected['pid'],expected['invocationId'],expected['startTicks']]:
                fail()
        elif service['ActiveState'] not in ('inactive','failed') or service['MainPID'] != '0':
            fail()
        authorize()
        system.restart(public.package,public.request)
        return ordinary()
