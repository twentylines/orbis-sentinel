"""Pure secondary HTTPS unit compiler; never install, enable or observe units."""

from dataclasses import asdict
from pathlib import PurePosixPath
import re
from urllib.parse import urlsplit

from .bootstrap_source import digest, encoded, fail, hash_value
from . import recovery_secondary_credentials as credentials
from . import recovery_secondary_proof as proof
from .recovery_https_edge import LOCAL_UPSTREAM_PORT, TAILSCALE_BIND, TAILSCALE_INGRESS, loopback_ingress, profile
from .recovery_secondary_https_namespace import NAME, SecondaryHttpsNamespace, namespace
from .recovery_tailscale_units import LAUNCHER


SCHEMA = 'orbis.sentinel-recovery-secondary-units.v1'
SIGNED_SOURCE = 'a4b6022ddda6d4052ec3d5ddfd6ceb184b36d2c6'
PRIMARY_TEMPLATES = {
    'orbis-sentinel-recovery-https.service': 'b73f61a8eacb888b0f8bd498e9865f55cd7e592cddda8d28f09f8dd135266674',
    'orbis-sentinel-recovery-https.socket': 'b00c4e503d020e57b2686eefafbf29f862926d780a2010a37476c02504e32c2e',
}
UNIT_DIRECTORY = '/etc/systemd/system'
DROP_IN = '10-installation.conf'
DISPATCH = '--recovery-secondary-https-edge'
KEY = re.compile(r'[A-Za-z][A-Za-z0-9]*\Z')


def _profile(body):
    """Bounded exact parser allowing only the known repeated credential key."""
    if type(body) is not bytes or not 0 < len(body) <= 16384 or not body.endswith(b'\n'):
        fail()
    text = body.decode('ascii')
    if any(character != '\n' and not ' ' <= character <= '~' for character in text) or '\\' in text:
        fail()
    result, section = {}, None
    for line in text.splitlines():
        if not line or line.startswith('#'):
            continue
        if line.startswith('[') and line.endswith(']'):
            section = line[1:-1]
            if not KEY.fullmatch(section) or section in result:
                fail()
            result[section] = {}
            continue
        key, equal, value = line.partition('=')
        if section is None or not equal or not KEY.fullmatch(key):
            fail()
        if key in result[section] and key != 'LoadCredential':
            fail()
        result[section].setdefault(key, []).append(value)
    return result


def _replace(body, replacements, credential_lines=()):
    original = body.decode('ascii')
    if any(original.splitlines().count(key) != 1 for key in replacements):
        fail()
    output = []
    for line in original.splitlines():
        if line.startswith('LoadCredential='):
            continue
        replacement = replacements.get(line, line)
        if replacement is not None:
            output.append(replacement)
        if line.startswith('ExecStart='):
            output.extend(credential_lines)
    return '\n'.join(output) + '\n'


def plan(templates, selected_namespace, launcher, package_sha256, reviewed_profile,
         public_generation, backend_generation, envelope_sha256, *, proof_broker=False):
    """Bind exact signed templates to fixed secondary paths and reviewed bytes.

    Inputs represent already reviewed authority but this compiler grants none.
    The Root observer must verify actual package/file/unit/socket/credential and
    public TLS evidence before independently constructing an activation witness.
    """
    if (type(selected_namespace) is not SecondaryHttpsNamespace or selected_namespace != namespace(NAME)
            or type(templates) is not dict or set(templates) != set(PRIMARY_TEMPLATES)
            or any(type(templates[key]) is not bytes or digest(templates[key]) != value
                   for key, value in PRIMARY_TEMPLATES.items())
            or type(launcher) is not str or not LAUNCHER.fullmatch(launcher)
            or str(PurePosixPath(launcher)) != launcher or len(launcher) > 256
            or not all(hash_value(value) for value in
                       (package_sha256, public_generation, backend_generation, envelope_sha256))
            or public_generation == backend_generation or type(proof_broker) is not bool):
        fail()
    ns = selected_namespace
    if credentials.DIRECTORY != f'/run/credentials/{ns.service}':
        fail()
    public = profile(reviewed_profile)
    port = urlsplit(public['origin']).port
    if (loopback_ingress(public['origin']) != TAILSCALE_INGRESS or public['bind'] != TAILSCALE_BIND
            or public['allow'] != '127.0.0.0/8' or public['upstreamPort'] == LOCAL_UPSTREAM_PORT):
        fail()
    argv = ['/usr/bin/python3', '-I', '-B', launcher, DISPATCH]
    bundle = ns.state / 'credential-bundles' / envelope_sha256
    sources = {key: str(bundle / key) for key in credentials.CREDENTIALS}
    credential_lines = [f'LoadCredential={key}:{value}' for key, value in sources.items()]
    primary_service, primary_socket = tuple(PRIMARY_TEMPLATES)
    service_profile = _profile(templates[primary_service])['Service']
    protected = service_profile['InaccessiblePaths'][0] + ' -/etc/orbis-sentinel -' + str(ns.state)
    service = _replace(templates[primary_service], {
        'Description=Orbis Sentinel independent recovery HTTPS transport':
            'Description=Orbis Sentinel separate secondary recovery HTTPS transport',
        f'Requires={primary_socket}': f'Requires={ns.socket}',
        f'After={primary_socket}': f'After={ns.socket}',
        'User=orbis-sentinel-https': 'User=' + ns.principal,
        'Group=orbis-sentinel-https': 'Group=' + ns.principal,
        'EnvironmentFile=/etc/orbis-sentinel/recovery-https.env': None,
        'ExecStart=/usr/bin/python3 -I ${ORBIS_SENTINEL_EDGE_RUNTIME} --recovery-https-edge':
            'ExecStart=' + ' '.join(argv),
        'RestrictAddressFamilies=AF_INET': 'RestrictAddressFamilies=' + ('AF_INET AF_UNIX' if proof_broker else 'AF_INET'),
        'InaccessiblePaths=' + service_profile['InaccessiblePaths'][0]: 'InaccessiblePaths=' + protected,
    }, credential_lines)
    # Hide host runtime/data socket namespaces. Re-expose only the manager's
    # already prepared sealed credentials and the optional dedicated broker directory.
    broker = proof.broker_contract() if proof_broker else None
    visible = [credentials.DIRECTORY]
    if broker is not None:
        visible.append(broker['directory'])
        service += 'SupplementaryGroups=' + broker['group'] + '\n'
    service += 'TemporaryFileSystem=/run:ro /var:ro\nBindReadOnlyPaths=' + ' '.join(visible) + '\n'
    socket = _replace(templates[primary_socket], {
        'Description=Orbis Sentinel independent HTTPS socket': 'Description=Orbis Sentinel secondary HTTPS socket',
        f'Service={primary_service}': f'Service={ns.service}',
        'FileDescriptorName=recovery-https': 'FileDescriptorName=' + ns.descriptor,
    })
    listen = f'{public["bind"]}:{port}'
    drop_in = ('[Socket]\nListenStream=' + listen + '\nIPAddressAllow=127.0.0.0/8\n'
               'FreeBind=no\nReusePort=no\n')
    rendered = {f'{UNIT_DIRECTORY}/{ns.service}': service, f'{UNIT_DIRECTORY}/{ns.socket}': socket,
                f'{UNIT_DIRECTORY}/{ns.socket}.d/{DROP_IN}': drop_in}
    for body in rendered.values():
        _profile(body.encode('ascii'))
    files = {path: {'mode': 0o644, 'body': body, 'sha256': digest(body.encode('ascii'))}
             for path, body in rendered.items()}
    expected_service = {
        'LoadState': 'loaded', 'FragmentPath': f'{UNIT_DIRECTORY}/{ns.service}', 'DropInPaths': '',
        'NeedDaemonReload': 'no', 'DynamicUser': 'yes', 'User': ns.principal, 'Group': ns.principal,
        'NoNewPrivileges': 'yes', 'CapabilityBoundingSet': '', 'ProtectSystem': 'strict', 'ProtectHome': 'yes',
        'RestrictAddressFamilies': 'AF_INET AF_UNIX' if proof_broker else 'AF_INET',
        'SupplementaryGroups': broker['group'] if broker is not None else '',
    }
    expected_socket = {
        'LoadState': 'loaded', 'FragmentPath': f'{UNIT_DIRECTORY}/{ns.socket}',
        'DropInPaths': f'{UNIT_DIRECTORY}/{ns.socket}.d/{DROP_IN}', 'NeedDaemonReload': 'no',
        'Listen': listen + ' (Stream)', 'Accept': 'no', 'FileDescriptorName': ns.descriptor,
    }
    return {
        'schema': SCHEMA, 'templateSource': SIGNED_SOURCE,
        'namespace': {name: str(value) for name, value in asdict(ns).items()},
        'package': {'launcher': launcher, 'sha256': package_sha256}, 'profileSha256': digest(reviewed_profile),
        'publicGeneration': public_generation, 'backendGeneration': backend_generation,
        'envelopeSha256': envelope_sha256,
        'listen': {'address': public['bind'], 'port': port, 'allow': public['allow'], 'backendPort': public['upstreamPort']},
        'descriptorName': ns.descriptor, 'credentialDirectory': credentials.DIRECTORY,
        'credentialSources': sources, 'proofBroker': broker,
        'execStart': argv, 'files': files, 'expectedService': expected_service, 'expectedSocket': expected_socket,
        'activationAuthorized': False, 'automaticStart': False,
    }
