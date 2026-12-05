"""Read-only qualification of a dedicated Tailscale recovery node."""

from contextlib import ExitStack, closing, contextmanager
import errno
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from ipaddress import ip_address, ip_network
import os
from pathlib import Path
import re
import select
import socket
import ssl
import stat
import struct
import time
from urllib.parse import quote, urlencode, urlsplit

from .bootstrap_source import PrivateDirectory, PrivateFile, decode, digest, encoded, hash_value
from .recovery_https_edge import TAILSCALE_BIND as FALLBACK_LOOPBACK
from .recovery_https_install import EdgeSystem, held_public_edge, held_tailscale_public_edge
from .recovery_tailscale_units import RELAY_FD_NAME


SCHEMA = 'orbis.sentinel-recovery-tailscale-verification.v1'
GATED_SCHEMA = 'orbis.sentinel-recovery-tailscale-verification.v2'
RESULT = 'orbis.sentinel-recovery-tailscale-observation.v1'
SOCKET_DIR = Path('/run/orbis-sentinel-tailscale')
LOOPBACK = '127.0.0.1'
LOCAL_API = 'local-tailscaled.sock'
POLICY_API = 'api.tailscale.com'
TCP_NETS = (ip_network('100.64.0.0/10'), ip_network('fd7a:115c:a1e0::/48'))
TAG = re.compile(r'tag:[a-zA-Z][a-zA-Z0-9-]{0,62}\Z')
SERVICE = re.compile(r'svc:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
LOGIN = re.compile(r'[a-zA-Z0-9_+.%-]+@[a-zA-Z0-9][a-zA-Z0-9.-]*\Z')
TAILNET = re.compile(r'[A-Za-z0-9][A-Za-z0-9@._+-]{0,252}\Z')
NODE_ID = re.compile(r'[A-Za-z0-9_-]{1,128}\Z')
NODE_KEY = re.compile(r'nodekey:[a-f0-9]{64}\Z')
POLICY_CREDENTIAL_VALUE = re.compile(r'[A-Za-z0-9_.~+/-]{16,4096}=*\Z')
POLICY_SCOPES = ('policy_file:read', 'devices:core:read', 'devices:posture_attributes:read')
POLICY_FIELDS = frozenset({
    'acls', 'grants', 'groups', 'hosts', 'ipsets', 'nodeAttrs', 'postures', 'defaultSrcPosture',
    'ssh', 'tests', 'sshTests', 'tagOwners', 'autoApprovers', 'derpMap', 'disableIPv4', 'attrConfig',
    'oneCGNATRoute', 'randomizeClientPort',
})
MAX_POLICY = 1024 * 1024
MAX_LOCAL = 128 * 1024
TIMEOUT = 4
CERTIFICATE_TIMEOUT = 65
MAX_CERTIFICATE_PAIR = 16384
CERTIFICATE_PEM = b'-----BEGIN CERTIFICATE-----'
PRIVATE_KEY_PEM = re.compile(
    rb'-----BEGIN ((?:RSA |EC )?PRIVATE KEY)-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+-----END \1-----\r?\n')
RELAY_BUFFER = 65536
RELAY_LIMIT = 1024 * 1024
RELAY_SECONDS = 20


class CurrentPeerStatusUnavailable(ValueError):
    """The bounded current network map response could not be read."""


def _refuse(message):
    raise ValueError(message) from None


def _matches(pattern, value):
    return type(value) is str and len(value) <= 253 and pattern.fullmatch(value) is not None


def _mapping(value):
    if type(value) is not dict:
        _refuse('Malformed Tailscale policy or status.')
    return value


def _strings(value):
    if (type(value) is not list or not 0 < len(value) <= 4096
            or any(type(item) is not str or not 0 < len(item) <= 4096 for item in value)):
        _refuse('Malformed Tailscale policy or status.')
    return value


def _array(value):
    if type(value) is not list or len(value) > 4096:
        _refuse('Malformed Tailscale policy or status.')
    return value


def _logins(value):
    names = _strings(value)
    if len(names) > 32 or len(set(names)) != len(names) or not all(_matches(LOGIN, name) for name in names):
        _refuse('Specify individual Tailscale logins for recovery verification.')
    return frozenset(names)


def _address_hits(selector, addresses):
    if '%' in selector:
        return None
    try:
        network = ip_network(selector, strict=True)
    except ValueError:
        return None
    # Consider the IPv4 equivalent of a mapped IPv6 selector as well.
    mapped = ip_network('::ffff:0:0/96')
    return any(address in network or (
        address.version == 4 and network.version == 6 and network.overlaps(mapped)
        and ip_address('::ffff:' + str(address)) in network
    ) for address in addresses)


def _destination_hits(target, addresses, tag, hosts):
    if target == 'autogroup:internet':
        return False
    if _matches(TAG, target):
        return target.lower() == tag.lower()
    selector = hosts.get(target, target)
    if type(selector) is str:
        result = _address_hits(selector, addresses)
        if result is not None:
            return result
    # Wildcards, identity selectors, IP sets and unfamiliar selectors may match.
    return True


def _ports_hit(spec, port):
    if spec == '*':
        return True
    includes = False
    for span in spec.split(','):
        if not re.fullmatch(r'[0-9]{1,5}(?:-[0-9]{1,5})?', span):
            _refuse('Unsupported Tailscale port selector.')
        low, dash, high = span.partition('-')
        first, last = int(low), int(high if dash else low)
        if not 0 <= first <= last <= 65535:
            _refuse('Unsupported Tailscale port selector.')
        includes |= first <= port <= last
    return includes


def _grant_tcp_hits(spec, port):
    if spec == '*':
        return True
    protocol, delimiter, ports = spec.partition(':')
    if not delimiter:
        _refuse('Unsupported Tailscale grant protocol.')
    if protocol in ('*', 'tcp', '6'):
        return _ports_hit(ports, port)
    if protocol in ('udp', '17', 'icmp', 'icmpv4', 'icmpv6', '1', '58'):
        return False
    # Count unknown IP protocols conservatively.
    return _ports_hit(ports, port)


def _acl_destinations(rule, port):
    protocol = rule.get('proto', '')
    if type(protocol) is not str or rule.get('action') != 'accept':
        _refuse('Unsupported Tailscale ACL.')
    if protocol in ('udp', '17', 'icmp', 'icmpv4', 'icmpv6', '1', '58'):
        return ()
    destinations = []
    for value in _strings(rule.get('dst')):
        target, delimiter, ports = value.rpartition(':')
        if not delimiter or not target:
            _refuse('Unsupported Tailscale ACL destination.')
        if _ports_hit(ports, port):
            destinations.append(target[1:-1] if target.startswith('[') and target.endswith(']') else target)
    return destinations


def _source_logins(sources, groups):
    logins = set()
    for source in _strings(sources):
        if _matches(LOGIN, source):
            logins.add(source)
        elif source.startswith('group:') and source in groups:
            logins.update(_logins(groups[source]))
        else:
            _refuse('A recovery rule allows sources other than individual designated logins.')
    return logins


def verify_policy(policy, *, addresses, tag, port, administrators):
    """Establish an upper bound on who can reach this node's recovery port."""
    policy = _mapping(policy)
    if set(policy) - POLICY_FIELDS or not {'grants', 'acls'}.intersection(policy):
        _refuse('The active tailnet policy uses unsupported access controls.')
    groups = _mapping(policy.get('groups', {}))
    hosts = _mapping(policy.get('hosts', {}))
    allowed = set()
    for section, fields in (
            ('grants', {'src', 'dst', 'via', 'ip', 'app', 'srcPosture'}),
            ('acls', {'action', 'src', 'dst', 'proto', 'srcPosture'})):
        for rule in _array(policy.get(section, [])):
            if set(_mapping(rule)) - fields:
                _refuse('The active tailnet policy uses an unsupported access rule.')
            if section == 'grants':
                if 'ip' not in rule and 'app' in rule:
                    continue
                if not any(_grant_tcp_hits(spec, port) for spec in _strings(rule.get('ip'))):
                    continue
                # Exact Service names select their TailVIPs in grants. A
                # dedicated recovery node serves only its own node addresses.
                destinations = (target for target in _strings(rule.get('dst'))
                                if not _matches(SERVICE, target) or target in hosts)
            else:
                destinations = _acl_destinations(rule, port)
            if any(_destination_hits(target, addresses, tag, hosts) for target in destinations):
                allowed.update(_source_logins(rule.get('src'), groups))
    if allowed != administrators:
        _refuse('The active tailnet policy does not restrict recovery to the designated administrators.')
    for attribute in _array(policy.get('nodeAttrs', [])):
        attributes = _mapping(attribute).get('attr', [])
        if attributes and any(_funnel_capability(value) for value in _strings(attributes)):
            if any(_destination_hits(target, addresses, tag, hosts) for target in _strings(attribute.get('target'))):
                _refuse('The active tailnet policy permits Funnel on the recovery node.')


def _funnel_capability(value):
    return value.startswith(('funnel', 'https://tailscale.com/cap/funnel', 'https://tailscale.com/cap/ingress'))


def _check_configuration(body):
    value = decode(body)
    fields = {'schema', 'tailnet', 'nodeId', 'tag', 'administrators', 'denied', 'installationId', 'edge'}
    if value.get('schema') == GATED_SCHEMA:
        fields |= {'administratorIds', 'relayPort'}
    if (set(value) != fields or value['schema'] not in (SCHEMA, GATED_SCHEMA)
            or not _matches(TAILNET, value['tailnet'])
            or not _matches(NODE_ID, value['nodeId']) or not _matches(TAG, value['tag'])
            or not hash_value(value['installationId'])):
        _refuse('Invalid protected Tailscale recovery verification input.')
    reference = _mapping(value['edge'])
    if (set(reference) != {'generation', 'receiptSha256', 'certificateSha256', 'profileSha256'}
            or not all(hash_value(item) for item in reference.values())):
        _refuse('Supply the selected recovery HTTPS transport receipt.')
    administrators, denied = _logins(value['administrators']), _logins(value['denied'])
    if administrators.intersection(denied):
        _refuse('Recovery administrator and negative control logins must be distinct.')
    if value['schema'] == GATED_SCHEMA:
        ids = _mapping(value['administratorIds'])
        if (set(ids) != administrators or any(not _user_id(user_id) for user_id in ids.values())
                or len(set(ids.values())) != len(ids)
                or type(value['relayPort']) is not int or not 1024 <= value['relayPort'] <= 65535):
            _refuse('Supply distinct Tailscale administrator IDs and a dedicated relay port.')
    return value, administrators, denied


def _user_id(value):
    return type(value) is int and 0 < value <= 2**63 - 1


def _relay_port(value):
    return type(value) is int and 1024 <= value <= 65535


def validate_transport_binding(binding, profile):
    """Constrain the independently reviewed TLS generation to a dedicated node."""
    origin = urlsplit(profile['origin'])
    if (set(_mapping(binding)) != {'tailnet', 'nodeId', 'tag', 'relayPort'}
            or not _matches(TAILNET, binding['tailnet']) or not _matches(NODE_ID, binding['nodeId'])
            or not _matches(TAG, binding['tag']) or not _relay_port(binding['relayPort'])
            or binding['relayPort'] in (origin.port, profile['upstreamPort'])
            or profile['bind'] != FALLBACK_LOOPBACK or not origin.hostname.endswith('.ts.net')
            or len(origin.hostname.split('.')) != 4):
        _refuse('The retained TLS generation requires a dedicated Tailscale hostname and fallback socket.')


def verify_transport_binding(binding, profile):
    validate_transport_binding(binding, profile)
    origin = urlsplit(profile['origin'])
    with PrivateDirectory(SOCKET_DIR) as daemon:
        _observe_node(daemon, {**binding, 'schema': GATED_SCHEMA}, origin.hostname, origin.port)
        daemon.verify()


def _node_details(info, config, hostname):
    self = _mapping(info.get('Self'))
    tailnet = _mapping(info.get('CurrentTailnet'))
    suffix = tailnet.get('MagicDNSSuffix', '')
    if (info.get('BackendState') != 'Running' or info.get('TUN') is not False
            or info.get('AuthURL') != '' or info.get('HaveNodeKey') is not True
            or self.get('Online') is not True or self.get('Expired', False) is not False
            or info.get('ExitNodeStatus') is not None
            or self.get('ID') != config['nodeId'] or self.get('Tags') != [config['tag']]
            or not _matches(NODE_KEY, self.get('PublicKey'))
            or self.get('DNSName') != hostname + '.' or hostname not in _strings(info.get('CertDomains'))
            or tailnet.get('Name') != config['tailnet'] or tailnet.get('MagicDNSEnabled') is not True
            or not _matches(TAILNET, suffix) or not suffix.endswith('.ts.net')
            or not hostname.endswith('.' + suffix) or '.' in hostname[:-(len(suffix) + 1)]):
        _refuse('The dedicated Tailscale recovery node is not ready.')
    for capabilities in (_mapping(self.get('CapMap', {})), _array(self.get('Capabilities', []))):
        if any(type(value) is not str or _funnel_capability(value) for value in capabilities):
            _refuse('The dedicated Tailscale recovery node permits Funnel.')
    values = _strings(info.get('TailscaleIPs'))
    if values != _strings(self.get('TailscaleIPs')) or len(values) > 2:
        _refuse('The dedicated Tailscale recovery node has ambiguous addresses.')
    addresses = frozenset(ip_address(value) for value in values)
    if (len(addresses) != len(values) or len({address.version for address in addresses}) != len(addresses)
            or any(address.version == 6 and address.scope_id is not None for address in addresses)
            or any(not any(address in network for network in TCP_NETS) for address in addresses)):
        _refuse('The dedicated Tailscale recovery node address is outside Tailscale.')
    return addresses, self['PublicKey']


def _check_serve(config, port, *, relay_port=None):
    config = _mapping(config)
    if (not {'TCP'} <= set(config) <= {'TCP', 'Web', 'Services', 'Foreground', 'AllowFunnel'}
            or any(config.get(key) not in (None, {}) for key in ('Web', 'Services', 'Foreground', 'AllowFunnel'))):
        _refuse('Tailscale Serve has additional, untrusted or public forwarding.')
    handlers = _mapping(config['TCP'])
    if set(handlers) != {str(port)}:
        _refuse('Tailscale Serve must forward exactly the selected HTTPS port.')
    handler = _mapping(handlers[str(port)])
    proxy = handler.get('ProxyProtocol', 0)
    target = relay_port if relay_port is not None else port
    if (set(handler) - {'TCPForward', 'ProxyProtocol'} or type(proxy) is not int or proxy != 0
            or handler.get('TCPForward') != f'{LOOPBACK}:{target}'):
        _refuse('Tailscale Serve must pass TLS through to the selected loopback listener.')


class _LocalConnection(HTTPConnection):
    def __init__(self, directory, *, timeout=TIMEOUT):
        super().__init__(LOCAL_API, timeout=timeout)
        self.path = directory.path / 'tailscaled.sock'
        self.directory = directory
        self.identity = None

    def connect(self):
        self.directory.verify()
        original = self.path.lstat()
        if not stat.S_ISSOCK(original.st_mode) or original.st_uid != 0:
            _refuse('Tailscale LocalAPI requires a protected Root-owned Unix socket.')
        with closing(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)) as connection:
            connection.settimeout(self.timeout)
            connection.connect(str(self.path))
            pid, uid, _ = struct.unpack('3i', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid != 0 or pid <= 1 or not os.path.samestat(original, self.path.lstat()):
                _refuse('Tailscale LocalAPI peer could not be verified.')
            self.directory.verify()
            self.identity = (original.st_dev, original.st_ino, pid)
            self.sock = connection.dup()


def _request(connection, method, path, *, headers, limit, body=None):
    with closing(connection):
        connection.request(method, path, body=body, headers=headers)
        with connection.getresponse() as response:
            if response.status != 200:
                _refuse('Tailscale verification did not receive a successful API response.')
            value = response.read(limit + 1)
            if len(value) > limit:
                _refuse('Tailscale verification received an oversized API response.')
            return value, response.getheader('ETag')


def _local(directory, endpoint):
    connection = _LocalConnection(directory)
    body, _ = _request(connection, 'GET', '/localapi/v0/' + endpoint,
                       headers={'Sec-Tailscale': 'localapi', 'Accept': 'application/json'}, limit=MAX_LOCAL)
    if endpoint == 'serve-config' and body.strip(b' \t\r\n') == b'null':
        return None, connection.identity
    return decode(body), connection.identity


def split_certificate_pair(body):
    if type(body) is not bytes or not 0 < len(body) <= MAX_CERTIFICATE_PAIR:
        _refuse('The dedicated recovery certificate response is invalid.')
    key, marker, certificates = body.partition(CERTIFICATE_PEM)
    if not marker or not PRIVATE_KEY_PEM.fullmatch(key) or b' PRIVATE KEY-----' in certificates:
        _refuse('The dedicated recovery certificate response is invalid.')
    return marker + certificates, key


def _node_observation_sha256(node_id, addresses, key):
    return digest(encoded({'nodeId': node_id, 'addresses': sorted(map(str, addresses)), 'key': key}))


def request_recovery_certificate(binding, profile, *, expected_node_sha256=None, expected_peer_pid=None):
    """Obtain the one exact MagicDNS certificate from the reviewed recovery daemon."""
    validate_transport_binding(binding, profile)
    origin = urlsplit(profile['origin'])
    config = {**binding, 'schema': GATED_SCHEMA}
    try:
        with PrivateDirectory(SOCKET_DIR) as daemon:
            before = _observe_node(daemon, config, origin.hostname, origin.port)
            peer, addresses, key = before
            if expected_peer_pid is not None and peer[2] != expected_peer_pid:
                _refuse('The certificate request did not reach the approved Tailscale recovery daemon.')
            if (expected_node_sha256 is not None
                    and _node_observation_sha256(config['nodeId'], addresses, key) != expected_node_sha256):
                _refuse('The approved Tailscale recovery node identity changed before requesting a certificate.')
            connection = _LocalConnection(daemon, timeout=CERTIFICATE_TIMEOUT)
            route = '/localapi/v0/cert/' + quote(origin.hostname, safe='') + '?type=pair&min_validity=168h'
            body, _ = _request(connection, 'GET', route,
                               headers={'Sec-Tailscale': 'localapi', 'Accept': 'application/x-pem-file'},
                               limit=MAX_CERTIFICATE_PAIR)
            if connection.identity != peer or _observe_node(daemon, config, origin.hostname, origin.port) != before:
                _refuse('The dedicated Tailscale recovery daemon changed during certificate issuance.')
            daemon.verify()
            split_certificate_pair(body)
            return body
    except HTTPException:
        _refuse('The dedicated Tailscale recovery certificate could not be read.')


def _observe_node(directory, config, hostname, port):
    status, status_peer = _local(directory, 'status?peers=false')
    serve, serve_peer = _local(directory, 'serve-config')
    if status_peer != serve_peer:
        _refuse('The dedicated Tailscale recovery daemon changed.')
    addresses, node_key = _node_details(status, config, hostname)
    _check_serve(serve, port, relay_port=config.get('relayPort'))
    if config.get('schema') == GATED_SCHEMA:
        prefs, prefs_peer = _local(directory, 'prefs')
        if status_peer != prefs_peer:
            _refuse('The dedicated Tailscale recovery daemon changed.')
        _check_dedicated_preferences(prefs)
    return status_peer, addresses, node_key


def _check_dedicated_preferences(prefs):
    if (prefs.get('ControlURL') not in ('https://controlplane.tailscale.com', 'https://login.tailscale.com')
            or prefs.get('WantRunning') is not True or prefs.get('LoggedOut') is not False
            or any(prefs.get(flag) is not False for flag in ('RouteAll', 'CorpDNS', 'RunSSH', 'RunWebClient'))
            or prefs.get('OperatorUser') not in (None, '')
            or any(prefs.get(item) not in (None, []) for item in ('AdvertiseRoutes', 'AdvertiseServices'))
            or _mapping(prefs.get('AppConnector', {})).get('Advertise', False) is not False):
        _refuse('The dedicated recovery daemon must not provide alternate routing or administration.')


def _approved_peer(response, identities, self_key, hostname, *, verify_current=None):
    node = _mapping(response.get('Node'))
    user = _mapping(response.get('UserProfile'))
    login, user_id = user.get('LoginName'), user.get('ID')
    node_key = node.get('Key')
    name = node.get('Name')
    omitted_authorization = 'MachineAuthorized' not in node
    _, suffix = hostname.split('.', 1)
    if (not _matches(LOGIN, login) or not _user_id(user_id) or identities.get(login) != user_id
            or not _user_id(node.get('User')) or node['User'] != user_id
            or not _matches(NODE_KEY, node_key) or node_key == self_key
            or not _matches(NODE_ID, node.get('StableID'))
            or type(name) is not str or not name.endswith('.' + suffix + '.')
            or node.get('Tags') not in (None, []) or node.get('Sharer', 0) != 0
            or node.get('Expired', False) is not False
            or (verify_current is None if omitted_authorization else node['MachineAuthorized'] is not True)
            or node.get('UnsignedPeerAPIOnly', False) is not False):
        _refuse('The current Tailscale peer is outside the recovery admission.')
    addresses = set()
    for address in _strings(node.get('Addresses')):
        network = ip_network(address, strict=True)
        if network.num_addresses != 1 or not any(network.network_address in tailnet for tailnet in TCP_NETS):
            _refuse('Tailscale did not supply an authenticated private peer address.')
        addresses.add(network.network_address)
    if omitted_authorization:
        if (len(addresses) != len(node['Addresses']) or len(addresses) > 2
                or len({address.version for address in addresses}) != len(addresses)
                or any(address.version == 6 and address.scope_id is not None for address in addresses)):
            _refuse('Tailscale supplied ambiguous private peer addresses.')
        verify_current(node, user, addresses)


def _require_current_peer(status, node, user, addresses):
    key, identity = node['Key'], user['ID']
    peer = _mapping(_mapping(status.get('Peer')).get(key))
    login = _mapping(_mapping(status.get('User')).get(str(identity)))
    values = _strings(peer.get('TailscaleIPs'))
    current = {ip_address(address) for address in values}
    if (peer.get('InNetworkMap') is not True or peer.get('Online') is not True
            or peer.get('InMagicSock') is not True or peer.get('Expired', False) is not False
            or peer.get('ID') != node['StableID'] or peer.get('PublicKey') != key or peer.get('DNSName') != node['Name']
            or not _user_id(peer.get('UserID')) or peer['UserID'] != identity
            or not _user_id(login.get('ID')) or login['ID'] != identity or login.get('LoginName') != user['LoginName']
            or peer.get('Tags') not in (None, []) or peer.get('ShareeNode', False) is not False
            or peer.get('AltSharerUserID', 0) != 0 or peer.get('UnsignedPeerAPIOnly', False) is not False
            or len(current) != len(values) or current != addresses):
        _refuse('The Tailscale peer is outside the current approved network map.')


def _selected_origin(edge, config):
    current = edge.request['profile']
    origin = urlsplit(current['origin'])
    address = FALLBACK_LOOPBACK if config['schema'] == GATED_SCHEMA else LOOPBACK
    if current['bind'] != address or edge.request['mode'] != 'import':
        _refuse('Tailscale recovery requires the selected trusted loopback HTTPS transport.')
    relay_port = config.get('relayPort')
    if relay_port is not None and relay_port in (origin.port, current.get('upstreamPort')):
        _refuse('The remote relay and local recovery endpoints must be distinct.')
    if config['schema'] == GATED_SCHEMA and edge.request.get('tailscale') != {
            key: config[key] for key in ('tailnet', 'nodeId', 'tag', 'relayPort')}:
        _refuse('The remote relay does not match the retained Tailscale transport.')
    return origin


def _relay_tuple(connection, relay_port):
    if (connection.family != socket.AF_INET or connection.type != socket.SOCK_STREAM
            or connection.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
            or connection.getsockname() != (LOOPBACK, relay_port)):
        _refuse('Tailscale admission requires the dedicated accepted loopback socket.')
    client, port = connection.getpeername()
    if not ip_address(client).is_loopback or not 0 < port <= 65535:
        _refuse('The recovery relay peer is outside loopback.')
    return client, port


def _tcp_endpoint(address):
    host, port = address
    return socket.inet_aton(host)[::-1].hex().upper().encode('ascii') + f':{port:04X}'.encode('ascii')


def _daemon_tcp_inode(body, source, destination):
    if len(body) > MAX_POLICY:
        _refuse('The current daemon TCP table exceeds its supported size.')
    pair = (_tcp_endpoint(source), _tcp_endpoint(destination))
    rows = [line.split() for line in body.splitlines()[1:]]
    matches = [row for row in rows if tuple(row[1:3]) == pair]
    if (len(matches) != 1 or len(matches[0]) < 10 or matches[0][3] != b'01'
            or matches[0][7] != b'0' or not re.fullmatch(rb'[1-9][0-9]{0,19}', matches[0][9])):
        _refuse('The current daemon has no established relay-side TCP socket.')
    return matches[0][9].decode('ascii')


def _require_daemon_socket(pid, source, destination):
    """Tie the peer tuple to the process answering the protected LocalAPI."""
    path = Path('/proc') / str(pid)
    with ExitStack() as resources:
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        resources.callback(os.close, descriptor)
        identity = os.fstat(descriptor)
        if identity.st_uid != 0:
            _refuse('The recovery daemon process is not Root-owned.')
        table = os.open('net/tcp', os.O_RDONLY | os.O_CLOEXEC, dir_fd=descriptor)
        with os.fdopen(table, 'rb') as body:
            inode = _daemon_tcp_inode(body.read(MAX_POLICY + 1), source, destination)
        fd_dir = os.open('fd', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=descriptor)
        resources.callback(os.close, fd_dir)
        names = os.listdir(fd_dir)
        if len(names) > 4096:
            _refuse('The recovery daemon descriptor table exceeds its supported size.')
        for name in names:
            try:
                link = os.readlink(name, dir_fd=fd_dir)
            except FileNotFoundError:
                continue
            if link == f'socket:[{inode}]' and os.path.samestat(identity, path.lstat()):
                return
        _refuse('The accepted relay connection is not owned by the recovery daemon.')


def _authorize_connection(connection, daemon, config, origin, *, native_secondary=False):
    peer_tuple = _relay_tuple(connection, config['relayPort'])
    # Raw Serve registers the native tuple before forwarding any client bytes.
    connection.settimeout(3)
    if not connection.recv(1, socket.MSG_PEEK):
        _refuse('The Tailscale peer closed before admission.')
    observed = _observe_node(daemon, config, origin.hostname, origin.port)
    _require_daemon_socket(observed[0][2], peer_tuple, connection.getsockname())
    endpoint = 'whois?' + urlencode({'proto': 'tcp', 'addr': f'{peer_tuple[0]}:{peer_tuple[1]}'})
    whois, serving_daemon = _local(daemon, endpoint)
    if serving_daemon != observed[0]:
        _refuse('The Tailscale daemon changed during peer admission.')

    def verify_current(node, user, addresses):
        # Some provider netmaps omit the legacy MachineAuthorized boolean.
        # An actual vendor-owned TCP flow must still match a current active peer.
        try:
            status, status_daemon = _local(daemon, 'status?peers=true')
        except (OSError, ValueError, HTTPException):
            raise CurrentPeerStatusUnavailable from None
        if status_daemon != observed[0] or _node_details(status, config, origin.hostname) != observed[1:]:
            _refuse('The Tailscale daemon changed during peer admission.')
        _require_current_peer(status, node, user, addresses)
        _require_daemon_socket(status_daemon[2], peer_tuple, connection.getsockname())

    _approved_peer(whois, config['administratorIds'], observed[2], origin.hostname,
                   verify_current=verify_current if native_secondary and config['schema'] == GATED_SCHEMA else None)
    if _relay_tuple(connection, config['relayPort']) != peer_tuple:
        _refuse('The recovery relay peer changed during admission.')


@contextmanager
def inherited_connection(*, native_accept=False):
    # systemd labels the accepted connection for each Accept=yes instance.
    expected_name = 'connection' if native_accept else RELAY_FD_NAME
    if (os.environ.get('LISTEN_PID') != str(os.getpid()) or os.environ.get('LISTEN_FDS') != '1'
            or os.environ.get('LISTEN_FDNAMES') != expected_name):
        _refuse('Supply the dedicated systemd-accepted Tailscale recovery socket.')
    for name in ('LISTEN_PID', 'LISTEN_FDS', 'LISTEN_FDNAMES'):
        os.environ.pop(name)
    os.set_inheritable(3, False)
    with socket.socket(fileno=3) as connection:
        yield connection


def admit(inputs, connection, *, verify_package):
    """Prove the transport and peer while the attested package and profile are held."""
    with (PrivateDirectory(inputs) as directory,
          PrivateFile(directory, 'verification.json', 16384) as request,
          PrivateDirectory(SOCKET_DIR) as daemon):
        config, _, _ = _check_configuration(request.body)
        if config['schema'] != GATED_SCHEMA:
            _refuse('Tailscale recovery admission requires a reviewed separate relay.')
        with held_tailscale_public_edge(config['edge'], config['installationId'], verify_package) as edge:
            origin = _selected_origin(edge, config)
            system = EdgeSystem()
            system.observe_socket(edge.package, edge.request, active=True)
            _authorize_connection(connection, daemon, config, origin)
            system.observe_socket(edge.package, edge.request, active=True)
            request.verify()
            daemon.verify()
            return origin.port


def _pipe(client, upstream, deadline):
    """Bound both directions while preserving TCP half-closes and opaque TLS bytes."""
    opposite = {client: upstream, upstream: client}
    pending = {side: bytearray() for side in opposite}
    forwarded = dict.fromkeys(opposite, 0)
    reading = set(opposite)
    writing = set(opposite)
    for side in opposite:
        side.setblocking(False)
    while writing:
        for side in tuple(writing):
            if opposite[side] not in reading and not pending[side]:
                try:
                    side.shutdown(socket.SHUT_WR)
                except OSError as error:
                    if error.errno != errno.ENOTCONN:
                        raise
                    # Linux can complete the peer close before shutdown sees it.
                    reading.discard(side)
                writing.remove(side)
        if not writing:
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('Recovery relay timed out.')
        reads = [side for side in reading if len(pending[opposite[side]]) < RELAY_BUFFER]
        writes = [side for side in writing if pending[side]]
        readable, writable, _ = select.select(reads, writes, (), remaining)
        for side in readable:
            target = opposite[side]
            chunk = side.recv(RELAY_BUFFER - len(pending[target]))
            if not chunk:
                reading.remove(side)
                continue
            forwarded[target] += len(chunk)
            if forwarded[target] > RELAY_LIMIT:
                _refuse('Recovery relay exceeded its byte limit.')
            pending[target].extend(chunk)
        for side in writable:
            count = side.send(pending[side])
            if count == 0:
                _refuse('Recovery relay could not write its pending bytes.')
            del pending[side][:count]


def relay(connection, port):
    with socket.create_connection((FALLBACK_LOOPBACK, port), timeout=3) as upstream:
        _pipe(connection, upstream, time.monotonic() + RELAY_SECONDS)


def _control_request(token, action, endpoint, *, limit, body=None):
    return _request(HTTPSConnection(POLICY_API, timeout=TIMEOUT, context=ssl.create_default_context()),
                    action, '/api/v2/' + endpoint, body=body, limit=limit,
                    headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/json',
                             'Content-Type': 'application/json'})


def _policy_credential(body):
    """Read a fixed bearer or issue short-lived tokens within this held verification."""
    value = body.decode('ascii').removesuffix('\n')
    if POLICY_CREDENTIAL_VALUE.fullmatch(value):
        return lambda: value
    try:
        config = decode(body)
    except ValueError:
        _refuse('The protected Tailscale read credential has an invalid shape.')
    if (set(config) != {'clientId', 'clientSecret'} or not _matches(NODE_ID, config['clientId'])
            or type(config['clientSecret']) is not str or not POLICY_CREDENTIAL_VALUE.fullmatch(config['clientSecret'])):
        _refuse('The protected Tailscale read credential has an invalid shape.')
    requested_scope = ' '.join(POLICY_SCOPES)
    form = urlencode({'grant_type': 'client_credentials', 'client_id': config['clientId'],
                      'client_secret': config['clientSecret'], 'scope': requested_scope}).encode('ascii')
    access = None
    renew_at = 0

    def current():
        nonlocal access, renew_at
        now = time.monotonic()
        if access is not None and now < renew_at:
            return access
        raw, _ = _request(HTTPSConnection(POLICY_API, timeout=TIMEOUT, context=ssl.create_default_context()),
                          'POST', '/api/v2/oauth/token', body=form, limit=8192,
                          headers={'Accept': 'application/json', 'Content-Type': 'application/x-www-form-urlencoded'})
        result = decode(raw)
        token = result.get('access_token')
        token_type = result.get('token_type')
        lifetime = result.get('expires_in')
        scope = result.get('scope', requested_scope)
        if (type(token) is not str or not POLICY_CREDENTIAL_VALUE.fullmatch(token)
                or type(token_type) is not str or token_type.casefold() != 'bearer'
                or type(lifetime) is not int or lifetime <= 0
                or type(scope) is not str or set(scope.split()) != set(POLICY_SCOPES)):
            _refuse('Tailscale did not return a scoped recovery-policy credential.')
        access = token
        renew_at = now + min(lifetime, 3600) - 30
        return access

    return current


def _verify_control_node(config, token, hostname, addresses, node_key):
    endpoint = 'device/' + quote(config['nodeId'], safe='')
    body, _ = _control_request(token, 'GET', endpoint, limit=MAX_LOCAL)
    device = decode(body)
    if (device.get('nodeId') != config['nodeId'] or device.get('nodeKey') != node_key
            or device.get('name') not in (hostname, hostname + '.') or device.get('tags') != [config['tag']]
            or device.get('authorized') is not True or device.get('isExternal', False) is not False
            or device.get('isEphemeral', False) is not False or device.get('blocksIncomingConnections', False) is not False
            or frozenset(map(ip_address, _strings(device.get('addresses')))) != addresses):
        _refuse('Tailscale did not confirm the dedicated recovery node identity.')


def _policy_api(tailnet, token, action, body=None):
    endpoint = 'tailnet/' + quote(tailnet, safe='') + '/acl'
    if action == 'POST':
        endpoint += '/validate'
    return _control_request(token, action, endpoint, limit=MAX_POLICY, body=body)


def _policy_source_devices(tailnet, token, logins, recovery_addresses):
    endpoint = 'tailnet/' + quote(tailnet, safe='') + '/devices?fields=all'
    body, _ = _control_request(token, 'GET', endpoint, limit=MAX_POLICY)
    sources = {login: {} for login in logins}
    seen = set()
    for device in _array(decode(body).get('devices')):
        device = _mapping(device)
        addresses = set()
        for value in _array(device.get('addresses', [])):
            if type(value) is not str or '%' in value:
                _refuse('Tailscale supplied an invalid device address.')
            try:
                address = ip_address(value)
            except ValueError:
                _refuse('Tailscale supplied an invalid device address.')
            if address in seen:
                _refuse('Tailscale supplied conflicting device address ownership.')
            seen.add(address)
            addresses.add(address)
        login = device.get('user')
        if (type(login) is not str or login not in logins or device.get('authorized') is not True
                or device.get('isExternal') is not False or device.get('tags') not in (None, [])):
            continue
        identity = (device.get('nodeId'), device.get('nodeKey'))
        if (not _matches(NODE_ID, identity[0]) or not _matches(NODE_KEY, identity[1])
                or addresses.intersection(recovery_addresses)
                or any(not any(address in network for network in TCP_NETS) for address in addresses)):
            _refuse('Tailscale could not confirm the policy test device identity.')
        sources[login].update(dict.fromkeys(addresses, identity))
    return sources


def _verify_active_policy(config, token, addresses, port, administrators, denied):
    tailnet = config['tailnet']
    policy_bytes, etag = _policy_api(tailnet, token, 'GET')
    if not etag:
        _refuse('The active tailnet policy revision could not be verified.')
    verify_policy(decode(policy_bytes), addresses=addresses, tag=config['tag'], port=port,
                  administrators=administrators)
    logins = administrators | denied
    sources = _policy_source_devices(tailnet, token, logins, addresses)
    destinations = {}
    for address in sorted(addresses, key=str):
        destination = f'[{address}]:{port}' if address.version == 6 else f'{address}:{port}'
        destinations.setdefault(address.version, []).append(destination)
    # The provider can pick an IPv4 representative for a login-based test.
    # Bind each source to its verified owner and test only within its IP family.
    tests = []
    for expectation, users in (('accept', administrators), ('deny', denied)):
        for login in sorted(users):
            if not destinations.keys() <= {address.version for address in sources[login]}:
                _refuse('Tailscale could not verify a policy test device for each recovery IP family.')
            for source in sorted(sources[login], key=str):
                if source.version in destinations:
                    tests.append({'src': str(source), 'proto': 'tcp', expectation: destinations[source.version]})
    outcome, _ = _policy_api(tailnet, token, 'POST', encoded(tests))
    if outcome:
        _refuse('The current Tailscale policy failed a recovery access check.')
    if _policy_source_devices(tailnet, token, logins, addresses) != sources:
        _refuse('Tailscale policy test device ownership changed during verification.')
    if _policy_api(tailnet, token, 'GET') != (policy_bytes, etag):
        _refuse('The active tailnet policy changed during verification.')
    return digest(policy_bytes)


@contextmanager
def held_policy_scope(inputs, verify_package, *, gated=False):
    """Hold exact recovery inputs and expose fresh read-only admission checks."""
    with (PrivateDirectory(inputs) as directory,
          PrivateFile(directory, 'verification.json', 16384) as request,
          PrivateFile(directory, 'policy-token', 4096) as credential):
        config, administrators, denied = _check_configuration(request.body)
        if gated and config['schema'] != GATED_SCHEMA:
            _refuse('Tailscale recovery installation requires the reviewed separate relay.')
        get_token = _policy_credential(credential.body)
        retain = held_tailscale_public_edge if config['schema'] == GATED_SCHEMA else held_public_edge
        with retain(config['edge'], config['installationId'], verify_package) as edge:
            origin = _selected_origin(edge, config)
            system = EdgeSystem()

            def verify_inputs():
                request.verify()
                credential.verify()

            def confirm():
                verify_inputs()
                with PrivateDirectory(SOCKET_DIR) as daemon:
                    system.observe_socket(edge.package, edge.request, active=True)
                    edge.probe()
                    observed = _observe_node(daemon, config, origin.hostname, origin.port)
                    _, addresses, node_key = observed
                    token = get_token()
                    _verify_control_node(config, token, origin.hostname, addresses, node_key)
                    policy = _verify_active_policy(config, token, addresses, origin.port, administrators, denied)
                    if observed != _observe_node(daemon, config, origin.hostname, origin.port):
                        _refuse('The dedicated Tailscale recovery route changed during verification.')
                    system.observe_socket(edge.package, edge.request, active=True)
                    edge.probe()
                    verify_inputs()
                    daemon.verify()
                    return policy

            yield config, edge, digest(request.body), confirm, verify_inputs


def run(inputs, *, verify_package):
    """Qualify an existing route without changing Serve, the policy or recovery."""
    with held_policy_scope(inputs, verify_package) as (config, _, _, confirm, _):
        return {'schema': RESULT, 'observed': True, 'policySha256': confirm(),
                'edgeReceiptSha256': config['edge']['receiptSha256']}
