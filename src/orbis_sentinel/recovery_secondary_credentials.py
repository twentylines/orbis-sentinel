"""Receive only a sealed, separately approved secondary edge credential set.

There is no entrypoint or default activation verifier. A staging receipt cannot
authorize these credentials. No file, unit, socket or provider state is changed.
"""

from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, field
import os
import ssl
import stat
import struct
import sys
from urllib.parse import urlsplit

from . import recovery_backend_tls as material, recovery_https_edge as edge, recovery_https_install as retained
from .bootstrap_source import digest, encoded, fail, hash_value
from .writer_journal import seal


DIRECTORY = '/run/credentials/orbis-sentinel-recovery-secondary-https.service'
SCHEMA = 'orbis.sentinel-recovery-secondary-edge-credentials.v1'
CREDENTIALS = {
    'secondary-edge-profile': 2048, 'secondary-edge-chain': 65536, 'secondary-edge-key': 16384,
    'secondary-backend-envelope': 16384, 'secondary-backend-pair': 16384,
    'secondary-backend-ca': 16384, 'secondary-backend-server': 16384,
    'secondary-backend-client': 16384, 'secondary-backend-client-key': 16384,
}
HASH_FIELDS = {
    'activationReceiptSha256', 'approvalSha256', 'publicTrustReceiptSha256',
    'publicGeneration', 'backendGeneration', 'backendPairSha256', 'profileSha256',
    'publicChainSha256', 'publicLeafSha256', 'publicKeySha256', 'backendServerLeafSha256',
    'backendCaFileSha256', 'backendClientLeafSha256', 'backendClientFileSha256', 'backendClientKeySha256',
}
ENVELOPE_FIELDS = HASH_FIELDS | {'schema', 'role', 'phase', 'origin', 'backendAddress', 'backendPort',
                                 'relayPort', 'backendServerName', 'notBeforeSec', 'notAfterSec'}
OWNER_FIELDS = {'schema', 'operationId', 'installationId', 'origin', 'listenPort', 'packageSha256',
                'primaryPredecessorSha256', 'tailscaleBindingSha256', 'profileSha256', 'setupSha256',
                'primaryPairSha256', 'pairId'}


@dataclass(frozen=True)
class SecondaryEdgeActivationProof:
    """Independent, current completed approval/public-trust/activation evidence.

    The no-argument verifier must derive these from protected authority; it must
    never echo this receiver's envelope or accept a staged observer as evidence.
    """

    envelope_sha256: str
    activation_receipt_sha256: str
    approval_sha256: str
    public_trust_receipt_sha256: str


@dataclass(frozen=True)
class ReceivedSecondaryCredentials:
    origin: str
    public_generation: str
    backend_generation: str
    _config: dict = field(repr=False, compare=False)
    _context: object = field(repr=False, compare=False)
    _backend: edge.BackendTLS = field(repr=False, compare=False)
    _verify: object = field(repr=False, compare=False)

    def verify(self):
        self._verify()

    @property
    def config(self):
        self.verify()
        return dict(self._config)

    @property
    def context(self):
        self.verify()
        return self._context

    @property
    def backend(self):
        self.verify()
        return self._backend


def _inventory(directory):
    listing = os.open('.', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
    try:
        return set(os.listdir(listing))
    finally:
        os.close(listing)


def _private_access(descriptor, info, access):
    uid = os.geteuid()
    mode = stat.S_IMODE(info.st_mode)
    if info.st_uid not in (0, uid) or mode & 0o7007 or (mode >> 6) & access != access:
        return False
    if not mode & 0o070:
        return True
    if (sys.platform != 'linux' or uid == 0 or info.st_uid != 0 or info.st_gid != 0
            or mode != access * 0o110):
        return False
    # Linux reflects the extended ACL mask in the group mode bits. systemd's
    # read-only store grants those bits only to the service's named UID.
    undefined_id = 0xffffffff
    entries = ((0x01, access, undefined_id), (0x02, access, uid), (0x04, 0, undefined_id),
               (0x10, access, undefined_id), (0x20, 0, undefined_id))
    systemd_acl = struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *entry) for entry in entries)
    try:
        return os.getxattr(descriptor, 'system.posix_acl_access') == systemd_acl
    except OSError:
        return False


def _directory(directory):
    info = os.fstat(directory)
    if (not stat.S_ISDIR(info.st_mode) or not _private_access(directory, info, 0o5)
            or not os.path.samestat(info, os.lstat(DIRECTORY))
            or not os.fstatvfs(directory).f_flag & os.ST_RDONLY
            or _inventory(directory) != set(CREDENTIALS)):
        fail()
    return seal(info)


def _proof(value):
    if type(value) is not SecondaryEdgeActivationProof or not all(hash_value(item) for item in asdict(value).values()):
        fail()
    return value


def _server_facts(certificate, ca, generation, name):
    material._serial_is(certificate, generation, 'server')
    material._require_extensions(certificate, {
        'Basic Constraints: critical': 'CA:FALSE', 'Key Usage: critical': 'Digital Signature',
        'Extended Key Usage:': 'TLS Web Server Authentication', 'Subject Alternative Name:': 'DNS:' + name,
    })
    before, after = material._validity(certificate)
    material._purpose(certificate, ca, 'sslserver', None)
    public = retained._ssl('pkey', '-pubin', '-outform', 'DER',
                            value=retained._ssl('x509', '-noout', '-pubkey', value=certificate))
    return {'leafSha256': digest(material._certificate(certificate)), 'certificateSha256': digest(certificate),
            'caSha256': digest(material._certificate(ca)), 'caFileSha256': digest(ca),
            'publicKeySha256': digest(public), 'notBeforeSec': before, 'notAfterSec': after}


@contextmanager
def hold_secondary_credentials(verify_activation):
    """Receive a complete readonly systemd set under a separate held verifier.

    The future unprivileged caller must supply a verified activation authority;
    no receipt fields are passed to that verifier. Its context returns a fresh
    observation function, so changed/revoked authority refuses subsequent use.
    """
    edge._privileges(principal=edge.SECONDARY_PRINCIPAL, require_proof_broker=True)
    if not callable(verify_activation) or os.environ.get('CREDENTIALS_DIRECTORY') != DIRECTORY:
        fail()
    alive = False
    with verify_activation() as observe, ExitStack() as resources:
        if not callable(observe):
            fail()
        approved = _proof(observe())
        directory = os.open(DIRECTORY, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        resources.callback(os.close, directory)
        directory_identity = _directory(directory)
        inputs = {}
        identities = {}
        for name, limit in CREDENTIALS.items():
            descriptor, body = edge._credential(directory, name, limit)
            resources.callback(os.close, descriptor)
            info = os.fstat(descriptor)
            if not _private_access(descriptor, info, 0o4):
                fail()
            inputs[name] = descriptor, body
            identities[name] = seal(info)

        def body(name):
            return inputs[name][1]

        envelope = retained._canonical(body('secondary-backend-envelope'))
        if (set(envelope) != ENVELOPE_FIELDS or envelope['schema'] != SCHEMA
                or envelope['role'] != 'secondary' or envelope['phase'] != 'active'
                or not all(hash_value(envelope[key]) for key in HASH_FIELDS)
                or digest(body('secondary-backend-envelope')) != approved.envelope_sha256
                or envelope['activationReceiptSha256'] != approved.activation_receipt_sha256
                or envelope['approvalSha256'] != approved.approval_sha256
                or envelope['publicTrustReceiptSha256'] != approved.public_trust_receipt_sha256):
            fail()
        config = edge.profile(body('secondary-edge-profile'))
        public = urlsplit(config['origin'])
        if (edge.loopback_ingress(config['origin']) != edge.TAILSCALE_INGRESS
                or config['bind'] != edge.TAILSCALE_BIND or config['allow'] != '127.0.0.0/8'
                or envelope['origin'] != config['origin'] or envelope['backendAddress'] != '127.0.0.1'
                or type(envelope['backendPort']) is not int or envelope['backendPort'] != config['upstreamPort']
                or type(envelope['relayPort']) is not int or not 1024 <= envelope['relayPort'] <= 65535
                or envelope['backendPort'] in (edge.LOCAL_UPSTREAM_PORT, public.port, envelope['relayPort'])
                or envelope['relayPort'] in (edge.LOCAL_UPSTREAM_PORT, public.port)
                or envelope['publicGeneration'] == envelope['backendGeneration']
                or envelope['backendServerName'] != material.backend_server_name(envelope['backendGeneration'])):
            fail()
        public_chain, public_key = body('secondary-edge-chain'), body('secondary-edge-key')
        leaf = retained._certificates(public_chain)[0]
        retained._leaf_scope(leaf, public.hostname)
        retained._ssl('x509', '-noout', '-checkend', '86400', value=leaf)
        public_dates = material._validity(leaf)
        actual_public_key = retained._ssl('pkey', '-passin', 'pass:', '-pubout', value=public_key)
        if (envelope['profileSha256'] != digest(body('secondary-edge-profile'))
                or envelope['publicChainSha256'] != digest(public_chain)
                or envelope['publicLeafSha256'] != retained._certificate_sha(leaf)
                or envelope['publicKeySha256'] != digest(actual_public_key)
                or actual_public_key != retained._certificate_key(leaf)):
            fail()
        record = retained._canonical(body('secondary-backend-pair'))
        if (set(record) != {'schema', 'binding', 'caSha256', 'caNotBeforeSec', 'caNotAfterSec', 'server', 'client'}
                or record['schema'] != material.PAIR or type(record['binding']) is not dict
                or set(record['binding']) != OWNER_FIELDS
                or record['binding']['schema'] != material.SECONDARY_STAGE):
            fail()
        binding = record['binding']
        generation = envelope['backendGeneration']
        if (not all(hash_value(binding[name]) for name in OWNER_FIELDS - {'schema', 'origin', 'listenPort'})
                or binding['pairId'] != generation or generation != digest(encoded({
                    key: value for key, value in binding.items() if key != 'pairId'}))
                or binding['origin'] != config['origin'] or binding['listenPort'] != config['upstreamPort']
                or binding['profileSha256'] != envelope['profileSha256']
                or binding['primaryPairSha256'] == envelope['backendPairSha256']
                or digest(body('secondary-backend-pair')) != envelope['backendPairSha256']):
            fail()
        ca, server = body('secondary-backend-ca'), body('secondary-backend-server')
        client, key = body('secondary-backend-client'), body('secondary-backend-client-key')
        ca_sha, ca_dates = material._validate_authority(ca, None, generation, None)
        actual_client = material._validate_leaf(client, key, ca, role='client', pair=generation, path=None)
        actual_server = _server_facts(server, ca, generation, envelope['backendServerName'])
        ca_public = retained._ssl('pkey', '-pubin', '-outform', 'DER',
                                   value=retained._ssl('x509', '-noout', '-pubkey', value=ca))
        public_der = retained._ssl('pkey', '-pubin', '-outform', 'DER', value=actual_public_key)
        private_roles = {digest(ca_public), actual_server['publicKeySha256'], actual_client['publicKeySha256']}
        if len(private_roles) != 3 or digest(public_der) in private_roles:
            fail()
        if (record['caSha256'] != ca_sha or (record['caNotBeforeSec'], record['caNotAfterSec']) != ca_dates
                or type(record['server']) is not dict or not hash_value(record['server'].get('keySha256'))
                or {name: value for name, value in record['server'].items() if name != 'keySha256'} != actual_server
                or record['client'] != {name: value for name, value in actual_client.items() if name != 'keySha256'}
                or envelope['backendServerLeafSha256'] != actual_server['leafSha256']
                or envelope['backendClientLeafSha256'] != actual_client['leafSha256']
                or envelope['backendCaFileSha256'] != digest(ca)
                or envelope['backendClientFileSha256'] != digest(client)
                or envelope['backendClientKeySha256'] != digest(key)):
            fail()
        before = max(public_dates[0], ca_dates[0], actual_server['notBeforeSec'], actual_client['notBeforeSec'])
        after = min(public_dates[1], ca_dates[1], actual_server['notAfterSec'], actual_client['notAfterSec'])
        if (type(envelope['notBeforeSec']) is not int or type(envelope['notAfterSec']) is not int
                or (envelope['notBeforeSec'], envelope['notAfterSec']) != (before, after)):
            fail()
        material._current(before, after)
        alive = True

        def verify():
            if (not alive or _proof(observe()) != approved or _directory(directory) != directory_identity
                    or os.environ.get('CREDENTIALS_DIRECTORY') != DIRECTORY):
                fail()
            for name, (descriptor, _) in inputs.items():
                if (seal(os.fstat(descriptor)) != identities[name]
                        or seal(os.stat(name, dir_fd=directory, follow_symlinks=False)) != identities[name]):
                    fail()
            material._current(before, after)

        descriptors = '/proc/self/fd' if sys.platform == 'linux' else '/dev/fd'
        for name in ('secondary-edge-chain', 'secondary-edge-key', 'secondary-backend-client', 'secondary-backend-client-key'):
            os.lseek(inputs[name][0], 0, os.SEEK_SET)
        context = edge.server_context(f'{descriptors}/{inputs["secondary-edge-chain"][0]}',
                                      f'{descriptors}/{inputs["secondary-edge-key"][0]}', public.hostname)
        backend = edge.BackendTLS(ca.decode('ascii'), actual_server['leafSha256'])
        backend._server_name = envelope['backendServerName']
        backend._tls.verify_flags |= ssl.VERIFY_X509_STRICT
        backend._tls.load_cert_chain(f'{descriptors}/{inputs["secondary-backend-client"][0]}',
                                     f'{descriptors}/{inputs["secondary-backend-client-key"][0]}')
        authenticate = backend.authenticate

        def authenticate_held(connection):
            verify()
            secured = authenticate(connection)
            try:
                verify()
                return secured
            except BaseException:
                secured.close()
                raise

        backend.authenticate = authenticate_held
        try:
            verify()
            yield ReceivedSecondaryCredentials(config['origin'], envelope['publicGeneration'], generation,
                                                config, context, backend, verify)
            verify()
        finally:
            alive = False
