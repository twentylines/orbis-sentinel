"""Exercise the signed TLS health binary within the isolated systemd scenario."""

from contextlib import closing, contextmanager
from dataclasses import fields
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import traceback
from unittest.mock import patch
from urllib.parse import urlsplit


HOST = 'recovery.example.ts.net'
ORIGIN = f'https://{HOST}:46390'
API = '/sentinel/recovery/api/v1'
_ENV = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C'}


def digest(body):
    return hashlib.sha256(body).hexdigest()


def document(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':')).encode('ascii')


def write_new(path, body):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'wb') as stream:
        stream.write(body)
        stream.flush()
        os.fchmod(stream.fileno(), 0o600)
        os.fsync(stream.fileno())


def stamp(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        assert stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= 2 * 1024 * 1024
        contents = stream.read(info.st_size + 1)
        assert len(contents) == info.st_size and os.path.samestat(info, path.lstat())
    return info.st_dev, info.st_ino, stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid, digest(contents)


def fixture_certificates(directory, *, openssl_tool='/usr/bin/openssl'):
    """Create a private issuer and a later leaf without trusting a machine CA."""
    def openssl(*arguments):
        subprocess.run([openssl_tool, *map(str, arguments)], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True, timeout=10, env=_ENV)

    ca = directory / 'issuer.pem'
    ca_key = directory / 'issuer.key'
    openssl('req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
            '-days', '30', '-subj', '/CN=Isolated Sentinel test issuer',
            '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
            '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
            '-addext', 'subjectKeyIdentifier=hash', '-keyout', ca_key, '-out', ca)
    extensions = directory / 'leaf.cnf'
    write_new(extensions, (f'subjectAltName=DNS:{HOST}\nbasicConstraints=critical,CA:FALSE\n'
                          'keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n'
                          'authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n').encode())
    certs = []
    for label, days, serial in (('incumbent', '2', '11'), ('successor', '8', '12')):
        key, request, chain = (directory / f'{label}.{extension}' for extension in ('key', 'csr', 'pem'))
        openssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
                '-subj', f'/CN={HOST}', '-keyout', key, '-out', request)
        openssl('x509', '-req', '-in', request, '-CA', ca, '-CAkey', ca_key, '-set_serial', serial,
                '-extfile', extensions, '-days', days, '-out', chain)
        openssl('verify', '-no-CApath', '-no-CAstore', '-CAfile', ca, '-x509_strict', '-purpose', 'sslserver',
                '-verify_hostname', HOST, chain)
        certs.append((chain.read_bytes(), key.read_bytes()))
    return ca, certs[0], certs[1]


def ordinary_signed_out(origin, bind, authority, expected_leaf):
    """Witness a real signed-out application response, independently of TLS health."""
    parsed = urlsplit(origin)
    assert (parsed.scheme == 'https' and parsed.hostname and parsed.port and not parsed.username
            and not parsed.password and not parsed.path and not parsed.query and not parsed.fragment)
    assert bind in ('127.0.0.1', '127.0.0.2')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=authority)
    with socket.create_connection((bind, parsed.port), timeout=3) as connection:
        with context.wrap_socket(connection, server_hostname=parsed.hostname) as secured:
            assert digest(secured.getpeercert(binary_form=True)) == expected_leaf
            with closing(http.client.HTTPConnection(bind, parsed.port, timeout=3)) as client:
                client.sock = secured
                client.request('GET', API + '/session', headers={'Host': parsed.netloc, 'Connection': 'close'})
                with client.getresponse() as response:
                    assert response.status == 200 and response.read(513) == b'{"authenticated":false}'
    return True


def verify_native_health_release(base, directory, record, systemd, activation):
    """Run the exact production worker and channel with synthetic Root approval."""
    assert sys.platform == 'linux' and os.getuid() == os.getgid() == os.geteuid() == os.getegid() == 0
    assert os.uname().nodename == 'sentinel-qualification' and base == Path('/opt/sentinel-qualification')
    assert Path('/proc/1/comm').read_text().strip() == 'systemd' and Path('/run/systemd/private').is_socket()
    try:
        result = subprocess.run(['/usr/bin/systemctl', '--version'], capture_output=True, text=True,
                                errors='replace', timeout=3, check=False)
        version = result.stdout.partition('\n')[0]
        if result.returncode == 0 and re.fullmatch(r'systemd [0-9]{2,4} \([a-zA-Z0-9.+:~-]{1,64}\)', version):
            print('Native renewal fixture manager: ' + version, file=sys.stderr, flush=True)
    except (OSError, subprocess.SubprocessError):
        pass
    sys.path.insert(0, str(directory / 'src'))
    from orbis_sentinel import recovery_secondary_health_channel as channel
    from orbis_sentinel import recovery_secondary_health_entry as entry
    from orbis_sentinel import recovery_secondary_health_native as native
    from orbis_sentinel import recovery_secondary_health_units as units
    from orbis_sentinel import recovery_secondary_units as templates
    from orbis_sentinel import recovery_https_install as retained
    from orbis_sentinel import recovery_gateway
    from orbis_sentinel.recovery_https_edge import TAILSCALE_BIND
    from orbis_sentinel.recovery_secondary_health_native import hold_health_worker
    from orbis_sentinel.recovery_secondary_https_namespace import NAME, namespace
    from orbis_sentinel.recovery_secondary_promotion import Deployment, PromotionReview
    from orbis_sentinel.recovery_secondary_tls_health import SecondaryTlsHealthIdentity, health_port
    assert Path(channel.__file__).resolve().is_relative_to(directory / 'src')
    assert Path(entry.__file__).resolve().is_relative_to(directory / 'src')
    assert recovery_gateway.API == API
    signed_receipt = activation.STATE / 'installed.json'
    receipt_stamp = stamp(signed_receipt)
    installed = json.loads(signed_receipt.read_bytes())
    assert {key: installed[key] for key in ('version', 'sha256', 'sourceCommit')} == {
        key: record[key] for key in ('version', 'sha256', 'sourceCommit')}
    assert activation._inventory(directory, record['version']) == installed['files']
    assert activation.ROOT.joinpath('current').resolve(strict=True) == directory
    launcher = directory / 'bin/orbis-sentinel'
    watched = {path: stamp(path) for path in (launcher, Path(channel.__file__), Path(entry.__file__))}
    templates_root = directory / 'packaging/systemd'
    watched.update({templates_root / name: stamp(templates_root / name) for name in templates.PRIMARY_TEMPLATES})
    package = {'launcher': str(launcher), 'binding': {'packageSha256': record['sha256']},
               'units': {name: (templates_root / name).read_bytes() for name in templates.PRIMARY_TEMPLATES}}
    system = native.HealthSystem()
    collector = systemd.inspect('orbis-sentinel.service')

    def verify_package():
        assert stamp(signed_receipt) == receipt_stamp
        assert activation.ROOT.joinpath('current').resolve(strict=True) == directory
        assert all(stamp(path) == known for path, known in watched.items())
        return True

    def verify_clean():
        assert not os.path.lexists(Path(entry.AUTHORITY_DIRECTORY))
        for name in (units.SOCKET, units.HEALTH_SERVICE):
            unit = units.UNIT_ROOT / name
            assert not os.path.lexists(unit) and not os.path.lexists(unit.with_name('.' + unit.name + '.pending'))
            current = system.state(name)
            assert all(current[key] == expected for key, expected in {
                'LoadState': 'not-found', 'ActiveState': 'inactive', 'FragmentPath': '', 'DropInPaths': '',
            }.items())

    state = namespace(NAME).state
    assert not os.path.lexists(state)
    verify_clean()

    def deploy(label, chain):
        hashes = {field.name: digest((label + ':' + field.name).encode()) for field in fields(Deployment)}
        return Deployment(**{**hashes, 'certificate_sha256': retained._certificate_sha(chain)})

    with tempfile.TemporaryDirectory(prefix='native-renewal-health-', dir=base / 'tmp') as temp:
        scratch = Path(temp)
        ca, (old_chain, _), (chain, key) = fixture_certificates(scratch)
        previous, candidate = deploy('old', old_chain), deploy('next', chain)
        assert retained._certificate_expiry(chain) > retained._certificate_expiry(old_chain)
        assert retained._certificate_sha(chain) == candidate.certificate_sha256
        review = PromotionReview(ORIGIN, digest(b'synthetic-slot'), digest(b'synthetic-preflight'),
                                 digest(b'synthetic-policy'), previous, candidate)
        review_sha256 = digest(review.body())
        approval = scratch / 'test-approval.json'
        approval_document = document({'reviewSha256': review_sha256, 'scope': 'isolated-tls-health-only',
                                      'packageSha256': record['sha256']})
        write_new(approval, approval_document)
        approval_stamp = stamp(approval)
        material = state / 'generations' / candidate.generation
        directories = {}
        material_custody = {}

        def make_owned(path):
            path.mkdir(mode=0o700)
            directories[path] = path.lstat()

        make_owned(state)
        try:
            make_owned(material.parent)
            make_owned(material)
            for name, contents in (('chain.pem', chain), ('key.pem', key)):
                path = material / name
                write_new(path, contents)
                material_custody[path] = stamp(path)
            for revoke in (False, True):
                stage = 'revoked-probe' if revoke else 'positive-probe'
                print('Native renewal case: ' + stage, file=sys.stderr, flush=True)
                allowed = True
                peer_matched = False
                observed = []

                def live_phase():
                    assert stamp(approval) == approval_stamp
                    assert all(stamp(path) == known for path, known in material_custody.items())
                    return allowed

                def observe():
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    context.load_verify_locations(cafile=ca)
                    with socket.create_connection((TAILSCALE_BIND, health_port(review.origin)), timeout=2) as wire:
                        with context.wrap_socket(wire, server_hostname=HOST) as secured:
                            actual = digest(secured.getpeercert(binary_form=True))
                            assert actual == candidate.certificate_sha256 and secured.version() in ('TLSv1.2', 'TLSv1.3')
                            observed.append(True)

                manage = native._manage_health_units

                @contextmanager
                def trace_exchange(*arguments):
                    with manage(*arguments):
                        try:
                            yield
                        except (OSError, TypeError, ValueError, RuntimeError, AssertionError) as error:
                            frames = ''.join(traceback.format_exception(error, limit=12, chain=False))
                            tail = '\n'.join(line[:320] for line in frames.splitlines()[-40:])
                            print(f'Original exchange exception ({stage})\n{tail}', file=sys.stderr, flush=True)
                            fields = ('Result', 'ExecMainCode', 'ExecMainStatus')
                            try:
                                status = system.show(units.HEALTH_SERVICE, fields)
                                report = {field: value if re.fullmatch(r'[a-z0-9-]{1,32}', value) else 'unknown'
                                          for field, value in status.items() if field in fields}
                            except Exception:
                                report = {'readable': False}
                            print(json.dumps({'case': stage, 'workerExit': report}, sort_keys=True),
                                  file=sys.stderr, flush=True)
                            try:
                                messages = subprocess.run(
                                    ['/usr/bin/journalctl', '--unit', units.HEALTH_SERVICE, '--no-pager',
                                     '--output=cat', '--lines=16'], capture_output=True, text=True,
                                    errors='replace', timeout=3, check=False)
                                for line in messages.stdout.splitlines():
                                    if re.fullmatch(r'Native health worker refused at [a-z-]{1,32}'
                                                    r'(?: \([A-Z0-9_]{1,32}\))?\.', line):
                                        print(line, file=sys.stderr, flush=True)
                            except (OSError, subprocess.SubprocessError):
                                pass
                            raise

                with (patch.object(native, '_manage_health_units', trace_exchange),
                      hold_health_worker(package, review, review_sha256, verify_package, live_phase) as (
                        hold_process, verify_endpoint, exchange)):
                    @contextmanager
                    def authority(peer):
                        nonlocal allowed, peer_matched
                        with hold_process(review.origin, candidate.stage_sha256) as process:
                            identity = process.identity
                            assert peer == (identity.main_pid, identity.uid, identity.gid)
                            assert identity.listener_fd == 3 and identity.listener_port == health_port(review.origin)
                            peer_matched = True
                            if revoke:
                                allowed = False
                            grant = SecondaryTlsHealthIdentity(review.origin, candidate.stage_sha256,
                                candidate.certificate_sha256, digest(chain), digest(key), identity.listener_inode)

                            def verify(supplied):
                                process.verify()
                                return supplied == grant and live_phase()

                            yield grant, verify

                    try:
                        exchange(lambda wire: channel.serve_health_authority(wire, authority, verify_endpoint), observe)
                    except (OSError, ValueError, RuntimeError):
                        if not revoke or not peer_matched or allowed:
                            raise
                    else:
                        assert not revoke
                assert peer_matched and observed == ([] if revoke else [True])
                verify_clean()
                assert verify_package()
        finally:
            for path, before in directories.items():
                assert os.path.samestat(path.lstat(), before)
            for path, before in material_custody.items():
                assert stamp(path) == before
                path.unlink()
            for path in reversed(directories):
                path.rmdir()
    assert activation._inventory(directory, record['version']) == installed['files']
    after = systemd.inspect('orbis-sentinel.service')
    assert all(after[key] == collector[key] for key in ('MainPID', 'InvocationID', 'ControlGroup'))
    return {'scope': 'signed-health-worker-with-synthetic-root-approval', 'realSystemdSocket': True,
            'inheritedListenerAndPeerMatched': True, 'trustedSuccessorCertificate': True,
            'revokedPhaseRefused': True, 'transientUnitsAndSocketRemoved': True,
            'signedCollectorUnchanged': True, 'ordinaryPostSwitchRouteAccepted': False}
