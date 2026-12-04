"""Retain private mutual-TLS generations for the installed recovery listener."""

from contextlib import ExitStack, closing, contextmanager, nullcontext
from dataclasses import dataclass
import fcntl
import os
from pathlib import Path
import select
import ssl
import subprocess
import sys
import threading
import time

from . import host_source_publication as publisher
from .bootstrap_source import PrivateDirectory, PrivateFile, decode, digest, encoded, fail, hash_value
from .recovery_https_edge import BACKEND_NAME, LOCAL_INGRESS, TAILSCALE_INGRESS, backend_server_name, loopback_ingress
from .writer_journal import mount_id, seal

LISTENER_ROOT = Path('/etc/orbis-sentinel/recovery-backend')
AUTHORITY_ROOT = Path('/root/.local/state/orbis-sentinel/recovery-backend')
SECONDARY_LISTENER_ROOT = Path('/etc/orbis-sentinel/recovery-secondary-backend')
SECONDARY_AUTHORITY_ROOT = Path('/root/.local/state/orbis-sentinel/recovery-secondary-backend')
SERVER_NAME = BACKEND_NAME
CLIENT_NAME = 'sentinel-edge.invalid'
MODE = 'builtin-private-tls.v1'
PAIR = 'orbis.sentinel-recovery-backend-pair.v1'
IDENTITY = 'orbis.sentinel-recovery-backend-authority.v1'
SECONDARY_STAGE = 'orbis.sentinel-recovery-secondary-material.v1'
SUCCESSOR = 'orbis.sentinel-recovery-backend-successor.v1'
SELECTION = 'orbis.sentinel-recovery-backend-selection.v1'
SECONDS_PER_DAY = 86400
MANIFEST = 'pair.json'
MAX_CERT = 16384
MAX_KEY = 16384
LISTENER_FILES = {'server.pem', 'server-key.pem', 'ca.pem', MANIFEST}
AUTHORITY_FILES = {'ca.pem', 'ca-key.pem', 'client.pem', 'client-key.pem', 'client.cnf', 'server.cnf',
                   'authority.json', MANIFEST}
ORIGIN_REQUEST = 'orbis.recovery-origin-request.v1'
ORIGIN_LOCAL_REQUEST = 'orbis.recovery-origin-request.v2'
ORIGIN_TAILSCALE_REQUEST = 'orbis.recovery-origin-request.v3'


def _document(body):
    value = decode(body)
    if type(value) is not dict or encoded(value) != body:
        fail()
    return value


@contextmanager
def retained_origin(namespace, admission, product, source, operation, receipt_sha, *, verify_package):
    """Reopen exact Orbis 2A terminal under the already-held B/D1 Host scope."""
    from .recovery_https_install import LOCAL_BIND, LOCAL_UPSTREAM_PORT, held_enrollment_edge
    from .recovery_tailscale import FALLBACK_LOOPBACK
    from .recovery_worker_provision import _subdirectory

    if not hash_value(operation) or not hash_value(receipt_sha):
        fail()
    with (ExitStack() as resources, _subdirectory(namespace, product.ORIGIN_OPERATIONS) as operations,
          _subdirectory(operations, operation) as folder, closing(publisher._Pins()) as pins):
        held, absent = [], []

        def take(name, *, directory=folder, maximum=65536, optional=False):
            try:
                handle = resources.enter_context(PrivateFile(directory, name, maximum))
            except FileNotFoundError:
                if not optional:
                    raise
                absent.append(directory.path / name)
                return None
            if mount_id(handle.fd) != mount_id(directory.fd):
                fail()
            held.append(handle)
            return handle.body

        complete_body = take('complete.json')
        review_body, approval_body = take('review.json'), take('approval.json')
        complete, review, approval = map(_document, (complete_body, review_body, approval_body))
        request = _document(take('request.json'))
        plan_body = take('v1-plan.json')
        plan = _document(plan_body)
        ready = _document(take('v1-ready.json'))
        ingress_body = take('ingress-receipt.json')
        ingress = _document(ingress_body)
        prior = take('prior-history.json', optional=True)
        prior_config = take('prior-admission.json', optional=True)
        prior_env = take('prior-environment.json', maximum=product.MAXIMUM)
        binding = {'operationId': operation, 'installationId': source['scope']['installationId'],
                   'reviewSha256': digest(review_body), 'approvalSha256': digest(approval_body)}
        source_main = source['main']
        main = {key:source_main[key] for key in ('id','imageId','publicationSha256','definitionSha256','protocol')}
        scope = source['scope']
        origin = scope['origin']
        expected_request = admission.request('unmanaged', origin, unmanaged_adoption=True)
        mode = loopback_ingress(origin)
        schema = {None: ORIGIN_REQUEST, LOCAL_INGRESS: ORIGIN_LOCAL_REQUEST, TAILSCALE_INGRESS: ORIGIN_TAILSCALE_REQUEST}[mode]
        if request.get('schema') != schema:
            fail()
        if prior is None and prior_config is None:
            valid_prior = (mode is not None and review['oldOrigin'] is None and review['oldHistorySha256'] is None
                           and review['oldAdmissionSha256'] is None and review['priorJournal'] is None
                           and review['priorOriginFields'] == {'dotenv': False, 'container': False}
                           and type(plan['previousGeneration']) is int and plan['previousGeneration'] == 0
                           and plan['previousHistorySha256'] is None and plan['previousConfigSha256'] is None
                           and plan['journal'] is None)
        elif prior is not None and prior_config is not None:
            prior_history = decode(prior)
            valid_prior = (plan['previousGeneration'] == prior_history['generation']
                           and prior_history['managedEver'] is False and prior_history['installationId'] == scope['installationId']
                           and plan['previousHistorySha256'] == review['oldHistorySha256'] == digest(prior)
                           and plan['previousConfigSha256'] == review['oldAdmissionSha256'] == digest(prior_config)
                           and prior_history['configSha256'] == digest(prior_config))
        else:
            valid_prior = False
        if mode is not None:
            fields = {'schema', 'operationId', 'root', 'context', 'daemon', 'installationId', 'origin', 'address', 'edge'}
            edge = review['edge']
            address, tls = ((LOCAL_BIND, 'retained-loopback.v4') if mode == LOCAL_INGRESS else
                            (FALLBACK_LOOPBACK, 'retained-tailscale.v3'))
            expected_ingress = {'mode': mode, 'address': address}
            if (set(request) != fields or request['address'] != address
                    or request['edge'] != {key: edge[key] for key in ('generation', 'receiptSha256')}
                    or set(edge) != {'generation', 'receiptSha256', 'profileSha256', 'certificateSha256'}
                    or not all(hash_value(value) for value in edge.values())
                    or review['ingress'] != expected_ingress or 'guardSha256' not in review
                    or review['guardSha256'] is not None or review['dashboardHosts'] != []
                    or ingress != {'schema': product.ORIGIN_INGRESS, **binding, 'guardSha256': None, 'ingress': expected_ingress,
                                   'edge': edge, 'evidence': {'tls': tls}}):
                fail()
        if (digest(complete_body) != receipt_sha or complete.get('schema') != product.ORIGIN_COMPLETE
                or any(complete.get(key) != value for key, value in {**binding,'main':main,'origin':origin}.items())
                or (source_main.get('storageRestartPolicy') not in ('','no'))
                or review.get('schema') != product.ORIGIN_REVIEW or review['operationId'] != operation
                or any(review[key] != scope[key] for key in ('root','context','origin','installationId'))
                or any(request[key] != scope[key] for key in ('root','context','origin','installationId','daemon'))
                or request['operationId'] != operation or review['requestSha256'] != digest(encoded(request))
                or approval != {'schema': product.ORIGIN_APPROVAL, **{key:binding[key] for key in
                    ('operationId','installationId','reviewSha256')}, 'approvalId':approval.get('approvalId')}
                or not hash_value(approval['approvalId'])
                or _document(take('intent.json')) != {'schema':product.ORIGIN_INTENT, **binding}
                or any(os.path.lexists(folder.path/name) for name in ('aborted.json','abort-intent.json','ingress-failed.json'))
                or plan['schema'] != product.SCHEMA or plan['request'] != expected_request or plan['managedEver'] is not False
                or plan['dependencies']['main'] != main or plan['dependencies']['installationId'] != scope['installationId']
                or plan['dependencies']['sentinel'] != source['runtime']
                or not valid_prior or digest(prior_env) != review['oldEnvironmentSha256']
                or ready != {'schema':product.ORIGIN_READY, **binding, 'main':main, 'origin':origin,
                            'planSha256':digest(plan_body), 'envSha256':review['newEnvironmentSha256']}
                or ingress.get('schema') != product.ORIGIN_INGRESS or ingress['ingress'] != review['ingress']
                or ingress['edge'] != review['edge'] or any(ingress.get(key) != value for key,value in binding.items())):
            fail()
        authorization_sha = complete.get('v1AuthorizationSha256')
        if not hash_value(authorization_sha):
            fail()
        approvals = resources.enter_context(_subdirectory(namespace, 'recovery-admission-approvals'))
        authorization = take(operation+'.json', directory=approvals, maximum=16384)
        if digest(authorization) != authorization_sha:
            fail()
        auth = admission._authorization(approvals.path/(operation+'.json'), authorization_sha, plan)
        result = admission._candidate(plan)
        successor = admission._desired(plan, result)
        archive_id = digest(encoded({'plan':digest(plan_body),'authorization':authorization_sha}))
        archive = take('recovery-admission-'+archive_id+'.json', directory=namespace)
        terminal = decode(archive)
        if (terminal.get('phase') != 'complete' or terminal.get('operationId') != archive_id
                or terminal.get('plan') != plan or terminal.get('authorization') != auth
                or terminal.get('history') != successor or terminal.get('candidate') != result
                or complete != {'schema':product.ORIGIN_COMPLETE, **binding, 'origin':origin, 'main':main,
                    'envSha256':ready['envSha256'], 'planSha256':digest(plan_body),
                    'historySha256':digest(product._encoded(successor)), 'admissionSha256':digest(product._encoded(result)),
                    'v1ArchiveSha256':digest(archive), 'v1AuthorizationSha256':authorization_sha}
                or (complete['historySha256'],complete['admissionSha256']) != (source['historySha256'],source['configSha256'])):
            fail()

        def exact_copy(_plan, evidence):
            observed = evidence.observation
            if (evidence.receipt_sha256 != source['publication']['receiptSha256']
                    or not publisher.copy_bound_schema(observed.get('schema'))
                    or observed.get('copyCustodySha256') != review['custody']['hostCopySha256']):
                fail()

        evidence = resources.enter_context(publisher._completed(source['publication']['operationId'], exact_copy))
        environment = pins.file(admission.service.root/'.env', product.MAXIMUM, 0o600)
        if digest(environment) != complete['envSha256']:
            fail()
        observations = product.OriginObservations(admission.service)
        actor = product.OriginTransition(admission, observations)
        pinned_edge = review['edge']
        public = None
        if mode is not None:
            public = resources.enter_context(held_enrollment_edge(
                pinned_edge, scope['installationId'], origin, LOCAL_UPSTREAM_PORT, mode,
                source['runtime']['artifactSha256'], verify_package))
            public.probe()
        prepared_main = None
        if os.path.lexists(folder.path/'candidate.json'):
            prepared_main = _document(take('candidate.json'))
            if (set(prepared_main) != {'id','definitionSha256','networksSha256'}
                    or any(prepared_main[key] != main[key] for key in ('id','definitionSha256'))
                    or not hash_value(prepared_main['networksSha256'])):
                fail()
        elif (review['oldOrigin'] != origin or review['oldEnvironmentSha256'] != review['newEnvironmentSha256']
              or review['priorOriginFields'] != {'dotenv':True,'container':True}
              or review['priorMain']['id'] != main['id']):
            fail()
        networks = prepared_main['networksSha256'] if prepared_main is not None else review['priorMain']['networksSha256']

        def check():
            evidence.recheck()
            pins.verify()
            for handle in held:
                handle.verify()
            if public is not None:
                public.verify()
            if any(os.path.lexists(path) for path in absent) or any(name.endswith('.pending') for name in os.listdir(folder.fd)):
                fail()
            actor._stopped(folder.fd, request, review, binding)
            raw = observations.named('runtipi')
            (product._origin_never_started if prepared_main is not None else product._origin_stopped)(raw)
            if (raw['Id'] != main['id'] or product._origin_definition(raw) != main['definitionSha256']
                    or digest(encoded(product._origin_networks(raw, observations.network))) != networks):
                fail()

        check()
        retained = {'operationId':operation,'receiptSha256':receipt_sha, 'ingressSha256':digest(ingress_body),
                    'publicEdge':pinned_edge}
        if mode is not None:
            retained['ingressMode'] = mode
        yield retained, check
        check()


def binding_for(plan, intent):
    return {'schema':IDENTITY, 'operationId':plan['operationId'], 'pairId':plan['transport']['pairId'],
            'installationId':plan['scope']['installationId'], 'origin':plan['scope']['origin'],
            'listenPort':plan['listenPort'], 'reviewSha256':intent['reviewSha256'],
            'approvalSha256':intent['approvalSha256'], 'markerSha256':plan['markerSha256'],
            'configSha256':plan['configSha256'],'scopeSha256':digest(encoded(plan['transport']))}


def _certificate(value):
    from .recovery_https_install import _certificates
    certs = _certificates(value)
    if len(certs) != 1 or certs[0] != value:
        fail()
    return ssl.PEM_cert_to_DER_cert(value.decode('ascii'))


def _extension(role, name):
    return ('[leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
            'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n'
            f'extendedKeyUsage={role}Auth\nsubjectAltName=DNS:{name}\n').encode('ascii')


def _require_extensions(certificate, expected):
    from .recovery_https_install import _ssl

    text = _ssl('x509','-noout','-text',value=certificate)
    lines = text.decode('ascii').splitlines()
    for label, value in expected.items():
        indexes = [index for index,line in enumerate(lines) if line.strip() == 'X509v3 '+label]
        if len(indexes) != 1 or indexes[0] + 1 >= len(lines) or lines[indexes[0]+1].strip() != value:
            fail()


def _new_key():
    from .recovery_https_install import _ssl

    return _ssl('genpkey','-algorithm','EC','-pkeyopt','ec_paramgen_curve:P-256',
                '-pkeyopt','ec_param_enc:named_curve')


def _inspect_key(body):
    from .recovery_https_install import _ssl

    # Require the complete canonical, unencrypted PKCS#8 encoding generated here.
    # OpenSSL can otherwise accept a valid key followed by ignored extra data.
    if _ssl('pkey','-passin','pass:','-outform','PEM',value=body) != body:
        fail()
    public = _ssl('pkey','-passin','pass:','-pubout','-outform','DER',value=body)
    text = _ssl('pkey','-pubin','-inform','DER','-noout','-text_pub',value=public)
    if b'ASN1 OID: prime256v1' not in text or len(public) != 91:
        fail()
    return public


def _serial(pair, role):
    return digest(encoded([pair,role]))[:36]


def _serial_is(certificate, pair, role):
    from .recovery_https_install import _ssl

    serial = _ssl('x509','-noout','-serial',value=certificate).strip()
    if not serial.startswith(b'serial=') or int(serial[7:],16) != int(_serial(pair,role),16):
        fail()


def _validity(certificate, *, current=True):
    from .recovery_https_install import _ssl

    lines = _ssl('x509','-noout','-dates',value=certificate).decode('ascii').splitlines()
    output = {}
    for line in lines:
        key, sep, value = line.partition('=')
        if not sep or key not in ('notBefore','notAfter') or key in output:
            fail()
        output[key] = ssl.cert_time_to_seconds(value)
    if set(output) != {'notBefore','notAfter'}:
        fail()
    before, after = output['notBefore'], output['notAfter']
    if not 0 < before < after or before > time.time():
        fail()
    if current:
        _current(before,after)
    return before,after


def _current(before, after):
    if type(before) is not int or type(after) is not int or not 0 < before <= time.time() < after:
        fail()


@contextmanager
def _public_authority(authority):
    if type(authority) is not bytes or not 0 < len(authority) <= MAX_CERT:
        fail()
    if sys.platform == 'linux':
        with os.fdopen(os.memfd_create('orbis-recovery-public-ca',os.MFD_CLOEXEC),'w+b') as handle:
            handle.write(authority)
            handle.flush()
            handle.seek(0)
            yield handle.fileno(), '/proc/self/fd'
        return

    # Never create even a transient name inside an immutable TLS generation.
    # Feed the public CA independently of the leaf on stdin. The writer runs
    # concurrently because a certificate may exceed the pipe's capacity.
    reader, writer = os.pipe()
    errors = []

    def feed():
        try:
            with os.fdopen(writer,'wb',buffering=0) as handle:
                remaining = memoryview(authority)
                while remaining:
                    remaining = remaining[handle.write(remaining):]
        except OSError as error:
            errors.append(error)

    worker = threading.Thread(target=feed,name='orbis-public-ca')
    try:
        worker.start()
    except BaseException:
        os.close(reader)
        os.close(writer)
        raise
    try:
        yield reader, '/dev/fd'
    finally:
        # subprocess.run has reaped the child on success, timeout or failure.
        # Closing our reader also releases a blocked writer on early refusal.
        os.close(reader)
        worker.join()
    if errors:
        fail()


def _purpose(cert, authority, role, path, *, at=None):
    from .recovery_https_install import CONTROL_ENV, SSL_TOOL

    with _public_authority(authority) as (descriptor, descriptors):
        when = [] if at is None else ['-attime',str(at)]
        output = subprocess.run([SSL_TOOL,'verify','-x509_strict','-check_ss_sig',*when,'-purpose',role,
                                 '-trusted',f'{descriptors}/{descriptor}'],input=cert,capture_output=True,
                                timeout=12,check=False,env=CONTROL_ENV,pass_fds=(descriptor,))
    if output.returncode or len(output.stdout) > 16384 or len(output.stderr) > 8192 or not output.stdout.rstrip().endswith(b': OK'):
        fail()


def _validate_authority(certificate, key_body, pair, path, *, current=True):
    from .recovery_https_install import _ssl

    ca_der = _certificate(certificate)
    _serial_is(certificate,pair,'ca')
    _require_extensions(certificate,{'Basic Constraints: critical':'CA:TRUE, pathlen:0',
                                     'Key Usage: critical':'Certificate Sign, CRL Sign'})
    validity = _validity(certificate,current=current)
    pub = _ssl('x509','-noout','-pubkey',value=certificate)
    if key_body is not None and _ssl('pkey','-pubin','-outform','DER',value=pub) != _inspect_key(key_body):
        fail()
    _purpose(certificate,certificate,'any',path,at=None if current else validity[0])
    return digest(ca_der),validity


def _validate_leaf(leaf_body, key_body, ca_body, *, role, pair, path, server_name=SERVER_NAME, current=True):
    from .recovery_https_install import _ssl

    name = server_name if role == 'server' else CLIENT_NAME
    ca_der, leaf_der = _certificate(ca_body), _certificate(leaf_body)
    _serial_is(leaf_body,pair,role)
    _require_extensions(leaf_body,{'Basic Constraints: critical':'CA:FALSE','Key Usage: critical':'Digital Signature',
        'Extended Key Usage:':'TLS Web Server Authentication' if role == 'server' else 'TLS Web Client Authentication',
        'Subject Alternative Name:':'DNS:'+name})
    public = _ssl('pkey','-pubin','-outform','DER',value=_ssl('x509','-noout','-pubkey',value=leaf_body))
    if public != _inspect_key(key_body):
        fail()
    not_before,not_after = _validity(leaf_body,current=current)
    _purpose(leaf_body,ca_body,'ssl'+role,path,at=None if current else not_before)
    return {'leafSha256':digest(leaf_der),'certificateSha256':digest(leaf_body),'keySha256':digest(key_body),
            'caSha256':digest(ca_der),'caFileSha256':digest(ca_body),'publicKeySha256':digest(public),
            'notBeforeSec':not_before,'notAfterSec':not_after}


def _component(directory, name, produce, validate, *, maximum=MAX_CERT):
    from .recovery_listener_install import _new_file, _read_fixed

    final = directory.path/name
    with closing(publisher._Pins()) as pins:
        current = _read_fixed(pins,final,0o600,optional=True,maximum=maximum)
        pending = _read_fixed(pins,final.with_name('.'+name+'.pending'),0o600,optional=True,maximum=maximum)
        if current is not None and pending is not None:
            fail()
        body = current if current is not None else pending if pending is not None else produce()
        if type(body) is not bytes or not 0 < len(body) <= maximum:
            fail()
        facts = validate(body)
        pins.verify()
    _new_file(final,body,0o600)
    return body,facts


def _make_role_root(path):
    from .recovery_listener_install import _make_protected_directory

    # The scheduled writer can modify this directory while its parent is read-only.
    if os.path.lexists(path):
        with PrivateDirectory(path) as retained:
            retained.verify()
        return
    until = path.parent
    absent = []
    while not os.path.lexists(until):
        absent.append(until)
        until = until.parent
    for item in (*reversed(absent), path):
        _make_protected_directory(item, private=True)


def require_fresh(pair_id):
    if not hash_value(pair_id) or any(os.path.lexists(root/pair_id) for root in (LISTENER_ROOT,AUTHORITY_ROOT)):
        fail()


def _generation_prefix(listener, authority, *, complete):
    steps = [(authority,'authority.json'),(authority,'ca-key.pem'),(authority,'ca.pem'),(listener,'ca.pem'),
             (authority,'server.cnf'),(listener,'server-key.pem'),(listener,'server.pem'),
             (authority,'client.cnf'),(authority,'client-key.pem'),(authority,'client.pem'),
             (authority,MANIFEST),(listener,MANIFEST)]
    listings = {directory:set(os.listdir(directory.fd)) for directory in (listener,authority)}
    for directory, files in ((listener,LISTENER_FILES),(authority,AUTHORITY_FILES)):
        if listings[directory] - files - {'.'+name+'.pending' for name in files}:
            fail()
    gap = False
    for directory, name in steps:
        present = name in listings[directory]
        pending = '.'+name+'.pending' in listings[directory]
        if ((present and pending) or (gap and (present or pending)) or (complete and not present)):
            fail()
        gap = not present


def prepare_pair(plan, intent, check, *, expected_sha=None):
    """Hold the existing approved D2a owner while preparing only private material."""
    binding = binding_for(plan,intent)
    return _prepare_generation(binding,check,expected_sha=expected_sha)


def _role_roots(binding):
    if binding['schema'] == SECONDARY_STAGE:
        return SECONDARY_LISTENER_ROOT, SECONDARY_AUTHORITY_ROOT
    return LISTENER_ROOT, AUTHORITY_ROOT


def _server_name(binding):
    if binding['schema'] == SECONDARY_STAGE:
        return backend_server_name(binding['pairId'])
    return backend_server_name(binding.get('generationId'))


def _prepare_generation(binding, check, *, expected_sha=None, forbidden_keys=frozenset()):
    from .recovery_https_install import _exact_component, _ssl
    from .recovery_worker_provision import _subdirectory

    pair = binding.get('generationId',binding['pairId'])
    server_name = _server_name(binding)
    listener_root, authority_root = _role_roots(binding)
    check()
    if expected_sha is not None and (not hash_value(expected_sha) or any(
            not (folder/pair).is_dir() for folder in (listener_root,authority_root))):
        fail()
    for path in (listener_root, authority_root):
        _make_role_root(path)
    with (PrivateDirectory(listener_root) as listen_root, PrivateDirectory(authority_root) as auth_root,
          _subdirectory(listen_root,pair,create=True) as listener, _subdirectory(auth_root,pair,create=True) as authority):
        fcntl.flock(authority.fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
        _generation_prefix(listener,authority,complete=expected_sha is not None)

        def exact(directory, name, body):
            check()
            _exact_component(directory,name,body)

        def component(directory,name,produce,validate,*,maximum=MAX_CERT):
            check()
            def tested(body):
                facts = validate(body)
                check()
                return facts
            return _component(directory,name,produce,tested,maximum=maximum)

        keys = set(forbidden_keys)

        def distinct_key(body):
            public = _inspect_key(body)
            if digest(public) in keys:
                fail()
            return public

        exact(authority,'authority.json',encoded(binding))
        key = authority.path/'ca-key.pem'
        ca_key,public_ca = component(authority,key.name,_new_key,distinct_key,maximum=MAX_KEY)
        keys.add(digest(public_ca))

        def ca_certificate():
            return _ssl('req','-new','-x509','-sha256','-key',str(key),'-passin','pass:', '-days','365',
                        '-subj','/CN=Orbis Sentinel private recovery '+pair[:16],
                        '-set_serial','0x'+_serial(pair,'ca'),
                        '-addext','basicConstraints=critical,CA:TRUE,pathlen:0',
                        '-addext','subjectKeyIdentifier=hash',
                        '-addext','keyUsage=critical,keyCertSign,cRLSign')

        ca, (ca_id, ca_times) = component(authority,'ca.pem',ca_certificate,
                                          lambda body:_validate_authority(body,ca_key,pair,authority.path))
        exact(listener,'ca.pem',ca)
        sides = {}
        for role, name, directory in (('server',server_name,listener),('client',CLIENT_NAME,authority)):
            leaf_key = directory.path/(role+'-key.pem')
            extension = authority.path/(role+'.cnf')
            exact(authority,extension.name,_extension(role,name))
            private, public = component(directory,leaf_key.name,_new_key,distinct_key,maximum=MAX_KEY)
            keys.add(digest(public))

            def make_leaf():
                subject = SERVER_NAME if role == 'server' else CLIENT_NAME
                csr = _ssl('req','-new','-key',str(leaf_key),'-passin','pass:', '-subj','/CN='+subject)
                return _ssl('x509','-req','-sha256','-CA',str(authority.path/'ca.pem'),'-CAkey',str(key),
                            '-passin','pass:', '-set_serial','0x'+_serial(pair,role),'-days','90',
                            '-extfile',str(extension),'-extensions','leaf',value=csr)

            _, sides[role] = component(directory,role+'.pem',make_leaf,
                lambda body:_validate_leaf(body,private,ca,role=role,pair=pair,path=directory.path,server_name=server_name))
        pair_record = {'schema':PAIR,'binding':binding,'caSha256':ca_id,
                       'caNotBeforeSec':ca_times[0],'caNotAfterSec':ca_times[1],
                       'server':sides['server'],'client':{key:item for key,item in sides['client'].items() if key != 'keySha256'}}
        exact(authority,MANIFEST,encoded({**pair_record,'clientKeySha256':sides['client']['keySha256']}))
        exact(listener,MANIFEST,encoded(pair_record))
        check()
        observed = digest(encoded(pair_record))
        if expected_sha is not None and observed != expected_sha:
            fail()
        return observed


class ListenerPeer:
    def __init__(self, context, client_sha, check, *, pair_sha256=None, checkout=None):
        self._context, self._client, self._check = context, client_sha, check
        self.pair_sha256 = pair_sha256
        self._checkout = checkout
        self._choices = None

    def verify(self):
        with self._checkout() if self._checkout is not None else nullcontext(self) as peer:
            peer._check()

    def authenticate(self, connection, expires, draining):
        with self._checkout() if self._checkout is not None else nullcontext(self) as peer:
            return peer._authenticate(connection,expires,draining)

    def _authenticate(self, connection, expires, draining):
        self._check()
        secured = self._context.wrap_socket(connection, server_side=True, do_handshake_on_connect=False)
        try:
            secured.setblocking(False)
            while not draining.is_set():
                left = expires - time.monotonic()
                if left <= 0:
                    break
                try:
                    secured.do_handshake()
                    peer = self if self._choices is None else self._choices.get(secured.context)
                    if (peer is None or time.monotonic() >= expires or draining.is_set() or secured.session_reused
                            or digest(secured.getpeercert(binary_form=True) or b'') != peer._client):
                        fail()
                    peer._check()
                    if time.monotonic() >= expires or draining.is_set():
                        fail()
                    secured.setblocking(True)
                    return secured
                except ssl.SSLWantReadError:
                    readers,writers = [secured],[]
                except ssl.SSLWantWriteError:
                    readers,writers = [],[secured]
                left = expires - time.monotonic()
                if left <= 0 or draining.is_set():
                    break
                select.select(readers,writers,[],min(left,0.1))
            fail()
        except BaseException:
            secured.close()
            raise


@contextmanager
def open_listener(marker, marker_sha, config):
    """Follow the protected selection for this marker without replacing the listener."""
    owner = _listener_owner(marker,marker_sha,config)
    with PrivateDirectory(LISTENER_ROOT) as root, ExitStack() as resources:
        selected = _ListenerSelection(root,owner,resources)
        resources.callback(selected.close)
        peer = ListenerPeer(None,None,None,pair_sha256=selected.initial.material_sha256,checkout=selected.borrow)
        peer.verify()
        yield peer


def _listener_owner(marker, marker_sha, config):
    pair = marker['transport']['pairId']
    if not hash_value(pair):
        fail()
    return {'schema':IDENTITY,'operationId':marker['operationId'],'installationId':marker['installationId'],
            'origin':marker['origin'],'configSha256':marker['configSha256'],'listenPort':config['listenPort'],
            'markerSha256':marker_sha,'pairId':pair}


@contextmanager
def open_successor_listener(marker, marker_sha, config, enrollment_sha, receipt):
    """Open an explicitly selected successor while reporting the original enrollment digest."""
    if type(receipt) is not GenerationReceipt or not hash_value(receipt.material_sha256):
        fail()
    with _open_listener_generation(_listener_owner(marker,marker_sha,config),receipt.generation,
                                  anchor=enrollment_sha,expected_sha=receipt.material_sha256) as peer:
        yield peer


@contextmanager
def _open_listener_generation(owner,generation,*,anchor=None,expected_sha=None):
    from .recovery_worker_provision import _subdirectory

    secondary = owner['schema'] == SECONDARY_STAGE
    if (not hash_value(generation) or (expected_sha is not None and not hash_value(anchor))
            or (secondary and (anchor is not None or expected_sha is not None))):
        fail()
    listener_root, _ = _role_roots(owner)
    with (PrivateDirectory(listener_root) as root,
          _subdirectory(root,generation) as directory, ExitStack() as resources):
        if set(os.listdir(directory.fd)) != LISTENER_FILES:
            fail()
        def get(name, limit):
            value = resources.enter_context(PrivateFile(directory,name,limit))
            if mount_id(value.fd) != mount_id(directory.fd):
                fail()
            return value
        record, ca, leaf, key = (get(MANIFEST,16384),get('ca.pem',MAX_CERT),get('server.pem',MAX_CERT),get('server-key.pem',MAX_KEY))
        value = _document(record.body)
        if (set(value) != {'schema','binding','caSha256','caNotBeforeSec','caNotAfterSec','server','client'}
                or value['schema'] != PAIR or any(type(value[name]) is not dict for name in ('binding','server','client'))):
            fail()
        binding = value['binding']
        approval = set() if secondary else {'approvalSha256','reviewSha256','scopeSha256'}
        fields = set(owner)|approval
        material = digest(record.body)
        if expected_sha is not None:
            if material != expected_sha:
                fail()
            bound_owner = {**owner,**{name:binding.get(name) for name in approval}}
            _read_successor_binding(binding,bound_owner,anchor,generation)
            fields |= {'generationId','enrollmentPairSha256','predecessorSha256','renewalDay'}
            owner = {**owner,'schema':SUCCESSOR}
        server, client = value['server'],value['client']
        digests = {'leafSha256','certificateSha256','caSha256','caFileSha256','publicKeySha256'}
        role = digests | {'notBeforeSec','notAfterSec'}
        if (set(binding) != fields or any(binding.get(name) != expected for name,expected in owner.items())
                or any(not hash_value(binding[name]) for name in approval)
                or set(server) != role|{'keySha256'} or set(client) != role
                or any(not hash_value(item[name]) for item in (server,client) for name in digests | (set(item)&{'keySha256'}))
                or value['caSha256'] != digest(_certificate(ca.body))
                or any(item['caSha256'] != value['caSha256'] or item['caFileSha256'] != digest(ca.body) for item in (server,client))
                or server['leafSha256'] != digest(_certificate(leaf.body)) or server['certificateSha256'] != digest(leaf.body)
                or server['keySha256'] != digest(key.body) or server['leafSha256'] == client['leafSha256']):
            fail()

        name = _server_name(binding)
        if (_validate_authority(ca.body,None,generation,directory.path) != (value['caSha256'],
                    (value['caNotBeforeSec'],value['caNotAfterSec']))
                or _validate_leaf(leaf.body,key.body,ca.body,role='server',pair=generation,path=directory.path,
                                  server_name=name) != server):
            fail()

        def check():
            _current(value['caNotBeforeSec'],value['caNotAfterSec'])
            for item in (server,client):
                _current(item['notBeforeSec'],item['notAfterSec'])
            # Concurrent listdir calls on the pinned fd share a directory offset.
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            listing = os.open('.', flags, dir_fd=directory.fd)
            try:
                names = set(os.listdir(listing))
            finally:
                os.close(listing)
            if names != LISTENER_FILES:
                fail()
            for pinned in (record,ca,leaf,key):
                pinned.verify()

        check()
        ca_pem = ca.body.decode('ascii')
        context = _listener_context(ca_pem)
        descriptors = '/proc/self/fd' if sys.platform == 'linux' else '/dev/fd'
        for item in (leaf,key):
            os.lseek(item.fd,0,os.SEEK_SET)
        context.load_cert_chain(f'{descriptors}/{leaf.fd}',f'{descriptors}/{key.fd}')
        context.sni_callback = lambda _connection,hostname,_context: None if hostname == name else ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        check()
        peer = ListenerPeer(context,client['leafSha256'],check,pair_sha256=anchor or material)
        peer._server_name, peer._ca_pem = name, ca_pem
        peer._predecessor = binding.get('predecessorSha256')
        yield peer


def _listener_context(ca_pem):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.verify_flags |= ssl.VERIFY_X509_STRICT
    context.options |= ssl.OP_NO_TICKET
    context.num_tickets = 0
    context.load_verify_locations(cadata=ca_pem)
    return context


def _overlapping_listener(active, candidate):
    # OpenSSL can retain verification settings from the initial context when
    # SNI switches certificates. Only the two approved CAs are supplied there.
    # The selected context's exact leaf pin is still checked after negotiation.
    context = _listener_context(active._ca_pem+candidate._ca_pem)
    choices = {peer._server_name:peer for peer in (active,candidate)}
    if len(choices) != 2 or active._client == candidate._client:
        fail()

    def switch(connection,name,_context):
        peer = choices.get(name)
        if peer is None:
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        connection.context = peer._context
        return None
    context.sni_callback = switch
    listener = ListenerPeer(context,None,active._check,pair_sha256=active.pair_sha256)
    listener._choices = {peer._context:peer for peer in choices.values()}
    return listener


class PreparedPair:
    """Read-only retained pair, bound to the exact approved setup and both roles."""
    def __init__(self, manifest, client_key_sha, authority, public_keys, check):
        self.manifest = manifest
        self.client_key_sha = client_key_sha
        self.authority = authority
        self.public_keys = public_keys
        self.verify = check

    def envelope(self, profile_sha, public_leaf):
        from .recovery_https_edge import PAIR_SCHEMA, SUCCESSOR_PAIR_SCHEMA

        self.verify()
        value = self.manifest
        binding, server, client = (value[name] for name in ('binding','server','client'))
        material = digest(encoded(value))
        generation = binding.get('generationId')
        before = max(value['caNotBeforeSec'],server['notBeforeSec'],client['notBeforeSec'])
        after = min(value['caNotAfterSec'],server['notAfterSec'],client['notAfterSec'])
        _current(before,after)
        packet = {'schema':PAIR_SCHEMA,'operationId':binding['operationId'],
                'installationId':binding['installationId'],'pairId':binding['pairId'],'markerSha256':binding['markerSha256'],
                'pairSha256':binding.get('enrollmentPairSha256',material),'origin':binding['origin'],
                'listenPort':binding['listenPort'],
                'profileSha256':profile_sha,'publicLeafSha256':public_leaf,'serverLeafSha256':server['leafSha256'],
                'clientLeafSha256':client['leafSha256'],'clientFileSha256':client['certificateSha256'],
                'caFileSha256':client['caFileSha256'],'clientKeySha256':self.client_key_sha,
                'notBeforeSec':before,'notAfterSec':after}
        if generation is not None:
            packet.update(schema=SUCCESSOR_PAIR_SCHEMA,generationId=generation,materialSha256=material)
        return packet


@dataclass(frozen=True)
class GenerationReceipt:
    generation: str
    material_sha256: str


def _selection_receipt(value):
    if (type(value) is not dict or set(value) != {'generationId','materialSha256'}
            or not all(hash_value(item) for item in value.values())):
        fail()
    return GenerationReceipt(value['generationId'],value['materialSha256'])


def _selection_transition(before,after):
    active,candidate = after
    previous,pending = before
    if active != previous:
        if active != pending or candidate is not None:
            fail()
    elif pending is not None and candidate is not None and pending != candidate:
        fail()


class _SelectionSnapshot:
    def __init__(self, identity, active, candidate, listener, resources):
        self.identity, self.active, self.candidate = identity, active, candidate
        self.listener, self.resources = listener, resources
        self.borrowed = 0
        self.retired = False

    def retire(self):
        self.retired = True
        if not self.borrowed:
            self.resources.close()


class _ListenerSelection:
    def __init__(self, root, owner, resources):
        from .recovery_worker_provision import _subdirectory

        self._root = root
        generation = owner['pairId']
        self._selector = generation+'.selection.json'
        self._required = generation+'.selection-required.json'
        base = resources.enter_context(_subdirectory(root,generation))
        self._original = resources.enter_context(PrivateFile(base,MANIFEST,16384))
        binding = _document(self._original.body).get('binding')
        approval = {'approvalSha256','reviewSha256','scopeSha256'}
        if (type(binding) is not dict or set(binding) != set(owner)|approval
                or any(binding.get(name) != value for name,value in owner.items())
                or any(not hash_value(binding[name]) for name in approval)):
            fail()
        self._owner = binding
        self.initial = GenerationReceipt(generation,digest(self._original.body))
        self._mutex = threading.Lock()
        self._current = None

    def _identity(self):
        try:
            return seal(os.stat(self._selector,dir_fd=self._root.fd,follow_symlinks=False))
        except FileNotFoundError:
            required = os.path.lexists(self._root.path/self._required)
            if required or self._current is not None and self._current.identity is not None:
                fail()
            return None

    def _read(self, identity, resources):
        if identity is None:
            return self.initial,None
        source = resources.enter_context(PrivateFile(self._root,self._selector,4096))
        if source.identity != identity:
            fail()
        selection = _document(source.body)
        if (set(selection) != {'schema','markerSha256','enrollmentPairSha256','active','candidate'}
                or selection['schema'] != SELECTION or selection['markerSha256'] != self._owner['markerSha256']
                or selection['enrollmentPairSha256'] != self.initial.material_sha256):
            fail()
        active = _selection_receipt(selection['active'])
        candidate = None if selection['candidate'] is None else _selection_receipt(selection['candidate'])
        return active,candidate

    def _open(self, receipt, resources):
        owner = self._owner
        if receipt.generation == self.initial.generation:
            if receipt != self.initial:
                fail()
            return resources.enter_context(_open_listener_generation(owner,receipt.generation))
        return resources.enter_context(_open_listener_generation(owner,receipt.generation,
                anchor=self.initial.material_sha256,expected_sha=receipt.material_sha256))

    def _compile(self, active, candidate, resources):
        listener = self._open(active,resources)
        if candidate is None:
            return listener
        if candidate.generation in (self.initial.generation,active.generation):
            fail()
        pending = self._open(candidate,resources)
        if pending._predecessor != active.material_sha256:
            fail()
        return _overlapping_listener(listener,pending)

    def _load(self):
        fcntl.flock(self._root.fd,fcntl.LOCK_SH)
        try:
            with ExitStack() as resources:
                identity = self._identity()
                active,candidate = self._read(identity,resources)
                previous = self._current
                if previous is not None:
                    _selection_transition((previous.active,previous.candidate),(active,candidate))
                listener = self._compile(active,candidate,resources)
                if self._identity() != identity:
                    fail()
                return _SelectionSnapshot(identity,active,candidate,listener,resources.pop_all())
        finally:
            fcntl.flock(self._root.fd,fcntl.LOCK_UN)

    @contextmanager
    def borrow(self):
        self._original.verify()
        with self._mutex:
            identity = self._identity()
            snapshot = self._current
            if snapshot is None or snapshot.identity != identity:
                self._current = self._load()
                if snapshot is not None:
                    snapshot.retire()
                snapshot = self._current
            snapshot.borrowed += 1
        try:
            yield snapshot.listener
        finally:
            with self._mutex:
                snapshot.borrowed -= 1
                if snapshot.retired and not snapshot.borrowed:
                    snapshot.resources.close()

    def close(self):
        with self._mutex:
            if self._current is not None:
                self._current.retire()
                self._current = None


def publish_listener_selection(plan,intent,expected,target,check):
    """Compare and publish an approved stage, rollback or commit for the live listener."""
    from .recovery_listener_install import _new_file

    def record(receipt):
        if receipt is None:
            return None
        if type(receipt) is not GenerationReceipt:
            fail()
        return {'generationId':receipt.generation,'materialSha256':receipt.material_sha256}

    owner = binding_for(plan,intent)
    check()
    if (type(expected) is not tuple or len(expected) != 2 or type(target) is not tuple or len(target) != 2
            or any(type(items[0]) is not GenerationReceipt for items in (expected,target))):
        fail()
    _selection_transition(expected,target)
    with PrivateDirectory(LISTENER_ROOT) as root, ExitStack() as pins:
        fcntl.flock(root.fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
        selected = _ListenerSelection(root,owner,pins)
        if intent['pairSha256'] != selected.initial.material_sha256:
            fail()
        identity = selected._identity()
        observed = selected._read(identity,pins)
        if observed != expected and observed != target:
            fail()
        active,candidate = target
        selected._compile(active,candidate,pins)
        body = {'schema':SELECTION,'markerSha256':owner['markerSha256'],
                'enrollmentPairSha256':selected.initial.material_sha256,
                'active':record(active),'candidate':record(candidate)}
        content = encoded(body)
        destination = root.path/selected._selector
        pending = root.path/('.'+selected._selector+'.next')
        if observed != target or identity is None:
            _new_file(pending,content,0o600)
            with PrivateFile(root,pending.name,4096) as prepared:
                check()
                prepared.verify()
                if prepared.body != content or selected._identity() != identity:
                    fail()
                os.replace(pending.name,destination.name,src_dir_fd=root.fd,dst_dir_fd=root.fd)
        elif os.path.lexists(pending) or os.path.lexists(pending.with_name('.'+pending.name+'.pending')):
            fail()
        os.fsync(root.fd)
        _new_file(root.path/selected._required,encoded({'markerSha256':owner['markerSha256'],
                  'enrollmentPairSha256':selected.initial.material_sha256}),0o600)
        with PrivateFile(root,destination.name,4096) as published:
            if published.body != content:
                fail()
            check()
            published.verify()
        return digest(content)


def _successor_binding(owner, enrollment_sha, previous_sha, day):
    if (not hash_value(enrollment_sha) or not hash_value(previous_sha)
            or type(day) is not int or not 0 < day <= int(time.time() // SECONDS_PER_DAY)):
        fail()
    fields = {'schema':SUCCESSOR,'enrollmentPairSha256':enrollment_sha,'predecessorSha256':previous_sha,
              'renewalDay':day}
    return {**owner,**fields,'generationId':digest(encoded([owner,fields]))}


def _read_successor_binding(value, owner, enrollment_sha, generation):
    if type(value) is not dict:
        fail()
    expected = _successor_binding(owner,enrollment_sha,value.get('predecessorSha256'),value.get('renewalDay'))
    if value != expected or generation != expected['generationId'] or generation == owner['pairId']:
        fail()
    return expected


def prepare_successor(plan, intent, previous, day, check, *, expected_sha=None):
    """Stage a successor to the retained generation selected by the caller's approval guard."""
    owner = binding_for(plan,intent)
    anchor = intent['pairSha256']
    check()
    with ExitStack() as retained:
        original = retained.enter_context(_held_generation(owner,owner['pairId'],anchor,current=False))
        forbidden = original.public_keys
        predecessor = anchor
        if previous is not None:
            held = retained.enter_context(held_successor_pair(plan,intent,previous,current=False))
            forbidden = forbidden | held.public_keys
            predecessor = previous.material_sha256

        def guard():
            check()
            original.verify()
            if previous is not None:
                held.verify()

        binding = _successor_binding(owner,anchor,predecessor,day)
        material = _prepare_generation(binding,guard,expected_sha=expected_sha,forbidden_keys=forbidden)
        return GenerationReceipt(binding['generationId'],material)


@contextmanager
def held_successor_pair(plan,intent,receipt,*,current=True):
    """Validate retained successor bytes against the exact reviewed material digest."""
    if type(receipt) is not GenerationReceipt:
        fail()
    with _held_generation(binding_for(plan,intent),receipt.generation,receipt.material_sha256,
                          anchor=intent['pairSha256'],current=current) as pair:
        yield pair


@contextmanager
def held_prepared_pair(plan, intent, *, current=True):
    """Reopen both protected roles without any path that can create material."""
    binding = binding_for(plan,intent)
    with _held_generation(binding,binding['pairId'],intent['pairSha256'],current=current) as pair:
        yield pair


@contextmanager
def _held_generation(owner,generation,material_sha,*,anchor=None,current=True):
    from .recovery_worker_provision import _subdirectory

    if (not hash_value(generation) or not hash_value(material_sha)
            or (owner['schema'] == SECONDARY_STAGE and anchor is not None)):
        fail()
    listener_root, authority_root = _role_roots(owner)
    with (PrivateDirectory(listener_root) as local, PrivateDirectory(authority_root) as root,
          _subdirectory(local,generation) as listener, _subdirectory(root,generation) as authority,
          ExitStack() as pins):
        def sources(directory, inventory):
            result = {}
            for name in sorted(inventory):
                handle = pins.enter_context(PrivateFile(directory,name,MAX_CERT if name != MANIFEST else 16384))
                if mount_id(handle.fd) != mount_id(directory.fd):
                    fail()
                result[name] = handle
            return result

        _generation_prefix(listener,authority,complete=True)
        server = sources(listener,LISTENER_FILES)
        client = sources(authority,AUTHORITY_FILES)
        record = _document(server[MANIFEST].body)
        binding = owner if anchor is None else _read_successor_binding(record.get('binding'),owner,anchor,generation)
        if (digest(server[MANIFEST].body) != material_sha or record['binding'] != binding
                or record.get('schema') != PAIR or _document(client['authority.json'].body) != binding
                or server['ca.pem'].body != client['ca.pem'].body):
            fail()
        ca = server['ca.pem'].body
        ca_key = client['ca-key.pem'].body
        ca_sha, ca_dates = _validate_authority(ca,ca_key,generation,authority.path,current=current)
        public_keys = {digest(_inspect_key(ca_key))}
        if (ca_sha,(record['caNotBeforeSec'],record['caNotAfterSec'])) != (record['caSha256'],ca_dates):
            fail()
        for role, files, directory in (('server',server,listener),('client',client,authority)):
            facts = _validate_leaf(files[role+'.pem'].body,files[role+'-key.pem'].body,ca,
                                   role=role,pair=generation,path=directory.path,
                                   server_name=_server_name(binding),
                                   current=current)
            public_keys.add(facts['publicKeySha256'])
            key_sha = facts['keySha256']
            public = facts if role == 'server' else {k:v for k,v in facts.items() if k != 'keySha256'}
            if public != record[role]:
                fail()
        if (len(public_keys) != 3 or _document(client[MANIFEST].body) != {**record,'clientKeySha256':key_sha}
                or client['server.cnf'].body != _extension('server',_server_name(binding))
                or client['client.cnf'].body != _extension('client',CLIENT_NAME)):
            fail()

        def verify():
            _generation_prefix(listener,authority,complete=True)
            if current:
                _current(*ca_dates)
                for role in ('server','client'):
                    values = record[role]
                    _current(values['notBeforeSec'],values['notAfterSec'])
            for pinned in (*server.values(),*client.values()):
                pinned.verify()

        verify()
        yield PreparedPair(record,key_sha,authority.path,frozenset(public_keys),verify)
        verify()
