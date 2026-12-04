"""Private pairing and TLS use the fixed installed recovery listener."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import http.client
import importlib.util
import os
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import time
import unittest
from unittest import mock

from orbis_sentinel import bootstrap_control, recovery_backend_tls as backend, recovery_config, recovery_control
from orbis_sentinel import recovery_gateway, recovery_https_edge as edge, recovery_listener_install as listener
from orbis_sentinel import recovery_runtime, recovery_sessions
from orbis_sentinel.bootstrap_source import decode, digest, encoded

SOURCE = Path(__file__).resolve().parents[1]
OP = '1' * 64
PAIR = '2' * 64
INSTALLATION = '3' * 64
ORIGIN = 'https://recovery.example.test:8443'
IMAGE = 'sha256:' + '7' * 64


class KeyEncodingTests(unittest.TestCase):
    def test_portable_authority_pipe_transfers_the_maximum_body(self):
        authority = b'x' * backend.MAX_CERT
        received = []

        def verify(command, **kwargs):
            descriptor = kwargs['pass_fds'][0]
            self.assertEqual(command[-1],f'/dev/fd/{descriptor}')
            with open(command[-1],'rb') as stream:
                received.append(stream.read())
            return backend.subprocess.CompletedProcess(command,0,b'leaf: OK\n',b'')

        with (mock.patch.object(backend.sys,'platform','darwin'),
              mock.patch.object(backend.subprocess,'run',side_effect=verify)):
            backend._purpose(b'leaf',authority,'sslserver',None)
        self.assertEqual(received,[authority])
        self.assertFalse(any(thread.name == 'orbis-public-ca' for thread in threading.enumerate()))

    def test_portable_authority_writer_retires_after_timeout_or_spawn_failure(self):
        for error in [backend.subprocess.TimeoutExpired('openssl',12),OSError('fixture spawn refusal')]:
            with (self.subTest(error=type(error).__name__),
                  mock.patch.object(backend.sys,'platform','darwin'),
                  mock.patch.object(backend.subprocess,'run',side_effect=error),
                  self.assertRaises(type(error))):
                backend._purpose(b'leaf',b'x' * backend.MAX_CERT,'sslserver',None)
            self.assertFalse(any(thread.name == 'orbis-public-ca' for thread in threading.enumerate()))

    def test_generated_key_round_trips_without_replacing_its_identity(self):
        from orbis_sentinel.recovery_https_install import _ssl

        body = backend._new_key()
        self.assertEqual(backend._inspect_key(body), _ssl('pkey','-pubout','-outform','DER',value=body))

    def test_noncanonical_or_additional_key_material_is_rejected(self):
        body = backend._new_key()
        variants = [b'ignored preamble\n'+body, body+body,
                    body.replace(b'\n',b'\n\n',1), body.rstrip()+b'\n\n']
        for value in variants:
            with self.subTest(bytes=len(value)), self.assertRaises(ValueError):
                backend._inspect_key(value)

    def test_legacy_or_encrypted_encoding_is_rejected(self):
        from orbis_sentinel.recovery_https_install import _ssl

        body = backend._new_key()
        legacy = _ssl('ec','-outform','PEM',value=body)
        encrypted = _ssl('pkcs8','-topk8','-v2','aes-256-cbc','-passout','pass:synthetic-fixture',value=body)
        for value in [legacy, encrypted]:
            with self.subTest(bytes=len(value)), self.assertRaises(ValueError):
                backend._inspect_key(value)


class Pairs(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix='p')
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.private = self.root/'issuer'
        self.receiver = self.root/'receiver'
        self.patch(backend,'LISTENER_ROOT',self.receiver)
        self.patch(backend,'AUTHORITY_ROOT',self.private)
        self.patch(recovery_sessions,'_OWNER_UID',os.getuid())
        self.patch(recovery_control,'_OWNER_UID',os.getuid())
        self.patch(bootstrap_control,'_OWNER_UID',os.getuid())
        self.patch(recovery_config,'_OWNER_UID',os.getuid())
        self.patch(recovery_runtime,'_require_root')
        self.recovery = self.root/'r'
        self.recovery.mkdir(mode=0o700)
        self.config = self.recovery/'config.json'
        self.marker = self.root/'setup.json'
        self.patch(listener,'RECOVERY_CONFIG',self.config)
        self.patch(listener,'SETUP_CONFIG',self.marker)
        self.port = 4400
        self.config_body = {'schema':'orbis.sentinel-recovery-config.v1','origin':ORIGIN,
            'directory':str(self.recovery), 'imageId':IMAGE,'listenPort':self.port,'statusSocket':listener.STATUS_SOCKET}
        self.marker_body = {'schema':listener.BUILTIN_MARKER,'operationId':OP,'installationId':INSTALLATION,
            'origin':ORIGIN,'configSha256':digest(encoded(self.config_body)),
            'transport':{'mode':backend.MODE,'pairId':PAIR}}
        self.plan = {'operationId':OP,'scope':{'origin':ORIGIN,'installationId':INSTALLATION},
            'listenPort':self.port,'markerSha256':digest(encoded(self.marker_body)),
            'configSha256':digest(encoded(self.config_body)),
            'transport':{'mode':backend.MODE,'pairId':PAIR,'origin':{'operationId':'a'*64}}}
        self.intent = {'reviewSha256':'4'*64,'approvalSha256':'5'*64}

    def patch(self,obj,name,*args,**kwargs):
        patch = mock.patch.object(obj,name,*args,**kwargs)
        self.addCleanup(patch.stop)
        return patch.start()

    @staticmethod
    def write(path,value):
        path.write_bytes(value)
        path.chmod(0o600)

    def prepare(self, check=lambda:None):
        return backend.prepare_pair(self.plan,self.intent,check)

    def device(self, role='client', *, send=True):
        issuer = self.private/PAIR
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_verify_locations(cafile=issuer/'ca.pem')
        if send:
            folder = issuer if role == 'client' else self.receiver/PAIR
            context.load_cert_chain(folder/(role+'.pem'),folder/(role+'-key.pem'))
        return context

    def same_authority_different_client(self, *, issuer=None):
        from orbis_sentinel.recovery_https_install import _ssl

        issuer = self.private/PAIR if issuer is None else issuer
        extra = self.root/'other-leaf'
        extra.mkdir(mode=0o700)
        private = extra/'client-key.pem'
        self.write(private,backend._new_key())
        leaf = extra/'client.pem'
        request = _ssl('req','-new','-key',str(private),'-subj','/CN='+backend.CLIENT_NAME)
        self.write(leaf,_ssl('x509','-req','-sha256','-CA',str(issuer/'ca.pem'),'-CAkey',str(issuer/'ca-key.pem'),
            '-set_serial','0x1234567890','-days','3','-extfile',str(issuer/'client.cnf'),'-extensions','leaf',value=request))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile=issuer/'ca.pem')
        context.load_cert_chain(leaf,private)
        return context

    def test_prepare_returns_stable_exact_role_separated_custody(self):
        bind = self.prepare()
        self.assertEqual(self.prepare(), bind)
        self.assertEqual(set(os.listdir(self.receiver/PAIR)),backend.LISTENER_FILES)
        self.assertEqual(set(os.listdir(self.private/PAIR)),backend.AUTHORITY_FILES)
        record = (self.receiver/PAIR/backend.MANIFEST).read_bytes()
        self.assertEqual(digest(record),bind)
        parts = decode(record)
        self.assertNotIn('clientKeySha256',parts)
        self.assertNotEqual(parts['server']['leafSha256'],parts['client']['leafSha256'])
        self.assertNotEqual(parts['server']['publicKeySha256'],parts['client']['publicKeySha256'])
        self.assertFalse((self.receiver/PAIR/'client-key.pem').exists())
        self.assertFalse((self.private/PAIR/'server-key.pem').exists())
        with self.assertRaises(ValueError):
            self.prepare(lambda: (_ for _ in ()).throw(ValueError('guard changed')))

    def test_prepared_pair_replay_can_use_writable_role_roots_under_readonly_parents(self):
        manifest = self.prepare()
        mkdir = os.mkdir

        def writable_role_only(name,*args,**kwargs):
            if name in (self.receiver.name,self.private.name):
                raise PermissionError('Fixture role parent is read-only')
            return mkdir(name,*args,**kwargs)

        with mock.patch.object(os,'mkdir',side_effect=writable_role_only):
            self.assertEqual(self.prepare(),manifest)

    def test_portable_purpose_verification_never_creates_a_generation_file(self):
        self.prepare()
        folder = self.receiver/PAIR
        before = {path.name:path.read_bytes() for path in folder.iterdir()}
        run = backend.subprocess.run

        def verify(*args, **kwargs):
            self.assertEqual(set(os.listdir(folder)),backend.LISTENER_FILES)
            return run(*args, **kwargs)

        # A named temporary file has a create/unlink window, even when the
        # resulting descriptor is anonymous. A running listener checks this
        # exact directory concurrently and must never observe that window.
        with (mock.patch.object(backend.sys,'platform','darwin'),
              mock.patch.object(tempfile,'TemporaryFile',side_effect=AssertionError('generation mutation')),
              mock.patch.object(backend.subprocess,'run',side_effect=verify)):
            backend._purpose(before['server.pem'],before['ca.pem'],'sslserver',folder)
            with self.assertRaises(ValueError):
                backend._purpose(before['server.pem'],before['ca.pem'],'sslclient',folder)
        self.assertEqual({path.name:path.read_bytes() for path in folder.iterdir()},before)

    def test_exact_interrupted_manifest_publication_replays_same_keys(self):
        from orbis_sentinel import recovery_https_install
        publish = recovery_https_install._exact_component
        def interrupt(directory,name,body):
            if directory.path == self.receiver/PAIR and name == backend.MANIFEST:
                self.write(directory.path/('.'+name+'.pending'),body)
                raise OSError('lost publication reply')
            return publish(directory,name,body)
        with mock.patch.object(recovery_https_install,'_exact_component',side_effect=interrupt):
            with self.assertRaises(OSError):
                self.prepare()
        key = self.receiver/PAIR/'server-key.pem'
        before = key.read_bytes()
        self.prepare()
        self.assertEqual(key.read_bytes(),before)
        self.assertFalse((self.receiver/PAIR/('.'+backend.MANIFEST+'.pending')).exists())

    def test_successors_keep_enrollment_and_use_unique_role_keys_after_expiry(self):
        from orbis_sentinel import recovery_https_install

        openssl = recovery_https_install._ssl
        def short_leaves(*args, **kwargs):
            return openssl(*(item if item != '90' else '1' for item in args),**kwargs)
        with mock.patch.object(recovery_https_install,'_ssl',side_effect=short_leaves):
            anchor = self.prepare()
        intent = {**self.intent,'pairSha256':anchor}
        base = self.receiver/PAIR/backend.MANIFEST
        initial = base.read_bytes()
        initial_end = decode(initial)['client']['notAfterSec']
        day = int(time.time() // backend.SECONDS_PER_DAY)
        with mock.patch.object(backend.time,'time',return_value=initial_end):
            with self.assertRaises(ValueError), backend.held_prepared_pair(self.plan,intent):
                self.fail('Original pair still considered current')
            with self.assertRaises(ValueError), backend.open_listener(
                    self.marker_body,self.plan['markerSha256'],self.config_body):
                self.fail('Old certificates are still accepted by the server')
            first = backend.prepare_successor(self.plan,intent,None,day,lambda:None)
            self.assertEqual(first,backend.prepare_successor(self.plan,intent,None,day,lambda:None,
                                                               expected_sha=first.material_sha256))
            second = backend.prepare_successor(self.plan,intent,first,day,lambda:None)
        self.assertEqual(base.read_bytes(),initial)
        with (backend.held_prepared_pair(self.plan,intent) as original,
              backend.held_successor_pair(self.plan,intent,first) as successor,
              backend.held_successor_pair(self.plan,intent,second) as later):
            self.assertEqual(successor.manifest['binding']['predecessorSha256'],anchor)
            self.assertEqual(later.manifest['binding']['predecessorSha256'],first.material_sha256)
            self.assertEqual(len(original.public_keys | successor.public_keys | later.public_keys),9)
            self.assertEqual(later.manifest['binding']['pairId'],PAIR)
        for previous, altered in ((first,{**intent,'approvalSha256':'9'*64}),
                                  (backend.GenerationReceipt(first.generation,'9'*64),intent)):
            with self.subTest(previous=previous), self.assertRaises(ValueError):
                backend.prepare_successor(self.plan,altered,previous,
                                          int(time.time() // backend.SECONDS_PER_DAY),lambda:None)

    def test_successor_manifest_transaction_replays_and_does_not_touch_active_pair(self):
        from orbis_sentinel import recovery_https_install

        intent = {**self.intent,'pairSha256':self.prepare()}
        day = int(time.time() // backend.SECONDS_PER_DAY)
        original = {entry.name:entry.read_bytes() for entry in (self.receiver/PAIR).iterdir()}
        publish = recovery_https_install._exact_component

        def intercept(directory,name,body):
            if name == backend.MANIFEST and directory.path.parent == self.receiver:
                self.write(directory.path/('.'+name+'.pending'),body)
                raise OSError('fixture lost successor write response')
            return publish(directory,name,body)

        with mock.patch.object(recovery_https_install,'_exact_component',side_effect=intercept):
            with self.assertRaises(OSError):
                backend.prepare_successor(self.plan,intent,None,day,lambda:None)
        generated, = (folder for folder in self.receiver.iterdir() if folder.name != PAIR)
        manifest = generated/('.'+backend.MANIFEST+'.pending')
        candidate = backend.GenerationReceipt(generated.name,digest(manifest.read_bytes()))
        leaf = (generated/'server.pem').read_bytes()
        with self.assertRaises(ValueError), backend.held_successor_pair(self.plan,intent,candidate):
            self.fail('Incomplete successor opened')
        self.assertEqual(backend.prepare_successor(self.plan,intent,None,day,lambda:None),candidate)
        self.assertEqual((generated/'server.pem').read_bytes(),leaf)
        self.assertFalse(manifest.exists())
        self.assertEqual({entry.name:entry.read_bytes() for entry in (self.receiver/PAIR).iterdir()},original)

    def test_successor_envelope_and_listener_authenticate_only_exact_matching_peer(self):
        self.config_body.update(origin=edge.LOCAL_ORIGIN,listenPort=edge.LOCAL_UPSTREAM_PORT)
        self.marker_body.update(origin=edge.LOCAL_ORIGIN,configSha256=digest(encoded(self.config_body)))
        self.plan.update(scope={**self.plan['scope'],'origin':edge.LOCAL_ORIGIN},listenPort=edge.LOCAL_UPSTREAM_PORT,
                         markerSha256=digest(encoded(self.marker_body)),configSha256=self.marker_body['configSha256'])
        anchor = self.prepare()
        intent = {**self.intent,'pairSha256':anchor}
        receipt = backend.prepare_successor(self.plan,intent,None,int(time.time() // backend.SECONDS_PER_DAY),lambda:None)
        config = {'origin':edge.LOCAL_ORIGIN,'upstreamPort':edge.LOCAL_UPSTREAM_PORT,
                  'bind':edge.LOCAL_BIND,'allow':'127.0.0.0/8'}
        profile = encoded(config)
        public_chain = (self.receiver/PAIR/'server.pem').read_bytes()

        def roundtrip(client, peer):
            def serve(sock):
                with peer.authenticate(sock,time.monotonic()+2,threading.Event()) as tls:
                    return tls.recv(2)

            raw_client, raw_server = socket.socketpair()
            with raw_client, raw_server, ThreadPoolExecutor(max_workers=1) as pool:
                raw_client.settimeout(2)
                future = pool.submit(serve,raw_server)
                with client.authenticate(raw_client) as tls:
                    tls.sendall(b'ok')
                    return future.result(timeout=3)

        with (ExitStack() as handles,
              backend.open_listener(self.marker_body,self.plan['markerSha256'],self.config_body) as old,
              backend.open_successor_listener(self.marker_body,self.plan['markerSha256'],self.config_body,anchor,receipt) as new,
              backend.held_prepared_pair(self.plan,intent) as initial,
              backend.held_successor_pair(self.plan,intent,receipt) as successor):
            def client_for(pair):
                packet = pair.envelope(digest(profile),edge._leaf_hash(public_chain))
                files = [handles.enter_context((pair.authority/name).open('rb'))
                         for name in ('ca.pem','client.pem','client-key.pem')]
                credentials = [None,*[(item.fileno(),item.read()) for item in files]]
                return edge.PendingBackendTLS(packet,credentials,config,profile,public_chain,pair.verify)

            first, later = client_for(initial),client_for(successor)
            self.assertEqual(new.pair_sha256,old.pair_sha256)
            self.assertEqual(first.local_publication,later.local_publication)
            for matching in ((first,old),(later,new)):
                self.assertEqual(roundtrip(*matching),b'ok')
            for crossed in ((first,new),(later,old)):
                with self.assertRaises(ssl.SSLError):
                    roundtrip(*crossed)
        rejected = backend.GenerationReceipt(receipt.generation,'8'*64)
        with self.assertRaises(ValueError), backend.open_successor_listener(
                self.marker_body,self.plan['markerSha256'],self.config_body,anchor,rejected):
            self.fail('Unreviewed material opened a server context')

    def test_one_running_recovery_listener_overlaps_and_retires_exact_tls_generations(self):
        anchor = self.prepare()
        intent = {**self.intent,'pairSha256':anchor}
        receipt = backend.prepare_successor(self.plan,intent,None,int(time.time() // backend.SECONDS_PER_DAY),lambda:None)
        initial = backend.GenerationReceipt(PAIR,anchor)
        original, overlap, committed = (initial,None), (initial,receipt), (receipt,None)
        target = self.receiver/(PAIR+'.selection.json')
        marker_sha = self.plan['markerSha256']
        self.write(self.config,encoded(self.config_body))
        self.write(self.marker,encoded(self.marker_body))
        replace = os.replace

        def select(before,after):
            # The request thread can still hold a shared selection lock as
            # the client observes its response or TLS rejection.
            deadline = time.monotonic() + 3
            while True:
                try:
                    return backend.publish_listener_selection(self.plan,intent,before,after,lambda:None)
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.01)

        def interrupt(src,dst,*args,**kwargs):
            if dst == target.name:
                raise OSError('lost fixture write before publish')
            return replace(src,dst,*args,**kwargs)

        def lost_reply(src,dst,*args,**kwargs):
            result = replace(src,dst,*args,**kwargs)
            if dst == target.name:
                raise OSError('lost fixture reply after publish')
            return result

        ready, stop = threading.Event(), threading.Event()
        addresses, errors = [], []
        def bound(address):
            addresses.append(address)
            ready.set()

        def query(ca,pair,protocol):
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.minimum_version = context.maximum_version = protocol
            issuer = self.private/ca
            identity = self.private/pair
            context.load_verify_locations(cafile=issuer/'ca.pem')
            context.load_cert_chain(identity/'client.pem',identity/'client-key.pem')
            name = edge.backend_server_name(None if ca == PAIR else ca)
            request = (b'GET /sentinel/recovery/ HTTP/1.1\r\nHost: recovery.example.test:8443\r\n'
                       b'Connection: close\r\n\r\n')
            with socket.create_connection(addresses[0],timeout=3) as raw, context.wrap_socket(raw,server_hostname=name) as tls:
                tls.sendall(request)
                with http.client.HTTPResponse(tls) as response:
                    response.begin()
                    return response.status

        with recovery_config.RecoveryConfig(self.config) as config, listener.setup_profile(config,self.config) as setup:
            def serve():
                try:
                    recovery_runtime.run_recovery(directory=str(self.recovery),image_id=IMAGE,origin=ORIGIN,
                        address=('127.0.0.1',0),status=lambda:None,stop=stop,ready=bound,check=setup.verify,
                        control=True,setup=setup,installed_listener=True,backend=setup.backend)
                except BaseException as error:
                    errors.append(error)
                    ready.set()

            thread = threading.Thread(target=serve)
            thread.start()
            protocol = ssl.TLSVersion.TLSv1_3
            denied = (ssl.SSLError,ConnectionResetError,BrokenPipeError,http.client.RemoteDisconnected)
            try:
                self.assertTrue(ready.wait(3))
                self.assertEqual(errors,[])
                self.assertEqual(query(PAIR,PAIR,protocol),200)
                with self.assertRaises(denied):
                    query(receipt.generation,receipt.generation,protocol)
                with (mock.patch.object(backend.os,'replace',side_effect=interrupt),
                      self.assertRaisesRegex(OSError, 'lost fixture write before publish')):
                    select(original,overlap)
                self.assertFalse(target.exists())
                self.assertEqual(query(PAIR,PAIR,protocol),200)
                self.assertEqual(select(original,overlap),select(original,overlap))
                for version in (ssl.TLSVersion.TLSv1_2,ssl.TLSVersion.TLSv1_3):
                    self.assertEqual(query(PAIR,PAIR,version),200)
                    self.assertEqual(query(receipt.generation,receipt.generation,version),200)
                    for trust, credential in ((PAIR,receipt.generation),(receipt.generation,PAIR)):
                        with self.assertRaises(denied):
                            query(trust,credential,version)
                select(overlap,original)
                with self.assertRaises(denied):
                    query(receipt.generation,receipt.generation,protocol)
                self.assertEqual(query(PAIR,PAIR,protocol),200)
                select(original,overlap)
                self.assertEqual(query(receipt.generation,receipt.generation,protocol),200)
                with (mock.patch.object(backend.os,'replace',side_effect=lost_reply),
                      self.assertRaisesRegex(OSError, 'lost fixture reply after publish')):
                    select(overlap,committed)
                self.assertEqual(select(overlap,committed),digest(target.read_bytes()))
                self.assertEqual(query(receipt.generation,receipt.generation,protocol),200)
                with self.assertRaises(denied):
                    query(PAIR,PAIR,protocol)
                with self.assertRaises(ValueError):
                    select(overlap,original)
                self.assertEqual(setup.backend.pair_sha256,anchor)
                self.assertTrue(thread.is_alive())
                self.assertEqual(len(addresses),1)
            finally:
                stop.set()
                thread.join(4)
            self.assertFalse(thread.is_alive())
            self.assertEqual(errors,[])
        with backend.open_listener(self.marker_body,marker_sha,self.config_body) as restarted:
            self.assertEqual(restarted.pair_sha256,anchor)
        target.unlink()
        with self.assertRaises(ValueError), backend.open_listener(self.marker_body,marker_sha,self.config_body):
            self.fail('Missing required selection reverted to the original pair')

    def test_listener_selection_cannot_cross_the_original_approval(self):
        anchor = self.prepare()
        altered = backend.binding_for(self.plan,{**self.intent,'approvalSha256':'e'*64})
        day = int(time.time() // backend.SECONDS_PER_DAY)
        binding = backend._successor_binding(altered,anchor,anchor,day)
        material = backend._prepare_generation(binding,lambda:None)
        marker_sha = self.plan['markerSha256']
        select = {'schema':backend.SELECTION,'markerSha256':marker_sha,'enrollmentPairSha256':anchor,
                  'active':{'generationId':PAIR,'materialSha256':anchor},
                  'candidate':{'generationId':binding['generationId'],'materialSha256':material}}
        self.write(self.receiver/(PAIR+'.selection.json'),encoded(select))
        with self.assertRaises(ValueError), backend.open_listener(self.marker_body,marker_sha,self.config_body):
            self.fail('A different approval selected a successor')

    def test_partial_pending_key_stays_unpublished_and_prepared_keys_are_never_reissued(self):
        from orbis_sentinel import recovery_listener_install
        publish = recovery_listener_install._new_file
        def interrupt(path,body,mode):
            if path.name == 'server-key.pem':
                self.write(path.with_name('.server-key.pem.pending'),b'partial private key fixture')
                raise OSError('interrupted key')
            return publish(path,body,mode)
        with mock.patch.object(recovery_listener_install,'_new_file',side_effect=interrupt):
            with self.assertRaises(OSError):
                self.prepare()
        folder = self.receiver/PAIR
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertEqual((folder/'.server-key.pem.pending').read_bytes(),b'partial private key fixture')
        self.assertFalse((folder/'server-key.pem').exists())
        (folder/'.server-key.pem.pending').unlink()
        digest_before = self.prepare()
        (folder/'server-key.pem').unlink()
        with self.assertRaises(ValueError):
            backend.prepare_pair(self.plan,self.intent,lambda:None,expected_sha=digest_before)
        self.assertFalse((folder/'server-key.pem').exists())

    def test_existing_ca_key_cannot_be_promoted_as_the_listener_key(self):
        from orbis_sentinel import recovery_listener_install
        publish = recovery_listener_install._new_file
        private = self.private/PAIR/'ca-key.pem'
        pending = self.receiver/PAIR/'.server-key.pem.pending'
        def crossed(path,body,mode):
            if path.name == 'server-key.pem':
                self.write(pending,private.read_bytes())
                raise OSError('fixture interrupted key')
            return publish(path,body,mode)
        with mock.patch.object(recovery_listener_install,'_new_file',side_effect=crossed):
            with self.assertRaises(OSError):
                self.prepare()
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertEqual(pending.read_bytes(),private.read_bytes())
        self.assertFalse((self.receiver/PAIR/'server-key.pem').exists())
        self.assertFalse((self.receiver/PAIR/'server.pem').exists())

    def test_stale_pair_refuses_before_reservation_or_socket(self):
        self.prepare()
        self.write(self.config,encoded(self.config_body))
        self.write(self.marker,encoded(self.marker_body))
        material = decode((self.receiver/PAIR/backend.MANIFEST).read_bytes())
        for expires in (material['server']['notAfterSec'],material['caNotAfterSec']):
            with recovery_config.RecoveryConfig(self.config) as config, mock.patch.object(
                    backend.time,'time',return_value=expires), self.assertRaises(ValueError):
                with listener.setup_profile(config,self.config):
                    self.fail('Stale credentials reached listener setup')
        self.assertFalse((self.recovery/listener.STORE_BINDING).exists())
        self.assertFalse((self.recovery/'recovery.sqlite3').exists())

    def test_missing_or_crossed_marker_and_generation_refuse_before_store(self):
        self.write(self.config,encoded(self.config_body))
        self.prepare()
        with recovery_config.RecoveryConfig(self.config) as config:
            with self.assertRaises(ValueError):
                with listener.setup_profile(config,self.config):
                    pass
            self.write(self.marker,encoded({**self.marker_body,'installationId':'f'*64}))
            with self.assertRaises(ValueError):
                with listener.setup_profile(config,self.config):
                    pass
            self.write(self.marker,encoded(self.marker_body))
            (self.receiver/PAIR/'ca.pem').unlink()
            with self.assertRaises(ValueError):
                with listener.setup_profile(config,self.config):
                    pass
        self.assertFalse((self.recovery/'recovery.sqlite3').exists())

    def test_real_pair_reaches_single_sessions_handler_and_refuses_wrong_peer(self):
        self.prepare()
        self.write(self.config,encoded(self.config_body))
        self.write(self.marker,encoded(self.marker_body))
        stop, ready = threading.Event(), threading.Event()
        observations = []
        with recovery_config.RecoveryConfig(self.config) as config, listener.setup_profile(config,self.config) as setup:
            addresses, errors = [], []
            def known(address):
                addresses.append(address)
                ready.set()
            def run():
                try:
                    recovery_runtime.run_recovery(directory=str(self.recovery),image_id=IMAGE,origin=ORIGIN,
                        address=('127.0.0.1',0),status=lambda:None,stop=stop,ready=known,check=setup.verify,
                        control=True,setup=setup,installed_listener=True,backend=setup.backend)
                except BaseException as error:
                    errors.append(error)
                    ready.set()
            handle = recovery_gateway._Handler._handle
            def observed(handler):
                observations.append(handler.path)
                return handle(handler)
            with mock.patch.object(recovery_gateway._Handler,'_handle',new=observed), mock.patch.multiple(
                    recovery_gateway._Handler, do_GET=observed):
                thread = threading.Thread(target=run)
                thread.start()
                try:
                    self.assertTrue(ready.wait(3))
                    self.assertEqual(errors,[])
                    address = addresses[0]
                    with self.assertRaises(BlockingIOError):
                        recovery_sessions.RecoverySessions(self.recovery,setup=setup)
                    request = (b'GET /sentinel/recovery/ HTTP/1.1\r\nHost: recovery.example.test:8443\r\n'
                               b'Connection: close\r\n\r\n')
                    def attempt(context,name):
                        with socket.create_connection(address,timeout=2) as raw, context.wrap_socket(raw,server_hostname=name) as tls:
                            tls.sendall(request)
                            response = http.client.HTTPResponse(tls)
                            try:
                                response.begin()
                                return response.status, response.getheader('Set-Cookie')
                            finally:
                                response.close()
                    with socket.create_connection(address,timeout=2) as raw:
                        raw.sendall(request)
                        try:
                            self.assertEqual(raw.recv(1),b'')
                        except ConnectionResetError:
                            pass
                    for ctx,name in ((self.device(send=False),backend.SERVER_NAME),
                                     (self.device('server'),backend.SERVER_NAME),
                                     (self.same_authority_different_client(),backend.SERVER_NAME)):
                        with self.assertRaises((ssl.SSLError,ConnectionResetError,BrokenPipeError,http.client.RemoteDisconnected)):
                            attempt(ctx,name)
                    wrong = self.device()
                    wrong.check_hostname = False
                    with self.assertRaises(ssl.SSLError):
                        attempt(wrong,'wrong.invalid')
                    self.assertEqual(observations,[])
                    status,cookie = attempt(self.device(),backend.SERVER_NAME)
                    self.assertEqual(status,200)
                    self.assertIn('__Host-orbis-sentinel-binding=',cookie)
                    self.assertEqual(observations,['/sentinel/recovery/'])
                    self.assertTrue((self.recovery/listener.STORE_BINDING).is_file())
                finally:
                    stop.set()
                    thread.join(4)
                self.assertFalse(thread.is_alive())
                self.assertEqual(errors,[])

    def test_expired_budget_after_tls_step_does_not_wait_again(self):
        connection = mock.Mock()
        connection.do_handshake.side_effect = ssl.SSLWantReadError()
        context = mock.Mock()
        context.wrap_socket.return_value = connection
        peer = backend.ListenerPeer(context,'4'*64,lambda:None)
        with (mock.patch.object(backend.time,'monotonic',side_effect=[.1,1.1]),
              mock.patch.object(backend.select,'select') as waiting):
            with self.assertRaises(ValueError):
                peer.authenticate(mock.Mock(),1.,threading.Event())
        waiting.assert_not_called()
        connection.close.assert_called_once_with()

    def test_trickled_record_does_not_extend_original_handshake_deadline(self):
        self.prepare()
        with (backend.open_listener(self.marker_body,digest(encoded(self.marker_body)),self.config_body) as peer,
              mock.patch.object(recovery_gateway,'BACKEND_HANDSHAKE_TIMEOUT',.30)):
            server = recovery_gateway.RecoveryHTTPServer(('127.0.0.1',0),mock.Mock(),backend=peer)
            thread = threading.Thread(target=server.serve_forever,kwargs={'poll_interval':.01})
            thread.start()
            try:
                with socket.create_connection(server.server_address,timeout=.5) as raw:
                    start = time.monotonic()
                    raw.sendall(b'\x16')
                    time.sleep(.18)
                    raw.sendall(b'\x03')
                    try:
                        self.assertEqual(raw.recv(1),b'')
                    except ConnectionResetError:
                        pass
                    elapsed = time.monotonic()-start
                    self.assertGreater(elapsed,.22)
                    self.assertLess(elapsed,.44)
                server.application.handle.assert_not_called()
            finally:
                server.shutdown()
                thread.join(2)
                server.server_close()

    def test_late_and_ninth_socket_never_reach_http_and_shutdown_drains(self):
        self.prepare()
        routed = self.config_body
        # Keep incomplete handshakes pending until shutdown so slot admission
        # and drain are independent of the production deadline tested above.
        with (backend.open_listener(self.marker_body,digest(encoded(self.marker_body)),routed) as peer,
              mock.patch.object(recovery_gateway,'BACKEND_HANDSHAKE_TIMEOUT',float('inf'))):
            server = recovery_gateway.RecoveryHTTPServer(('127.0.0.1',0),mock.Mock(),backend=peer)
            thread = threading.Thread(target=server.serve_forever,kwargs={'poll_interval':0.02})
            thread.start()
            try:
                with ExitStack() as resources:
                    for occupied in range(1,9):
                        resources.enter_context(socket.create_connection(server.server_address,timeout=1))
                        expires = time.monotonic()+3
                        while server._slots._value != 8-occupied and time.monotonic() < expires:
                            time.sleep(.005)
                        self.assertEqual(server._slots._value,8-occupied)
                    with socket.create_connection(server.server_address,timeout=1) as late:
                        try:
                            self.assertEqual(late.recv(1),b'')
                        except ConnectionResetError:
                            pass
                    self.assertEqual(server._slots._value,0)
                    start = time.monotonic()
                    server.shutdown()
                    server.server_close()
                    self.assertLess(time.monotonic()-start,1)
                    self.assertEqual(server._slots._value,8)
            finally:
                server.shutdown()
                thread.join(3)
                server.server_close()
            server.application.handle.assert_not_called()

    def test_concurrent_listener_checks_have_independent_directory_offsets(self):
        self.prepare()
        marker_sha = digest(encoded(self.marker_body))
        with backend.open_listener(self.marker_body, marker_sha, self.config_body) as peer:
            original_listdir = os.listdir
            together = threading.Barrier(2, timeout=3)
            descriptors = []

            def listdir(descriptor):
                descriptors.append(descriptor)
                together.wait()
                return original_listdir(descriptor)

            with mock.patch.object(backend.os, 'listdir', side_effect=listdir), ThreadPoolExecutor(2) as pool:
                checks = [pool.submit(peer.verify) for _ in range(2)]
                for check in checks:
                    check.result(timeout=5)
            self.assertEqual(len(descriptors), 2)
            self.assertNotEqual(*descriptors)


class PackageTests(unittest.TestCase):
    def test_archive_advertising_pair_preparation_requires_full_private_contract(self):
        def load(name):
            spec = importlib.util.spec_from_file_location(name,SOURCE/'packaging'/(name+'.py'))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module

        build, stage = load('build_release'),load('stage_release')
        with tempfile.TemporaryDirectory(prefix='backend-package-') as root:
            package = build.build_release(SOURCE,Path(root))
            with Path(package['artifact']).open('rb') as file:
                inventory, manifest, initializer, commands = stage._scan(file)
            self.assertIn(build.RECOVERY_BACKEND_COMMAND,commands)
            self.assertLessEqual(len(manifest['files']),512)
            self.assertTrue(build.RECOVERY_BACKEND_MEMBERS <= set(manifest['files']))
            stage._manifest(inventory,manifest,initializer,package['version'],runtime_https=commands)
            missing = set(build.RECOVERY_BACKEND_MEMBERS) - build.RECOVERY_HTTPS_MEMBERS
            edited = {name:value for name,value in manifest['files'].items() if name not in missing}
            scanned = {name:value for name,value in inventory.items() if name not in missing}
            with self.assertRaises(stage.StageError):
                stage._manifest(scanned,{**manifest,'files':edited},initializer,package['version'],runtime_https=commands)
            self.assertFalse(any(name.endswith('.pem') or 'pair.json' in name for name in inventory))


if __name__=='__main__':
    unittest.main()
