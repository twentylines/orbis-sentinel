"""Private staging observation only; self-signed fixtures do not prove trust."""

from contextlib import contextmanager
from dataclasses import replace
from functools import partial
from ipaddress import ip_address
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from orbis_sentinel import recovery_https_install as retained, recovery_https_edge as edge, recovery_sessions
from orbis_sentinel import recovery_secondary_https_namespace as subject
from orbis_sentinel import recovery_secondary_https_stage as writer
from orbis_sentinel.bootstrap_source import digest, encoded


class SecondaryHttpsNamespaceTests(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory(prefix='namespace-')
        self.addCleanup(area.cleanup)
        self.area = Path(area.name)
        self.primary = self.area/'primary'
        self.secondary = self.area/'secondary'
        self.generation = 'b'*64
        self.folder = self.secondary/'generations'/self.generation
        for path in (self.primary, self.secondary, self.folder.parent, self.folder):
            path.mkdir(mode=0o700)
        self.marker = self.primary/'untouched-local-evidence'
        self.marker.write_bytes(b'original-local-namespace')
        for change in (patch.object(subject, 'STATE', self.secondary), patch.object(retained, 'STATE', self.primary),
                       patch.object(retained, 'SSL_TOOL', shutil.which('openssl')),
                       patch.object(subject.publisher, '_root'),
                       patch.object(recovery_sessions, '_OWNER_UID', os.getuid())):
            change.start()
            self.addCleanup(change.stop)
        fields = retained.LocalRecoveryPredecessor.__dataclass_fields__
        self.predecessor = retained.LocalRecoveryPredecessor(**{name: digest(name.encode()) for name in fields})
        self.current = self.predecessor
        self.public = {'schema': edge.PROFILE, 'origin': 'https://recovery.example.ts.net:9443',
                       'bind': edge.TAILSCALE_BIND, 'allow': '127.0.0.0/8', 'upstreamPort': 19444}
        self.write('key.pem', retained._key())
        self.chain = retained._ssl('req', '-new', '-x509', '-key', str(self.folder/'key.pem'),
                                   '-days', '3', '-subj', '/CN=recovery.example.ts.net',
                                   '-addext', 'subjectAltName=DNS:recovery.example.ts.net',
                                   '-addext', 'basicConstraints=CA:FALSE', '-addext', 'keyUsage=digitalSignature',
                                   '-addext', 'extendedKeyUsage=serverAuth')
        self.write('chain.pem', self.chain)
        self.facts = {'certificateSha256': retained._certificate_sha(self.chain),
                      'publicKeySha256': digest(retained._certificate_key(self.chain)),
                      'chainSha256': digest(self.chain), 'trustSha256': None,
                      'leafExpiresAtSec': retained._certificate_expiry(self.chain)}
        self.stage()

    def write(self, name, body):
        path = self.folder/name
        path.write_bytes(body)
        path.chmod(0o600)

    def stage(self):
        self.write('profile.json', encoded(self.public))
        self.write('facts.json', encoded(self.facts))
        self.record = {'schema': subject.STAGE, 'namespace': subject.NAME, 'generation': self.generation,
                       'installationId': self.predecessor.installation_id,
                       'primaryPredecessorSha256': digest(encoded(subject.asdict(self.predecessor))),
                       'profileSha256': digest(encoded(self.public)), 'factsSha256': digest(encoded(self.facts)),
                       'chainSha256': digest((self.folder/'chain.pem').read_bytes()),
                       'keySha256': digest((self.folder/'key.pem').read_bytes())}
        self.write('stage.json', encoded(self.record))
        self.stage_sha = digest(encoded(self.record))

    def hold(self, name=subject.NAME, *, verify_public=False, selected=False):
        return subject.hold_staged_secondary_https(name, self.generation, self.stage_sha,
                                                   self.predecessor, lambda: self.current,
                                                   verify_public=verify_public, selected=selected)

    def snapshot(self):
        return {str(file): (file.stat().st_ino, file.read_bytes()) for file in self.area.rglob('*') if file.is_file()}

    def test_verified_selected_certificate_serves_its_final_day_then_refuses_expiry(self):
        self.chain = retained._ssl('req', '-new', '-x509', '-key', str(self.folder/'key.pem'),
                                   '-days', '1', '-subj', '/CN=recovery.example.ts.net',
                                   '-addext', 'subjectAltName=DNS:recovery.example.ts.net',
                                   '-addext', 'basicConstraints=CA:FALSE', '-addext', 'keyUsage=digitalSignature',
                                   '-addext', 'extendedKeyUsage=serverAuth')
        self.write('chain.pem', self.chain)
        expiry = retained._certificate_expiry(self.chain)
        self.facts.update(certificateSha256=retained._certificate_sha(self.chain),
                          chainSha256=digest(self.chain), leafExpiresAtSec=expiry)
        self.stage()
        # OpenSSL counts whole seconds. Advance past the exact 24-hour boundary.
        time.sleep(max(0, expiry - 86399 - time.time()))
        with patch.object(subject, '_verify_public_chain') as trust:
            with self.assertRaises(ValueError), self.hold(verify_public=True):
                self.fail('A new candidate with only its final day was accepted')
            with self.hold(verify_public=True, selected=True) as current:
                self.assertEqual(current.leaf_expires_at_sec, expiry)
                current.verify()
            trust.assert_called_once()
            with patch.object(subject.time, 'time', return_value=expiry):
                with self.assertRaises(ValueError), self.hold(verify_public=True, selected=True):
                    self.fail('The expired selected certificate was accepted')

    def prepare(self):
        provisioning = {'schema': retained.TAILSCALE_INPUT, 'origin': self.public['origin'],
                        'tailnet': 'example', 'nodeId': 'node-id', 'tag': 'tag:orbis-recovery', 'relayPort': 19443}
        return writer.prepare_secondary_https(operation='c' * 64, package_sha256='e' * 64,
            predecessor=self.predecessor, provisioning=provisioning, listen_port=self.public['upstreamPort'],
            verify_primary=lambda: self.current)

    def test_certificate_writer_publishes_inert_generation_once_without_changing_the_primary(self):
        material = (self.folder / 'key.pem').read_bytes() + self.chain
        with (patch.object(writer.tailscale, 'request_recovery_certificate', return_value=material) as issue,
              patch.object(writer.tailscale, 'verify_transport_binding') as observe,
              patch.object(subject, '_verify_public_chain')):
            generation, receipt = self.prepare()
            first = self.snapshot()
            self.assertEqual(self.prepare(), (generation, receipt))
            self.assertEqual(self.snapshot(), first)
            issue.assert_called_once()
            self.assertGreaterEqual(observe.call_count, 2)
        staged = self.folder.parent / generation
        self.assertEqual({entry.name for entry in staged.iterdir()}, subject.FILES)
        self.assertFalse((self.secondary / 'active').exists())
        self.assertEqual(self.marker.read_bytes(), b'original-local-namespace')

    def test_certificate_writer_cleans_unpublished_material_if_the_predecessor_changes(self):
        original = self.snapshot()
        material = (self.folder / 'key.pem').read_bytes() + self.chain

        def drift(*_):
            self.current = replace(self.predecessor, setup_sha256='f' * 64)

        with (patch.object(writer.tailscale, 'request_recovery_certificate', return_value=material),
              patch.object(writer.tailscale, 'verify_transport_binding', side_effect=drift),
              patch.object(subject, '_verify_public_chain'),
              self.assertRaises(ValueError)):
            self.prepare()
        self.assertEqual(self.snapshot(), original)
        self.assertEqual(list(self.folder.parent.iterdir()), [self.folder])

    def test_review_reopens_the_prepared_separate_pair_and_binds_effective_policy(self):
        from orbis_sentinel import recovery_backend_tls as tls, recovery_secondary_admission as admission
        from orbis_sentinel import recovery_secondary_credential_writer as credential_writer
        from orbis_sentinel import recovery_secondary_relay as secondary_relay, recovery_tailscale_units as relay_units
        from orbis_sentinel import recovery_secondary_startup as startup, recovery_secondary_units as units
        from orbis_sentinel.bootstrap_source import decode
        from orbis_sentinel.recovery_listener_install import SetupBinding
        from orbis_sentinel.recovery_secondary_https_activation import (SecondaryHttpsProcessIdentity,
                                                                      SecondaryHttpsProcessWitness, SecondaryHttpsWitness)
        from orbis_sentinel.recovery_secondary_material import prepare_provisional_pair
        from orbis_sentinel.recovery_secondary_preflight import hold_secondary_preflight_review

        provisioning = {'schema': retained.TAILSCALE_INPUT, 'origin': self.public['origin'],
                        'tailnet': 'example', 'nodeId': 'node-id', 'tag': 'tag:orbis-recovery', 'relayPort': 19443}
        primary_state = self.snapshot()
        daemon = self.area / 'daemon'
        daemon.mkdir(mode=0o700)
        policy_inputs = self.area / 'policy'
        policy_inputs.mkdir(mode=0o700)
        listener = self.area / 'secondary-listener'
        authority = self.area / 'secondary-authority'
        store = self.primary / 'secondary-admission'
        material = (self.folder / 'key.pem').read_bytes() + self.chain
        node = ((111, 222, 333), frozenset({ip_address('100.64.20.1')}), 'nodekey:fixture')
        prepared = dict(operation='c' * 64, package_sha256='e' * 64, predecessor=self.predecessor,
                        provisioning=provisioning, verify_primary=lambda: self.current)
        with (patch.object(writer.tailscale, 'request_recovery_certificate', return_value=material) as request_certificate,
              patch.object(writer.tailscale, '_observe_node', return_value=node),
              patch.object(writer.tailscale, '_policy_credential', return_value=lambda: 'fixture scoped credential'),
              patch.object(writer.tailscale, '_verify_control_node'),
              patch.object(writer.tailscale, '_verify_active_policy', return_value='1' * 64) as policy,
              patch.object(writer.tailscale, 'SOCKET_DIR', daemon),
              patch.object(subject, '_verify_public_chain'),
              patch.object(tls, 'SECONDARY_LISTENER_ROOT', listener),
              patch.object(tls, 'SECONDARY_AUTHORITY_ROOT', authority),
              patch.object(admission, 'STORE', store)):
            generation, stage_sha = self.prepare()
            backend = prepare_provisional_pair(**prepared, listen_port=self.public['upstreamPort'],
                                               primary_public_keys=frozenset(name * 64 for name in '789'))
            config = {'schema': writer.tailscale.GATED_SCHEMA, 'tailnet': 'example', 'nodeId': 'node-id',
                      'tag': 'tag:orbis-recovery', 'relayPort': 19443, 'administrators': ['admin@example.com'],
                      'administratorIds': {'admin@example.com': 335}, 'denied': ['member@example.com'],
                      'installationId': self.predecessor.installation_id,
                      'edge': {'generation': generation, 'receiptSha256': stage_sha,
                               'certificateSha256': self.facts['certificateSha256'],
                               'profileSha256': digest(encoded(self.public))}}
            for name, body in {'verification.json': encoded(config), 'policy-token': b'fixture bearer'}.items():
                target = policy_inputs / name
                target.write_bytes(body)
                target.chmod(0o600)
            verify_current = partial(hold_secondary_preflight_review, **prepared, generation=generation,
                                     stage_sha256=stage_sha, backend=backend, policy_inputs=policy_inputs,
                                     verify_package=lambda: None)
            with verify_current() as observe:
                review = observe()
            review_sha, pair_sha = admission.stage_secondary_review(prepared['operation'], review, verify_current)
            self.assertEqual(review_sha, digest(review.review))
            self.assertEqual(pair_sha, backend.pair_sha256)
            self.assertFalse((store / 'active').exists())
            with self.assertRaises(ValueError):
                observe()
            policy.return_value = '2' * 64
            with self.assertRaises(ValueError):
                admission.approve_secondary_review(prepared['operation'], review_sha, pair_sha, '3' * 64,
                                                  verify_current)
            self.assertFalse((store / 'operations' / prepared['operation'] / 'approval.json').exists())
            policy.return_value = '1' * 64
            approval = admission.approve_secondary_review(prepared['operation'], review_sha, pair_sha, '3' * 64,
                                                           verify_current)
            with subject.hold_staged_secondary_https(subject.NAME, generation, stage_sha, self.predecessor,
                                                     prepared['verify_primary'], verify_public=True) as stage:
                proof = credential_writer.prepare_secondary_launch_credentials(stage, prepared['operation'],
                                                                               approval, verify_current)
                self.assertEqual(credential_writer.prepare_secondary_launch_credentials(
                    stage, prepared['operation'], approval, verify_current), proof)
                templates = Path(__file__).resolve().parents[1] / 'packaging/systemd'
                package = {'binding': {'packageSha256': prepared['package_sha256'], 'version': '0.1.0-dev.34',
                                       'sourceCommit': 'a' * 40, 'profileSha256': 'c' * 64},
                           'units': {name: (templates / name).read_bytes() for name in units.PRIMARY_TEMPLATES},
                           'relayTemplates': {name: (templates / name).read_bytes() for name in relay_units.NAMES},
                           'launcher': '/opt/orbis-sentinel/releases/0.1.0-dev.34/bin/orbis-sentinel'}
                plan = startup.retain_secondary_startup(stage, prepared['operation'], approval, verify_current,
                                                        package, lambda: None)
            authority = self.secondary / 'launch-authorizations' / (prepared['operation'] + '.json')
            self.assertEqual(digest(authority.read_bytes()), proof.activation_receipt_sha256)
            document = decode(authority.read_bytes())
            self.assertEqual((document['reviewSha256'], document['approvalSha256']), (review_sha, approval))
            self.assertEqual(document['publicStageSha256'], proof.public_trust_receipt_sha256)
            self.assertFalse((store / 'active').exists())
            bundle = self.secondary / 'credential-bundles' / proof.envelope_sha256
            envelope = decode((bundle / 'secondary-backend-envelope').read_bytes())
            self.assertEqual(envelope['activationReceiptSha256'], proof.activation_receipt_sha256)
            self.assertEqual(envelope['backendPairSha256'], pair_sha)

            @contextmanager
            def process_witness(_, actual_plan, plan_sha, verify, **_system):
                self.assertEqual((actual_plan, plan_sha), (plan, digest(encoded(plan))))
                verify()
                identity = SecondaryHttpsProcessIdentity(56, '5' * 32, '6' * 64, 7744, 61444, 61444,
                                                        (338,), '/system.slice/recovery.service', 1002,
                                                        3, '127.0.0.2', 9443)
                yield SecondaryHttpsProcessWitness(identity, verify)

            self.current = replace(self.predecessor, worker_observation_sha256='2' * 64,
                                   edge_observation_sha256='1' * 64)
            with patch.object(startup, 'hold_secondary_https_process', process_witness):
                held = partial(startup.hold_secondary_startup_proof, package=package,
                               verify_package=lambda: None, inspect_primary=lambda: self.current)
                with held((56, 61444, 61444)) as confirm:
                    self.assertEqual(confirm(), proof)
                    self.current = replace(self.current, setup_sha256='f' * 64)
                    with self.assertRaises(ValueError):
                        confirm()
                self.current = self.predecessor
                with self.assertRaises(ValueError), held((55, 61444, 61444)):
                    self.fail('A different native process received proof')
            self.assertFalse((store / 'active').exists())
            setup = object.__new__(SetupBinding)
            setup.origin = edge.LOCAL_ORIGIN
            setup.installation = self.predecessor.installation_id
            setup.sha256 = self.predecessor.setup_sha256
            setup._check = lambda: None
            setup.backend = SimpleNamespace(pair_sha256=self.predecessor.primary_pair_sha256, verify=lambda: None)
            with startup.hold_secondary_worker_provision(setup) as observe:
                self.assertEqual(observe(), review)
            setup.backend.pair_sha256 = 'f' * 64
            with self.assertRaises(ValueError), startup.hold_secondary_worker_provision(setup):
                self.fail('A different primary mTLS identity received secondary authority')

            @contextmanager
            def live_witness(staged, actual_plan, plan_sha, verify, **_system):
                self.assertEqual(plan, actual_plan)
                verify()
                yield SecondaryHttpsWitness(staged.generation, staged.profile_sha256, staged.certificate_sha256,
                                            plan_sha, 'f' * 64, verify)

            with patch.object(startup, 'hold_secondary_https_activation', live_witness):
                publish = partial(startup.publish_secondary_startup, package=package, verify_package=lambda: None,
                                  inspect_primary=lambda: self.current, policy_inputs=policy_inputs)
                renew = partial(startup.request_secondary_public_renewal, package=package, verify_package=lambda: None,
                                inspect_primary=lambda: self.current, policy_inputs=policy_inputs)
                request_certificate.reset_mock()
                with self.assertRaises(ValueError):
                    renew()
                request_certificate.assert_not_called()
                with startup._held_startup_selection(), self.assertRaises(ValueError):
                    publish(resume=True)
                self.assertFalse((store / 'active').exists())
                policy.return_value = '2' * 64
                with self.assertRaises(ValueError):
                    publish()
                self.assertFalse((store / 'active').exists())
                policy.return_value = '1' * 64
                installed = publish()
                self.assertTrue((store / 'active').is_symlink())
                self.assertEqual(installed.origin, self.public['origin'])
                admission_files = self.snapshot()
                with startup._held_startup_selection():
                    # The signed boot caller already holds this exact shared lock.
                    with self.assertRaises(BlockingIOError):
                        publish()
                    self.assertEqual(publish(resume=True), installed)
                    policy.return_value = '2' * 64
                    with self.assertRaises(ValueError):
                        publish(resume=True)
                    policy.return_value = '1' * 64

                    @contextmanager
                    def mismatched_approval(verify_current):
                        with admission.hold_active_transport(verify_current) as transport:
                            yield replace(transport, approval_sha256='0' * 64)

                    with (patch.object(startup, 'hold_active_transport', mismatched_approval),
                          self.assertRaises(ValueError)):
                        publish(resume=True)
                self.assertEqual(self.snapshot(), admission_files)
                with patch.object(retained, 'RENEWAL_WINDOW_SECONDS', 0):
                    self.assertEqual(renew()['phase'], 'secondary-public-renewal-not-due')
                request_certificate.assert_not_called()
                policy.return_value = '2' * 64
                with self.assertRaises(ValueError):
                    renew()
                request_certificate.assert_not_called()
                policy.return_value = '1' * 64

                operation = decode(review.review)
                request_scope = (operation['tailscaleBinding'], operation['tailscaleProfile'])
                expected_node = operation['remoteObservation']['nodeSha256']
                key = (self.folder / 'key.pem').read_bytes()
                later_chain = retained._ssl(
                    'req', '-new', '-x509', '-key', str(self.folder / 'key.pem'), '-days', '7',
                    '-subj', '/CN=recovery.example.ts.net', '-addext', 'subjectAltName=DNS:recovery.example.ts.net',
                    '-addext', 'basicConstraints=critical,CA:FALSE', '-addext', 'keyUsage=digitalSignature',
                    '-addext', 'extendedKeyUsage=serverAuth')
                with patch.object(startup, '_verify_public_chain') as public_trust:
                    self.assertEqual(renew()['phase'], 'secondary-public-renewal-waiting-for-provider')
                    request_certificate.assert_called_once_with(*request_scope, expected_node_sha256=expected_node)
                    request_certificate.return_value = key + later_chain
                    expected = {'phase': 'secondary-public-renewal-candidate-verified',
                                'leafExpiresAtSec': self.facts['leafExpiresAtSec'],
                                'candidateExpiresAtSec': retained._certificate_expiry(later_chain)}
                    self.assertEqual(renew(), expected)
                    public_trust.assert_called_with(later_chain, 'recovery.example.ts.net')
                    request_certificate.return_value = retained._key() + later_chain
                    with self.assertRaises(ValueError):
                        renew()
                    request_certificate.return_value = key + later_chain
                    public_trust.side_effect = ValueError('untrusted issuer')
                    with self.assertRaises(ValueError):
                        renew()
                    public_trust.side_effect = None

                    def replaced_policy(*_, **_options):
                        policy.return_value = '2' * 64
                        return key + later_chain

                    request_certificate.side_effect = replaced_policy
                    with self.assertRaises(ValueError):
                        renew()
                    policy.return_value = '1' * 64
                self.assertEqual(self.snapshot(), admission_files)
            relay_plan = secondary_relay.unit_plan(package, 19443, host_scope='b' * 64)
            self.assertEqual(relay_plan['listen'], '127.0.0.1:19443')
            self.assertEqual({Path(name).name for name in relay_plan['files']},
                             {secondary_relay.SOCKET, secondary_relay.SERVICE})
            connection = object()
            with (patch.object(secondary_relay, 'INPUTS', policy_inputs),
                  patch.object(secondary_relay, 'hold_secondary_https_process', process_witness),
                  patch.object(writer.tailscale, '_authorize_connection') as native_authority):
                admit = partial(secondary_relay.admit_secondary, connection, package=package,
                                verify_package=lambda: None, inspect_primary=lambda: self.current)
                self.assertEqual(admit(), 9443)
                self.assertEqual(native_authority.call_args.args[2]['administratorIds'], {'admin@example.com': 335})
                self.assertEqual(native_authority.call_args.kwargs, {'native_secondary': True})
                native_authority.side_effect = ValueError('Ordinary member refused by native peer verification')
                with self.assertRaises(ValueError):
                    admit()
        self.assertEqual({name: self.snapshot()[name] for name in primary_state}, primary_state)

    def test_fixed_distinct_namespace_reads_without_claiming_public_trust_or_activation(self):
        before = self.snapshot()
        with self.hold() as observed:
            observed.verify()
            self.assertEqual(observed.namespace.state, self.secondary)
            self.assertNotEqual(observed.namespace.service, retained.SERVICE)
            self.assertNotEqual(observed.namespace.socket, retained.SOCKET)
            self.assertNotEqual(observed.namespace.principal, edge.PRINCIPAL)
            self.assertNotEqual(observed.namespace.descriptor, edge.FD_NAME)
            self.assertFalse(observed.public_trust_verified)
            self.assertFalse(observed.activation_verified)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(retained.STATE, self.primary)
        with self.assertRaises(ValueError):
            observed.verify()

    def test_public_verification_requires_a_trusted_issuer_even_with_a_complete_stage(self):
        before = self.snapshot()
        with self.assertRaises(ValueError), self.hold(verify_public=True):
            self.fail('Self-signed stage was accepted as publicly trusted')
        self.assertEqual(self.snapshot(), before)

    def test_chain_verifies_against_an_independent_fixture_authority(self):
        authority_key = self.area / 'authority-key.pem'
        authority_key.write_bytes(retained._key())
        authority_key.chmod(0o600)
        authority = self.area / 'authority.pem'
        authority.write_bytes(retained._ssl('req', '-new', '-x509', '-key', str(authority_key), '-days', '4',
            '-subj', '/CN=Test secondary CA', '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
            '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-addext', 'subjectKeyIdentifier=hash'))
        hostname = 'recovery.example.ts.net'
        extensions = self.area / 'leaf.conf'
        extensions.write_text('[leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
            'extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n'
            f'subjectAltName=DNS:{hostname}\n')
        request = retained._ssl('req', '-new', '-key', str(self.folder / 'key.pem'), '-subj', '/CN=' + hostname)
        leaf = retained._ssl('x509', '-req', '-CA', str(authority), '-CAkey', str(authority_key),
            '-set_serial', '0x31', '-days', '2', '-extfile', str(extensions), '-extensions', 'leaf', value=request)
        self.chain = leaf + authority.read_bytes()
        self.write('chain.pem', self.chain)
        self.facts = {**self.facts, 'certificateSha256': retained._certificate_sha(leaf),
                      'chainSha256': digest(self.chain), 'leafExpiresAtSec': retained._certificate_expiry(leaf)}
        self.stage()
        before = self.snapshot()
        with self.assertRaises(ValueError), self.hold(verify_public=True):
            self.fail('The staged chain supplied its own trusted root')
        native_run = subprocess.run

        def trust_fixture(command, *args, **options):
            if command[1] == 'verify' and '-verify_hostname' in command:
                command = [*command, '-CAfile', str(authority)]
            return native_run(command, *args, **options)

        with patch.object(subprocess, 'run', side_effect=trust_fixture), self.hold(verify_public=True) as verified:
            self.assertTrue(verified.public_trust_verified)
            self.assertFalse(verified.activation_verified)
            self.assertEqual(verified.origin, self.public['origin'])
            verified.verify()
        self.assertEqual(self.snapshot(), before)

    def test_primary_arbitrary_and_path_traversal_namespace_names_are_refused(self):
        for name in ('primary', 'localhost', '../recovery-https', '/var/lib/orbis-sentinel/recovery-https', '', None):
            with self.subTest(name=name), self.assertRaises(ValueError), self.hold(name):
                self.fail('Unexpected namespace accepted')

    def test_overlapping_primary_state_is_refused(self):
        for path in (self.primary, self.primary/'nested', self.primary.parent):
            with patch.object(subject, 'STATE', path), self.assertRaises(ValueError), self.hold():
                self.fail('Primary overlap accepted')

    def test_public_or_localhost_profile_cannot_be_a_secondary_generation(self):
        for changes in ({'origin': edge.LOCAL_ORIGIN, 'bind': edge.LOCAL_BIND, 'upstreamPort': edge.LOCAL_UPSTREAM_PORT},
                        {'bind': '192.168.50.2', 'allow': '192.168.50.0/24'},
                        {'upstreamPort': edge.LOCAL_UPSTREAM_PORT}, {'allow': '127.0.0.0/9'}):
            old = self.public
            self.public = {**old, **changes}
            self.stage()
            with self.subTest(changes=changes), self.assertRaises(ValueError), self.hold():
                self.fail('Foreign profile accepted')
            self.public = old

    def test_wrong_certificate_hostname_or_private_key_is_refused(self):
        self.public['origin'] = 'https://other.example.ts.net:9443'
        self.stage()
        with self.assertRaises(ValueError), self.hold():
            self.fail('Wrong SAN accepted')
        self.public['origin'] = 'https://recovery.example.ts.net:9443'
        self.write('key.pem', retained._key())
        self.stage()
        with self.assertRaises(ValueError), self.hold():
            self.fail('Wrong private key accepted')

    def test_changed_stage_facts_or_nonprivate_material_is_refused(self):
        self.facts['certificateSha256'] = 'e'*64
        self.stage()
        with self.assertRaises(ValueError), self.hold():
            self.fail('Changed certificate facts accepted')
        self.facts['certificateSha256'] = retained._certificate_sha(self.chain)
        self.stage()
        (self.folder/'key.pem').chmod(0o644)
        with self.assertRaises(ValueError), self.hold():
            self.fail('Readable private key accepted')

    def test_legacy_active_complete_or_pending_files_are_not_adopted(self):
        for name in ('complete.json', '.key.pem.pending', 'backend-attachment.json', 'active'):
            self.write(name, b'foreign-or-incomplete')
            with self.subTest(name=name), self.assertRaises(ValueError), self.hold():
                self.fail('Unexpected generation file accepted')
            (self.folder/name).unlink()

    def test_primary_change_during_observation_invalidates_result(self):
        before = self.marker.read_bytes()
        with self.assertRaises(ValueError), self.hold() as observed:
            self.current = replace(self.current, setup_sha256='f'*64)
            observed.verify()
        self.assertEqual(self.marker.read_bytes(), before)

    def test_root_gate_runs_before_any_namespace_read(self):
        with patch.object(subject.publisher, '_root', side_effect=ValueError('Root required')), \
             patch.object(subject, 'PrivateDirectory') as reader, self.assertRaises(ValueError), self.hold():
            self.fail('Unprivileged call accepted')
        reader.assert_not_called()

    def test_stage_digest_and_primary_generation_cannot_be_substituted(self):
        self.stage_sha = 'f'*64
        with self.assertRaises(ValueError), self.hold():
            self.fail('Different staging receipt accepted')
        self.stage_sha = digest(encoded(self.record))
        self.predecessor = replace(self.predecessor, active_generation=self.generation)
        self.current = self.predecessor
        self.stage()
        with self.assertRaises(ValueError), self.hold():
            self.fail('Primary generation reused')

    def test_symlinked_key_cannot_escape_the_fixed_generation(self):
        path = self.folder/'key.pem'
        destination = self.area/'outside-key.pem'
        path.rename(destination)
        path.symlink_to(destination)
        with self.assertRaises((OSError, ValueError)), self.hold():
            self.fail('Symlinked credential accepted')

    def test_observation_never_selects_writes_units_or_opens_network(self):
        before = self.snapshot()
        with patch('socket.socket', side_effect=AssertionError('Network used')), \
             patch.object(retained, '_select', side_effect=AssertionError('Selector changed')), \
             patch.object(retained, '_new_file', side_effect=AssertionError('Generation written')), self.hold() as result:
            self.assertFalse(result.activation_verified)
        self.assertEqual(self.snapshot(), before)


if __name__ == '__main__':
    unittest.main()
