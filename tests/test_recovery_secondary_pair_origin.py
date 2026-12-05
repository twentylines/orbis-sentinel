"""Exercise ordinary startup and the retained mTLS pair after tested promotion."""

from contextlib import contextmanager
from dataclasses import replace
import sys
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from orbis_sentinel import recovery_secondary_admission as admission, recovery_secondary_backend as backend
from orbis_sentinel import recovery_secondary_listener as listener
from orbis_sentinel import recovery_secondary_pair_origin as pairs, recovery_secondary_renewal as renewal
from orbis_sentinel import recovery_secondary_startup as startup, recovery_secondary_tls_health as health
from orbis_sentinel.bootstrap_source import digest, encoded
import test_recovery_secondary_pre_cas_broker as fixtures


@unittest.skipUnless(sys.platform in ('linux', 'darwin'), 'Kernel Unix peer PID unavailable')
class PairOriginTests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.PreCasBrokerTests('test_joined_cas_requires_fresh_tls_and_real_mutual_tls_under_exclusive_lock')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture = fixture
        self.source = fixture.source
        self.generation = self.source.fixture.pair.pair_id

    def commit(self):
        with patch.object(health, 'observe_tls_health', return_value=self.fixture.review['successor']['certificate_sha256']):
            return self.fixture.prepare(self.fixture.journal_worker, promote=True)

    @contextmanager
    def current_provision(self):
        with startup._held_startup_selection() as (_, launch, _, raw, verify):
            def observe():
                verify()
                return admission.CurrentSecondaryProvision(raw, launch['backendPairSha256'])

            yield observe

    def test_pending_and_mismatched_proofs_never_admit_the_retained_pair(self):
        wrong = self.source.fixture.pair.pair_sha256
        with patch.object(health, 'observe_tls_health', return_value=self.fixture.review['successor']['certificate_sha256']):
            self.assertEqual(self.fixture.prepare(self.fixture.journal_worker).phase, 'proved')
        operation = self.fixture.fixture.operation
        self.assertEqual(admission.active_pair_generation(), self.generation)
        review = (self.fixture.fixture.admission_directory / 'review.json').read_bytes()
        with self.assertRaises((OSError, ValueError)), pairs.hold_selected_pair(review, wrong):
            self.fail('The inert candidate obtained ordinary pair authority')

        self.assertEqual(self.commit().active_operation, operation)
        with self.assertRaises(ValueError), pairs.hold_selected_pair(review, '1' * 64):
            self.fail('A mismatched pair obtained ordinary authority')
        terminal = self.fixture.intent / 'result.json'
        self.source.write(terminal, encoded({**admission._canonical(terminal.read_bytes()), 'phase': 'rolled-back'}))
        with self.assertRaises(ValueError):
            admission.active_pair_generation()

    def test_committed_ordinary_startup_and_backend_reuse_original_pair_and_prepare_again(self):
        result = self.commit()
        self.assertEqual(result.phase, 'committed')
        with startup._held_startup_selection() as (selected, launch, review, _, verify):
            self.assertEqual(selected['operationId'], self.fixture.fixture.operation)
            self.assertEqual(launch['backendGeneration'], self.generation)
            self.assertNotEqual(pairs._binding(review)['pairId'], self.generation)
            verify()
        self.assertEqual(admission.active_pair_generation(), self.generation)
        with backend.hold_secondary_backend(self.current_provision, self.generation) as confirmed:
            self.assertEqual(confirmed.material_sha256, self.source.fixture.pair.pair_sha256)
            self.assertEqual(self.source.fixture.exchange(confirmed, self.source.fixture.client()), b'ok')

        old_facts = review['remoteObservation']
        self.source.package = selected['packageBinding']
        self.source.edge = replace(self.source.edge, generation=launch['publicGeneration'],
            certificate_sha256=launch['publicCertificateSha256'], unit_plan_sha256=selected['unitPlanSha256'])
        current_policy = admission._canonical(self.source.effective_policy._configuration)
        current_policy['edge'] = {key: old_facts[key] for key in admission.EDGE_FIELDS}
        policy_bytes = encoded(current_policy)
        self.source.effective_policy = replace(self.source.effective_policy, _configuration=policy_bytes,
                                               configuration_sha256=digest(policy_bytes))
        chain, key = self.source.issue('following-renewal', days=20)
        following = self.source.prepare(chain, key)
        self.assertNotEqual(following.predecessor_slot, self.fixture.fixture.slot)
        receipt_path = self.source.journal / following.predecessor_slot / renewal.RECEIPT
        prior = admission._canonical(receipt_path.read_bytes())['previous']
        self.assertEqual(prior['backendGeneration'], self.generation)
        self.assertEqual(prior['previousOperationId'], selected['operationId'])
        self.assertEqual(admission.active_pair_generation(), self.generation)

    def test_worker_reconciles_changed_admission_while_pair_generation_is_unchanged(self):
        stop = Event()
        events = []
        choices = iter(((self.generation, 'a' * 64), (self.generation, 'b' * 64)))

        class Worker:
            def __init__(self, *, generation, selection_sha256, **_):
                self.end = Event()
                self.identity = (generation, selection_sha256)
                events.append(('open', self.identity))

            def serve_forever(self, **_):
                self.end.wait(4)

            def shutdown(self):
                self.end.set()

            def server_close(self):
                events.append(('close', self.identity))

        def next_selection():
            return next(choices)

        def wait(seconds):
            if len(events) == 3:
                stop.set()

        signal = SimpleNamespace(is_set=stop.is_set, wait=wait)
        with (patch.object(listener, 'SecondaryRecoveryHTTPServer', Worker),
              patch.object(listener, 'active_pair_selection', side_effect=next_selection)):
            listener.supervise_secondary(SimpleNamespace(verify_current=self.current_provision), sessions=None,
                setup=None, status=None, progress=None, key_verification=None, stop=signal)
        first, second = (self.generation, 'a' * 64), (self.generation, 'b' * 64)
        self.assertEqual(events, [('open', first), ('close', first), ('open', second), ('close', second)])
