"""Construct a Root approval review from independently verified staged resources."""

from contextlib import contextmanager
from dataclasses import asdict

from . import recovery_backend_tls as tls
from .bootstrap_source import decode, digest, encoded, fail, hash_value
from .recovery_https_edge import profile
from .recovery_https_install import _tailscale_input
from .recovery_secondary_admission import CurrentSecondaryProvision
from .recovery_secondary_https_namespace import NAME, hold_staged_secondary_https
from .recovery_secondary_https_stage import stage_generation
from .recovery_secondary_material import ProvisionalSecondaryPair, pair_binding
from .recovery_secondary_policy import hold_secondary_preflight_policy
from .recovery_secondary_review import OBSERVATION, prepare_review


@contextmanager
def hold_secondary_preflight_review(*, operation, package_sha256, predecessor, provisioning,
                                   generation, stage_sha256, backend, policy_inputs,
                                   verify_primary, verify_package):
    """Hold the browser-trusted leaf, separate backend pair and live tailnet policy."""
    if (not all(hash_value(value) for value in (operation, package_sha256, generation, stage_sha256))
            or type(backend) is not ProvisionalSecondaryPair
            or not all(hash_value(value) for value in asdict(backend).values())):
        fail()
    with hold_staged_secondary_https(NAME, generation, stage_sha256, predecessor, verify_primary,
                                    verify_public=True) as staged:
        requested, binding = _tailscale_input(provisioning)
        public = profile(encoded({**requested, 'upstreamPort': staged.upstream_port}))
        primary = asdict(predecessor)
        if (digest(encoded(public)) != staged.profile_sha256
                or stage_generation(operation, package_sha256, primary, binding, public) != generation):
            fail()
        owner = pair_binding(operation, package_sha256, primary, public, binding)
        if owner['pairId'] != backend.pair_id or backend.pair_sha256 == predecessor.primary_pair_sha256:
            fail()
        with (tls._held_generation(owner, backend.pair_id, backend.pair_sha256) as material,
              hold_secondary_preflight_policy(policy_inputs, staged, verify_package) as confirm_policy):
            if material.manifest['client']['leafSha256'] != backend.client_leaf_sha256:
                fail()
            endpoint = {'address': '127.0.0.1', 'port': staged.upstream_port,
                        'clientLeafSha256': backend.client_leaf_sha256}
            reference = {'generation': generation, 'receiptSha256': staged.stage_sha256,
                         'profileSha256': staged.profile_sha256, 'certificateSha256': staged.certificate_sha256}
            active = True

            def observe():
                if not active:
                    fail()
                material.verify()
                observation = confirm_policy()
                result = prepare_review(
                    operation=operation, package_sha256=package_sha256, predecessor=predecessor,
                    provisioning=provisioning, backend=endpoint, verification=decode(observation._configuration),
                    observation={'schema': OBSERVATION, **reference, 'nodeSha256': observation.node_sha256,
                                 'policySha256': observation.policy_sha256,
                                 'policyConfigurationSha256': observation.configuration_sha256,
                                 'nodeBindingSha256': digest(encoded(binding)),
                                 'backendBindingSha256': digest(encoded(endpoint))},
                )
                material.verify()
                staged.verify()
                return CurrentSecondaryProvision(result, backend.pair_sha256)

            try:
                yield observe
            finally:
                active = False
