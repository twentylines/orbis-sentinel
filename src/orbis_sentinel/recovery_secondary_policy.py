"""Verify current Tailscale policy for a separately witnessed recovery edge."""

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from . import host_source_publication as publisher, recovery_secondary_admission as admission, recovery_tailscale as tailscale
from .bootstrap_source import PrivateDirectory, PrivateFile, digest, encoded, fail, hash_value
from .recovery_https_edge import TAILSCALE_BIND
from .recovery_secondary_https_activation import SecondaryHttpsWitness
from .recovery_secondary_https_namespace import NAME, StagedSecondaryHttps, namespace
from .recovery_worker_provision import _subdirectory


@dataclass(frozen=True)
class SecondaryPolicyObservation:
    configuration_sha256: str
    node_sha256: str
    policy_sha256: str
    _configuration: bytes = field(repr=False)


@contextmanager
def hold_reviewed_configuration(body, review_bytes, pair_sha256, *, retained_generation=None):
    """Project a reviewed certificate reference from the immutable initial policy."""
    from .recovery_secondary_pair_origin import hold_original_pair, hold_selected_pair

    config, administrators, denied = tailscale._check_configuration(body)
    review = admission._canonical(review_bytes)
    expected = {key: review['remoteObservation'][key] for key in admission.EDGE_FIELDS}
    configuration_sha256 = review['policyConfigurationSha256']
    # The promotion owner already holds the exclusive admission lease and
    # verifies both exact transition sides before using retained authority.
    authority = (hold_selected_pair(review_bytes, pair_sha256) if retained_generation is None else
                 hold_original_pair(review, retained_generation, pair_sha256))
    with authority as (origin, verify_origin):
        if origin['operationId'] == review['operationId']:
            if config['edge'] != expected or digest(encoded(config)) != configuration_sha256:
                fail()
            yield config, administrators, denied, verify_origin
            return

        effective = {**config, 'edge': expected}
        if digest(encoded(effective)) != configuration_sha256:
            fail()
        with (PrivateDirectory(admission.STORE) as store, _subdirectory(store, 'operations') as operations,
              _subdirectory(operations, origin['operationId']) as original,
              PrivateFile(original, 'review.json', 16384) as retained):
            original_review = admission._canonical(retained.body)
            if (digest(encoded(config)) != original_review['policyConfigurationSha256']
                    or config['edge'] != {key: original_review['remoteObservation'][key] for key in admission.EDGE_FIELDS}):
                fail()

            def verify():
                verify_origin()
                retained.verify()

            verify()
            yield effective, administrators, denied, verify
            verify()


@contextmanager
def hold_secondary_policy(inputs, staged, witness, approved_public_receipt_sha256, verify_package, *, review=None):
    """Hold exact Root inputs and periodically recheck the effective remote policy."""
    if (type(staged) is not StagedSecondaryHttps or type(witness) is not SecondaryHttpsWitness
            or (witness.generation, witness.profile_sha256, witness.certificate_sha256)
            != (staged.generation, staged.profile_sha256, staged.certificate_sha256)):
        fail()
    with _hold_policy(inputs, staged, approved_public_receipt_sha256, verify_package, witness.verify,
                      review=review) as confirm:
        yield confirm


@contextmanager
def hold_secondary_preflight_policy(inputs, staged, verify_package):
    """Inspect policy for an inert, trusted stage before authorizing local startup."""
    if type(staged) is not StagedSecondaryHttps or staged.activation_verified is not False:
        fail()
    with _hold_policy(inputs, staged, staged.stage_sha256, verify_package, staged.verify) as confirm:
        yield confirm


@contextmanager
def _hold_policy(inputs, staged, reference_sha256, verify_package, verify_phase, *, review=None, retained_generation=None):
    publisher._root()
    if (staged.namespace != namespace(NAME) or staged.public_trust_verified is not True
            or not hash_value(reference_sha256) or not callable(verify_package)):
        fail()
    with (PrivateDirectory(inputs) as directory, PrivateFile(directory, 'verification.json', 16384) as verification,
          PrivateFile(directory, 'policy-token', 4096) as credential, ExitStack() as scopes):
        if review is None:
            config, administrators, denied = tailscale._check_configuration(verification.body)

            def verify_configuration():
                return None
        else:
            config, administrators, denied, verify_configuration = scopes.enter_context(
                hold_reviewed_configuration(verification.body, *review, retained_generation=retained_generation))
        reference = {'generation': staged.generation, 'receiptSha256': reference_sha256,
                     'profileSha256': staged.profile_sha256, 'certificateSha256': staged.certificate_sha256}
        if (config['schema'] != tailscale.GATED_SCHEMA or config['installationId'] != staged.installation_id
                or config['edge'] != reference):
            fail()
        binding = {name: config[name] for name in ('tailnet', 'nodeId', 'tag', 'relayPort')}
        tailscale.validate_transport_binding(binding, {'origin': staged.origin, 'bind': TAILSCALE_BIND,
                                                       'upstreamPort': staged.upstream_port})
        origin = urlsplit(staged.origin)
        get_token = tailscale._policy_credential(credential.body)
        configuration = encoded(config)
        configuration_sha256 = digest(configuration)
        active = True

        def check():
            if not active:
                fail()
            verify_package()
            staged.verify()
            verify_phase()
            verify_configuration()
            credential.verify()
            verification.verify()
            directory.verify()

        def confirm():
            check()
            with PrivateDirectory(tailscale.SOCKET_DIR) as daemon:
                observed = tailscale._observe_node(daemon, config, origin.hostname, origin.port)
                _, addresses, key = observed
                token = get_token()
                tailscale._verify_control_node(config, token, origin.hostname, addresses, key)
                policy = tailscale._verify_active_policy(config, token, addresses, origin.port, administrators, denied)
                if not hash_value(policy) or observed != tailscale._observe_node(daemon, config, origin.hostname, origin.port):
                    fail()
                daemon.verify()
            check()
            node = tailscale._node_observation_sha256(config['nodeId'], addresses, key)
            return SecondaryPolicyObservation(configuration_sha256, node, policy, configuration)

        try:
            check()
            yield confirm
            check()
        finally:
            active = False
