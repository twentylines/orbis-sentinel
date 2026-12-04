"""Build a secondary-ingress review without granting recovery authority."""

from dataclasses import asdict
from urllib.parse import urlsplit

from .bootstrap_source import digest, encoded, fail, hash_value
from .recovery_https_edge import LOCAL_UPSTREAM_PORT, profile
from .recovery_https_install import LocalRecoveryPredecessor, _tailscale_input
from .recovery_tailscale import GATED_SCHEMA, _check_configuration


REVIEW = 'orbis.sentinel-recovery-secondary-review.v1'
OBSERVATION = 'orbis.sentinel-recovery-secondary-observation.v1'
OBSERVATION_FIELDS = {
    'schema', 'nodeSha256', 'nodeBindingSha256', 'policySha256', 'policyConfigurationSha256', 'backendBindingSha256',
    'generation', 'receiptSha256', 'certificateSha256', 'profileSha256',
}


def require_backend_binding(backend, public_profile, tailscale_binding):
    """Only the reviewed private socket may connect the secondary TLS edge to the worker."""
    if (type(backend) is not dict or set(backend) != {'address', 'port', 'clientLeafSha256'}
            or backend['address'] != '127.0.0.1' or type(backend['port']) is not int
            or not 1024 <= backend['port'] <= 65535 or backend['port'] != public_profile['upstreamPort']
            or backend['port'] in (LOCAL_UPSTREAM_PORT, tailscale_binding['relayPort'],
                                   urlsplit(public_profile['origin']).port)
            or not hash_value(backend['clientLeafSha256'])):
        fail()


def prepare_review(*, operation, package_sha256, predecessor, provisioning, backend, verification, observation):
    """Bind already observed inputs to one review; a review alone is never permission."""
    if (type(predecessor) is not LocalRecoveryPredecessor or not hash_value(operation)
            or not hash_value(package_sha256) or type(provisioning) is not dict
            or type(verification) is not dict or type(observation) is not dict):
        fail()
    local = asdict(predecessor)
    if not all(hash_value(value) for value in local.values()):
        fail()
    if (set(observation) != OBSERVATION_FIELDS or observation['schema'] != OBSERVATION
            or not all(hash_value(observation[name]) for name in OBSERVATION_FIELDS - {'schema'})):
        fail()
    default_profile, binding = _tailscale_input(provisioning)
    if type(backend) is not dict or 'port' not in backend:
        fail()
    secondary = profile(encoded({**default_profile, 'upstreamPort': backend['port']}))
    require_backend_binding(backend, secondary, binding)
    config, _, _ = _check_configuration(encoded(verification))
    remote_edge = config['edge']
    policy_configuration = digest(encoded(config))
    if (config['schema'] != GATED_SCHEMA or config['installationId'] != predecessor.installation_id
            or any(config[name] != value for name, value in binding.items())
            or observation['nodeBindingSha256'] != digest(encoded(binding))
            or observation['policyConfigurationSha256'] != policy_configuration
            or observation['backendBindingSha256'] != digest(encoded(backend))
            or any(observation[name] != value for name, value in remote_edge.items())
            or remote_edge['profileSha256'] != digest(encoded(secondary))
            or remote_edge['generation'] in (predecessor.anchor_generation, predecessor.active_generation)
            or remote_edge['receiptSha256'] in (predecessor.anchor_receipt_sha256, predecessor.active_receipt_sha256)
            or remote_edge['certificateSha256'] == predecessor.certificate_sha256):
        fail()
    plan = {
        'schema': REVIEW,
        'operationId': operation,
        'packageSha256': package_sha256,
        'localPredecessor': local,
        'tailscaleProfile': secondary,
        'tailscaleBinding': binding,
        'backendEndpoint': dict(backend),
        'policyConfigurationSha256': policy_configuration,
        'remoteObservation': dict(observation),
    }
    return encoded(plan)


def require_unchanged_review(review, approved_review_sha256, **current_inputs):
    """Compare the protected approval and fresh observations before any apply."""
    if (type(review) is not bytes or not 0 < len(review) <= 16384 or not hash_value(approved_review_sha256)
            or digest(review) != approved_review_sha256 or prepare_review(**current_inputs) != review):
        fail()
