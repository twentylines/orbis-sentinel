"""Admit only a native authenticated administrator to the selected secondary edge."""

from contextlib import contextmanager
from pathlib import Path
import subprocess
import sys
from urllib.parse import urlsplit

from . import recovery_https_install as retained, recovery_tailscale as tailscale
from . import recovery_tailscale_units as relay_units
from .bootstrap_source import PrivateDirectory, PrivateFile, digest, encoded, fail
from .recovery_secondary_admission import CurrentSecondaryProvision, hold_active
from .recovery_secondary_https_activation import hold_secondary_https_process
from .recovery_secondary_https_namespace import NAME, hold_staged_secondary_https
from .recovery_secondary_startup import (
    _held_startup_selection, _package_identity, _plan, _require_local_owner, hold_configured_secondary_package,
)


INPUTS = Path('/etc/orbis-sentinel/recovery-secondary-tailscale')
DISPATCH = '--relay-recovery-secondary-tailscale'
SOCKET = 'orbis-sentinel-recovery-secondary-tailscale.socket'
SERVICE = 'orbis-sentinel-recovery-secondary-tailscale@.service'


def unit_plan(package, port, *, host_scope=None):
    """Render the secondary relay without changing the existing relay template or unit."""
    templates = {name: package['relayTemplates'][name] for name in relay_units.NAMES}
    base = relay_units.plan(templates, package['launcher'], port)
    service = base['files'][relay_units.SERVICE].replace(
        f'--relay-recovery-tailscale {relay_units.INPUTS}', DISPATCH).replace(
        ' -I ', ' -I -B ', 1).replace('CapabilityBoundingSet=CAP_SYS_PTRACE',
                                    'CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_PTRACE')
    service = relay_units.scoped_secondary_service(service, host_scope)
    listener = base['files'][relay_units.SOCKET]
    files = {str(retained.UNIT_ROOT / name): {'mode': 0o644, 'body': body, 'sha256': digest(body.encode('ascii'))}
             for name, body in ((SERVICE, service), (SOCKET, listener))}
    return {'schema': 'orbis.sentinel-recovery-secondary-relay-units.v1', 'packageSha256': _package_identity(package),
            'listen': base['listen'], 'files': files, 'socket': SOCKET}


def admit_secondary(connection, *, package, verify_package, inspect_primary, system=None):
    """Observe exact admission, provider projection and authorized socket ownership."""
    from .recovery_secondary_policy import hold_reviewed_configuration

    with (PrivateDirectory(INPUTS) as directory,
          PrivateFile(directory, 'verification.json', 16384) as request,
          PrivateDirectory(tailscale.SOCKET_DIR) as daemon,
          _held_startup_selection() as (selected, launch, review, review_bytes, verify_launch),
          hold_reviewed_configuration(request.body, review_bytes, launch['backendPairSha256'])
          as (config, _, _, verify_configuration)):
        expected = review['remoteObservation']
        if (config['schema'] != tailscale.GATED_SCHEMA or digest(encoded(config)) != review['policyConfigurationSha256']
                or config['installationId'] != review['localPredecessor']['installation_id']
                or config['edge'] != {key: expected[key] for key in (
                    'generation', 'receiptSha256', 'profileSha256', 'certificateSha256')}):
            fail()
        primary = retained.LocalRecoveryPredecessor(**review['localPredecessor'])
        plan = _plan(package, launch, selected, review['tailscaleProfile'])

        def verify_source():
            verify_package()
            verify_launch()
            verify_configuration()
            request.verify()
            directory.verify()
            daemon.verify()

        @contextmanager
        def observe_current():
            def observe():
                verify_source()
                return CurrentSecondaryProvision(review_bytes, launch['backendPairSha256'])

            yield observe

        with (hold_active(observe_current) as admission,
              hold_staged_secondary_https(NAME, launch['publicGeneration'], launch['publicStageSha256'],
                                          primary, lambda: _require_local_owner(primary, inspect_primary),
                                          verify_public=True, selected=True) as staged,
              hold_secondary_https_process(staged, plan, selected['unitPlanSha256'],
                                           verify_source, system=system) as process):
            if staged.origin != admission.origin or staged.certificate_sha256 != launch['publicCertificateSha256']:
                fail()
            origin = urlsplit(staged.origin)
            tailscale._authorize_connection(connection, daemon, config, origin, native_secondary=True)
            process.verify()
            return origin.port


def run_secondary_relay():
    """Relay bytes only after fixed installed inputs independently authorize the native peer."""
    try:
        with tailscale.inherited_connection(native_accept=True) as connection:
            with hold_configured_secondary_package() as (local, package, verify):
                port = admit_secondary(connection, package=package, verify_package=verify,
                                       inspect_primary=local.inspect_local_startup_owner)
            tailscale.relay(connection, port)
        return 0
    except tailscale.CurrentPeerStatusUnavailable:
        print('Tailscale recovery could not read the bounded current peer status.', file=sys.stderr)
        return 1
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, EOFError, subprocess.SubprocessError):
        return 1
