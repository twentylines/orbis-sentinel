"""Report the selected secondary recovery route from current protected state."""

from contextlib import closing, contextmanager
from http.client import HTTPException
import json
import os
from pathlib import Path
import subprocess
import time
from urllib.parse import urlsplit

from . import host_source_publication as publisher, recovery_https_install as retained, recovery_tailscale as tailscale
from . import recovery_secondary_relay as relay
from .bootstrap_source import PrivateDirectory, PrivateFile, digest, encoded, fail
from .recovery_gateway import BASE
from .recovery_secondary_admission import CurrentSecondaryProvision, hold_active
from .recovery_secondary_https_namespace import NAME, hold_staged_secondary_https, namespace
from .recovery_secondary_install import SecondaryNativeSystem
from .recovery_secondary_startup import (
    SELECTION_FILE, _held_startup_selection, _require_local_owner, hold_configured_secondary_package,
    reviewed_host_scope,
)


def _status(phase, url=None):
    return {'state': phase, 'url': url}


def _companion_state(info, config):
    if type(info) is not dict or type(info.get('Self')) is not dict:
        return 'disconnected'
    node = info['Self']
    if node.get('ID') != config['nodeId'] or node.get('Tags') != [config['tag']]:
        return 'companion-changed'
    if node.get('Expired') is True:
        return 'device-key-expired'
    if info.get('BackendState') != 'Running' or info.get('HaveNodeKey') is not True or node.get('Online') is not True:
        return 'disconnected'
    return 'connected'


def read_secondary_status(package, verify_package, inspect_primary, *, system=None, inspect_scope=None):
    """Only offer the approved HTTPS URL while the protected local route is usable."""
    publisher._root()
    pointer = namespace(NAME).state / 'launch-authorizations' / SELECTION_FILE
    if not os.path.lexists(pointer):
        return _status('local-only')
    system = SecondaryNativeSystem() if system is None else system
    try:
        with (_held_startup_selection() as (_, launch, review, review_bytes, verify_launch),
              PrivateDirectory(relay.INPUTS) as inputs, PrivateFile(inputs, 'verification.json', 16384) as policy):
            config, _, _ = tailscale._check_configuration(policy.body)
            if config['schema'] != tailscale.GATED_SCHEMA or digest(encoded(config)) != review['policyConfigurationSha256']:
                fail()
            try:
                with PrivateDirectory(tailscale.SOCKET_DIR) as daemon:
                    info, identity = tailscale._local(daemon, 'status?peers=false')
                    state = _companion_state(info, config)
                    if state != 'connected':
                        return _status(state)
                    origin = urlsplit(review['tailscaleProfile']['origin'])
                    peer, _, _ = tailscale._observe_node(daemon, config, origin.hostname, origin.port)
                    if peer != identity:
                        fail()
                    daemon.verify()
            except (OSError, HTTPException):
                return _status('disconnected')

            @contextmanager
            def verify_current():
                def observe():
                    verify_package()
                    verify_launch()
                    policy.verify()
                    return CurrentSecondaryProvision(review_bytes, launch['backendPairSha256'])

                yield observe

            scope = reviewed_host_scope(package, review, inspect_scope)
            plan = relay.unit_plan(package, config['relayPort'], host_scope=scope)
            socket_file = retained.UNIT_ROOT / relay.SOCKET
            unit = system.state(relay.SOCKET)
            if (unit['LoadState'], unit['FragmentPath'], unit['DropInPaths'], unit['NeedDaemonReload']) != (
                    'loaded', str(socket_file), '', 'no') or unit['ActiveState'] != 'active':
                return _status('relay-inactive')
            primary = retained.LocalRecoveryPredecessor(**review['localPredecessor'])
            with (hold_active(verify_current) as admission, closing(publisher._Pins()) as pins,
                  hold_staged_secondary_https(NAME, launch['publicGeneration'], launch['publicStageSha256'],
                      primary, lambda: _require_local_owner(primary, inspect_primary), verify_public=True,
                      selected=True) as staged):
                if (staged.origin != admission.origin or staged.certificate_sha256 != launch['publicCertificateSha256']
                        or any(retained._read_fixed(pins, Path(file), 0o644) != item['body'].encode('ascii')
                               for file, item in plan['files'].items())):
                    fail()
                leaf = retained._wire_fingerprint(review['tailscaleProfile'], publisher._tls(), time.monotonic() + 3)
                if leaf != staged.certificate_sha256 or system.state(relay.SOCKET) != unit:
                    fail()
                pins.verify()
                return _status('available-on-tailnet', staged.origin + BASE + '/')
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, subprocess.SubprocessError):
        return _status('check-recovery-setup')


def run_secondary_status():
    try:
        with closing(publisher._Pins()) as sources:
            publisher._activation_lock(sources)
            publisher._producer(sources)
            pointer = namespace(NAME).state / 'launch-authorizations' / SELECTION_FILE
            if not os.path.lexists(pointer):
                result = _status('local-only')
            else:
                with hold_configured_secondary_package(require_launcher=False) as (local, package, verify):
                    result = read_secondary_status(package, verify, local.inspect_local_startup_owner,
                                                   inspect_scope=local.inspect_local_startup_scope)
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, subprocess.SubprocessError):
        result = _status('check-recovery-setup')
    print(json.dumps(result))
    return 0
