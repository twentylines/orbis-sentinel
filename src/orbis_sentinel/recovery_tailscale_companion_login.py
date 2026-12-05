"""Begin optional sign-in only on the separately installed recovery companion."""

from contextlib import closing
import json
import os
import re
import subprocess

from . import host_source_publication as publisher, recovery_tailscale as tailscale
from . import recovery_tailscale_companion_plan as companion
from .bootstrap_source import PrivateDirectory, PrivateFile, encoded, fail, hash_value
from .recovery_https_install import TAILSCALE_INPUT, _canonical, _exact_component
from .recovery_secondary_relay import INPUTS
from .recovery_tailscale_companion_install import CompanionSystem, PACKAGE, RECEIPT, STATE, _hold_companion_authority, _read_fixed


LOGIN_URL = re.compile(r'https://login\.tailscale\.com/a/[A-Za-z0-9_-]{1,128}')
RECOVERY_TAG = 'tag:orbis-recovery'
POLICY_INPUT = 'orbis.sentinel-secondary-administrators.v1'
PORT = 9443
RELAY_PORT = 19443


def _status(daemon, pid):
    current, identity = tailscale._local(daemon, 'status?peers=false')
    if identity[2] != pid or current.get('TUN') is not False:
        fail()
    return current


def _login_state(value, hostname):
    link = value.get('AuthURL')
    state = value.get('BackendState')
    if type(link) is not str or (link and LOGIN_URL.fullmatch(link) is None):
        fail()
    if state == 'Running':
        node = value.get('Self')
        if (link or type(node) is not dict or node.get('HostName') != hostname
                or node.get('Tags') != [RECOVERY_TAG] or node.get('Expired', False) is not False
                or node.get('Online') is not True or value.get('HaveNodeKey') is not True):
            fail()
        return {'phase': 'companion-enrolled'}
    if state == 'NeedsLogin' and link:
        return {'phase': 'companion-awaiting-provider-sign-in', 'loginUrl': link}
    if state == 'NeedsLogin' and not link:
        return None
    if state == 'NeedsMachineAuth' and not link:
        return {'phase': 'companion-awaiting-device-approval'}
    fail()


def _run_client(client_sha256, arguments, verify_daemon):
    with companion.hold_approved_client(client_sha256) as (client, verify_client):
        verify_daemon()
        descriptor = verify_client()
        command = [client['path'], '--socket=' + companion.SOCKET, *arguments]
        result = subprocess.run(command, executable=f'/proc/self/fd/{descriptor}', pass_fds=(descriptor,),
                                env={'PATH': os.defpath, 'LANG': 'C'}, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False, timeout=8)
        verify_daemon()
        return result.returncode


def begin_companion_sign_in(daemon, pid, installation_id, client_sha256, verify_daemon):
    """Ask the fixed private daemon for an interactive sign-in without altering existing enrollment."""
    if not hash_value(installation_id) or not hash_value(client_sha256):
        fail()
    hostname = 'orbis-recovery-' + installation_id[:10]
    verify_daemon()
    current = _login_state(_status(daemon, pid), hostname)
    if current is None:
        _run_client(client_sha256, ['up', '--hostname=' + hostname, '--advertise-tags=' + RECOVERY_TAG,
                                    '--accept-routes=false', '--accept-dns=false', '--ssh=false', '--timeout=2s'],
                    verify_daemon)
        current = _login_state(_status(daemon, pid), hostname)
        if current is None:
            fail()
    verify_daemon()
    return current


def _read_administrators(body):
    policy = _canonical(body)
    fields = {'schema', 'administrators', 'administratorIds', 'denied'}
    if set(policy) != fields or policy['schema'] != POLICY_INPUT:
        fail()
    users, denied = tailscale._logins(policy['administrators']), tailscale._logins(policy['denied'])
    ids = policy['administratorIds']
    if (users.intersection(denied) or type(ids) is not dict or set(ids) != users
            or any(not tailscale._user_id(value) for value in ids.values()) or len(set(ids.values())) != len(ids)):
        fail()
    return policy, users, denied


def prepare_companion_ingress(daemon, pid, installation_id, client_sha256, verify_daemon):
    """Verify effective provider rules before preparing private raw Serve."""
    from .recovery_secondary_provision import DEFAULT_BACKEND_PORT

    if not hash_value(installation_id) or not hash_value(client_sha256):
        fail()
    node = _status(daemon, pid)
    if _login_state(node, 'orbis-recovery-' + installation_id[:10]) != {'phase': 'companion-enrolled'}:
        fail()
    name = node['Self'].get('DNSName')
    if type(name) is not str or not name.endswith('.'):
        fail()
    hostname = name[:-1]
    binding = {'tailnet': node['CurrentTailnet']['Name'], 'nodeId': node['Self']['ID'],
               'tag': RECOVERY_TAG, 'relayPort': RELAY_PORT}
    origin = f'https://{hostname}:{PORT}'
    bound = {'origin': origin, 'bind': tailscale.FALLBACK_LOOPBACK, 'upstreamPort': DEFAULT_BACKEND_PORT}
    tailscale.validate_transport_binding(binding, bound)
    addresses, node_key = tailscale._node_details(node, binding, hostname)
    prefs, peer = tailscale._local(daemon, 'prefs')
    prior, served_peer = tailscale._local(daemon, 'serve-config')
    if peer != served_peer or peer[2] != pid:
        fail()
    tailscale._check_dedicated_preferences(prefs)
    configure = prior is None or prior == {}
    if not configure:
        tailscale._check_serve(prior, PORT, relay_port=RELAY_PORT)
    with (PrivateDirectory(INPUTS) as inputs, PrivateFile(inputs, 'administrators.json', 16384) as source,
          PrivateFile(inputs, 'policy-token', 4096) as credential):
        desired = encoded({'schema': TAILSCALE_INPUT, 'origin': origin, **binding})
        for filename in ('provisioning.json', '.provisioning.json.pending'):
            try:
                with PrivateFile(inputs, filename, 4096) as previous:
                    if previous.body != desired:
                        fail()
            except FileNotFoundError:
                pass
        _, administrators, denied = _read_administrators(source.body)
        token = tailscale._policy_credential(credential.body)()

        def verify():
            verify_daemon()
            source.verify()
            credential.verify()

        verify()
        tailscale._verify_control_node(binding, token, hostname, addresses, node_key)
        verified_policy = tailscale._verify_active_policy(binding, token, addresses, PORT, administrators, denied)
        if not hash_value(verified_policy):
            fail()
        verify()
        if configure:
            current, current_peer = tailscale._local(daemon, 'serve-config')
            if current != prior or current_peer != peer:
                fail()
            if _run_client(client_sha256, ['serve', '--bg', '--yes', f'--tcp={PORT}',
                                           f'tcp://127.0.0.1:{RELAY_PORT}'], verify):
                fail()
        observed = tailscale._observe_node(daemon, {**binding, 'schema': tailscale.GATED_SCHEMA}, hostname, PORT)
        if observed != (peer, addresses, node_key):
            fail()
        restarted_policy = tailscale._verify_active_policy(binding, token, addresses, PORT, administrators, denied)
        if restarted_policy != verified_policy:
            fail()
        verify()
        _exact_component(inputs, 'provisioning.json', desired)
        inputs.verify()
    return {'phase': 'companion-private-projection-prepared', 'origin': origin}


def run_companion_sign_in(binary_path, vendor_sha256, installation_id, client_sha256, *, prepare_ingress=False):
    """Use only the previously approved companion and the pinned interactive client."""
    publisher._root()
    with (closing(publisher._Pins()) as pins,
          companion.hold_approved_binary(binary_path, vendor_sha256) as (binary, verify_binary),
          PrivateDirectory(STATE) as state,
          PrivateFile(state, RECEIPT, 4096) as receipt,
          PrivateDirectory(tailscale.SOCKET_DIR) as daemon):
        publisher._activation_lock(pins)
        installed = publisher._producer(pins)['installation']
        saved = _read_fixed(pins, STATE.parent / PACKAGE, 0o600, optional=True)
        authority = None
        if saved is not None:
            authority, installed = _hold_companion_authority(pins, saved)
            if authority['arguments'] != [binary_path, vendor_sha256, installation_id]:
                fail()
        launcher = str(publisher.ROOT / 'releases' / installed['version'] / 'bin/orbis-sentinel')
        plan = companion.plan(binary, installation_id, launcher=launcher)
        ownership = companion.ownership_record(plan)
        if (receipt.body != companion.encoded(ownership)
                or authority is not None and authority['planSha256'] != ownership['planSha256']):
            fail()
        system = CompanionSystem()
        active, pid = system.observe(plan)
        if active != 'active':
            fail()

        def verify():
            verify_binary()
            receipt.verify()
            pins.verify()
            state.verify()
            daemon.verify()
            if system.observe(plan) != (active, pid):
                fail()
            system.prove_socket(pid, plan)

        action = prepare_companion_ingress if prepare_ingress else begin_companion_sign_in
        result = action(daemon, pid, installation_id, client_sha256, verify)
    print(json.dumps(result))
    return 0
