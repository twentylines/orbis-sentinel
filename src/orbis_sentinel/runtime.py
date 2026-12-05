"""Read-only local service entry point; privileged operations are separate."""

import argparse
from contextlib import ExitStack, contextmanager
import os
import signal
import socket
import subprocess
import sys
import threading

from . import __version__
from .collector import TelemetryCollector
from .contracts import API_PREFIX, PROTOCOL_VERSION
from .server import SentinelServer
from .status import ComponentStatus, build_status
from .observer import ObserverCollector, unavailable_handoff


def activation_listener():
    """Accept exactly one systemd socket addressed to this process."""
    if (os.environ.get("LISTEN_PID") != str(os.getpid())
            or os.environ.get("LISTEN_FDS") != "1"
            or os.environ.get("LISTEN_FDNAMES") not in (None, "api")):
        raise ValueError("exactly one Sentinel API socket must be supplied")
    listener = socket.socket(fileno=os.dup(3))
    try:
        if (listener.family != socket.AF_UNIX or listener.type != socket.SOCK_STREAM
                or not listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
                or not isinstance(listener.getsockname(), str) or not listener.getsockname().startswith("/")):
            raise ValueError("Sentinel API requires a listening filesystem Unix socket")
    except BaseException:
        listener.close()
        raise
    os.set_inheritable(3, False)
    for key in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"):
        os.environ.pop(key, None)
    return listener


_HOST_ACTIVATION_ACTIONS = ('prepare-activation', 'arm-activation', 'collect-activation', 'commit-activation', 'release-activation')



@contextmanager
def _recovery_writer_descriptors():
    import resource

    limit = resource.RLIMIT_NOFILE
    soft, hard = resource.getrlimit(limit)
    # Built-in recovery holds signed Core and Sentinel inventories across the
    # Host, worker and verified HTTPS edge. Keep them pinned until the write
    # finishes, while respecting the administrator's inherited hard limit.
    target = 4096 if hard == resource.RLIM_INFINITY else min(4096, hard)
    if soft == resource.RLIM_INFINITY or soft >= target:
        yield
        return

    resource.setrlimit(limit, (target, hard))
    try:
        yield
    finally:
        resource.setrlimit(limit, (soft, hard))


@contextmanager
def _held_recovery_writer(name, *, retained_transport=False, local_renewal=False, private_renewal=False, maintenance=False):
    from contextlib import closing
    from types import ModuleType
    from . import host_source_publication as publication
    from .collector_execution import _root
    if name not in ('bootstrap_host_transition', 'recovery_worker_provision', 'recovery_listener_install',
                    'recovery_https_install', 'recovery_tailscale', 'recovery_tailscale_install',
                    'recovery_tailscale_boot'):
        publication.fail()
    _root()
    with _recovery_writer_descriptors(), closing(publication._Pins()) as pins:
        evidence = None
        if retained_transport:
            if name not in ('recovery_tailscale', 'recovery_tailscale_boot', 'recovery_https_install'):
                publication.fail()
            from .recovery_https_install import retained_transport_runtime
            modes = {'local_renewal':local_renewal}
            if private_renewal:
                modes['private_renewal'] = True
            if maintenance:
                modes['maintenance'] = True
            evidence = retained_transport_runtime(pins,renewal=name == 'recovery_https_install',**modes)
        retained = evidence
        if evidence is None:
            publication._activation_lock(pins)
            evidence = publication._producer(pins)
        installed = evidence['installation']
        member = f'src/orbis_sentinel/{name}.py'
        entry = installed['files'].get(member)
        if not entry or not 0 < entry['bytes'] <= 262144:
            publication.fail()
        path = publication.ROOT / 'releases' / installed['version'] / member
        body = pins.file(path, entry['bytes'], 0o644)
        if len(body) != entry['bytes'] or publication.sha(body) != entry['sha256']:
            publication.fail()
        pins.verify()
        module = ModuleType(f'orbis_sentinel._held_{name}')
        module.__package__, module.__file__ = 'orbis_sentinel', str(path)
        exec(compile(body, str(path), 'exec', dont_inherit=True), module.__dict__)
        if retained is not None and name == 'recovery_https_install':
            module.RENEWAL_RUNTIME = retained
        pins.verify()
        yield module, pins.verify
        pins.verify()


def _run_host_activation(action, operation, review, plan, *, request, packet, approval):
    import json
    try:
        with _held_recovery_writer('bootstrap_host_transition') as (module, verify):
            result = module.run(action, operation, review, plan, request=request, packet=packet, approval=approval,
                                verify_package=verify)
        if action == 'release-activation' and result.get('phase') == 'paired-published':
            _schedule_after_publication()
        print(json.dumps(result))
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, EOFError, KeyboardInterrupt):
        print('Host recovery activation needs reconciliation. Preserve the existing protected hold.', file=sys.stderr)
        return 1


def _schedule_after_publication():
    try:
        with _held_recovery_writer('recovery_https_install',retained_transport=True,maintenance=True) as (module,verify):
            result = module.run('schedule-maintenance',None,None,None,verify_package=verify)
        if result['phase'] == 'maintenance-renewal-pending':
            raise ValueError('Renewal is already pending')
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,EOFError,subprocess.SubprocessError):
        print('Recovery is published. Certificate maintenance needs attention.',file=sys.stderr)


def _run_worker_provision(action, operation, publication_sha, review, approval):
    import json
    try:
        with _held_recovery_writer('recovery_worker_provision') as (module, verify):
            result = module.run(action, operation, publication_sha, review, approval, verify_package=verify)
        print(json.dumps(result))
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, EOFError, KeyboardInterrupt):
        print('Retained recovery worker needs reconciliation. Preserve its protected operation.', file=sys.stderr)
        return 1


def _run_listener_install(action, operation, publication_sha, worker_sha, port, review, approval, *, builtin=None):
    import json
    try:
        with _held_recovery_writer('recovery_listener_install') as (module, verify):
            result = module.run(action,operation,publication_sha,worker_sha,port,review,approval,
                                verify_package=verify,builtin=builtin)
        print(json.dumps(result))
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, EOFError, subprocess.SubprocessError, KeyboardInterrupt):
        print('Recovery listener setup needs reconciliation. Preserve its protected operation.', file=sys.stderr)
        return 1


def _run_https_install(action, operation, review, approval, *, selection=None, copy_sha=None):
    import json
    try:
        if action == 'renew-local':
            loader = _held_recovery_writer('recovery_https_install', retained_transport=True, local_renewal=True)
        elif action == 'renew-tailscale':
            loader = _held_recovery_writer('recovery_https_install', retained_transport=True)
        elif action == 'renew-private':
            loader = _held_recovery_writer('recovery_https_install', retained_transport=True, private_renewal=True)
        elif action in ('maintain-certificates','schedule-maintenance'):
            loader = _held_recovery_writer('recovery_https_install',retained_transport=True,maintenance=True)
        else:
            loader = _held_recovery_writer('recovery_https_install')
        with loader as (module, verify):
            if action == 'prepare-online':
                result = module.run_online(operation, selection, copy_sha, verify_package=verify)
            elif action == 'prepare-local':
                result = module.run_local(selection, copy_sha, verify_package=verify)
            elif action == 'activate-local':
                result = module.activate_local(selection, copy_sha, verify_package=verify)
            elif action == 'prepare-tailscale':
                result = module.run_tailscale(operation, selection, copy_sha, verify_package=verify)
            else:
                result = module.run(action, operation, review, approval, verify_package=verify)
        print(json.dumps(result))
        if action == 'migrate-layout':
            return int(result['phase'] in ('layout-renewal-pending','layout-rolled-back'))
        if action == 'adopt-runtime':
            return int(result['phase'] in ('runtime-renewal-pending','runtime-rolled-back','runtime-upgrade-required'))
        if action in ('maintain-certificates','schedule-maintenance'):
            return int(result['phase'] in ('maintenance-renewal-pending','maintenance-rolled-back'))
        return int(action in ('renew-local','renew-tailscale','renew-private') and 'rolled-back' in result['phase'])
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, EOFError, subprocess.SubprocessError, KeyboardInterrupt):
        if action == 'renew-tailscale':
            print('Tailscale recovery certificate renewal needs attention. Check the dedicated node connection, device key and HTTPS settings.', file=sys.stderr)
        elif action == 'renew-local':
            print('Local recovery certificate renewal needs attention. Check the retained localhost transport.', file=sys.stderr)
        elif action == 'renew-private':
            print('Private recovery certificate renewal needs attention. Preserve the retained renewal transaction.', file=sys.stderr)
        elif action == 'migrate-layout':
            print('Recovery credential migration needs attention. Preserve the retained migration transaction.', file=sys.stderr)
        elif action in ('maintain-certificates','schedule-maintenance'):
            print('Recovery certificate maintenance needs attention. Check the retained renewal transaction.',file=sys.stderr)
        else:
            print('Recovery HTTPS setup needs reconciliation. Preserve its protected operation.', file=sys.stderr)
        return 1


def _verify_recovery_tailscale(inputs):
    from http.client import HTTPException
    import json
    try:
        with _held_recovery_writer('recovery_tailscale') as (module, verify):
            result = module.run(inputs, verify_package=verify)
        print(json.dumps(result))
        return 0
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, EOFError, HTTPException,
            subprocess.SubprocessError, KeyboardInterrupt):
        print('Tailscale recovery policy and transport could not be verified.', file=sys.stderr)
        return 1


def _relay_recovery_tailscale(inputs):
    from http.client import HTTPException
    try:
        with ExitStack() as resources:
            with _held_recovery_writer('recovery_tailscale', retained_transport=True) as (module, verify):
                connection = resources.enter_context(module.inherited_connection())
                port = module.admit(inputs, connection, verify_package=verify)
            module.relay(connection, port)
        return 0
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, EOFError, HTTPException,
            subprocess.SubprocessError, KeyboardInterrupt):
        return 1


def _apply_recovery_tailscale_relay():
    from http.client import HTTPException
    import json
    try:
        with _held_recovery_writer('recovery_tailscale_install') as (module, verify):
            result = module.run(verify_package=verify)
        print(json.dumps(result))
        return int(result['phase'] != 'relay-socket-active')
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, EOFError, HTTPException,
            subprocess.SubprocessError, KeyboardInterrupt):
        print('Tailscale recovery relay needs reconciliation. Check the protected plan and unit ownership.',
              file=sys.stderr)
        return 1


def _run_recovery_tailscale_boot(action):
    from http.client import HTTPException
    import json
    try:
        loader = (_held_recovery_writer('recovery_tailscale_boot', retained_transport=True) if action == 'revalidate'
                  else _held_recovery_writer('recovery_tailscale_boot'))
        with loader as (module, verify):
            result = module.run(action, verify_package=verify)
        print(json.dumps(result))
        return int(result['phase'] not in ('relay-boot-not-requested', 'relay-boot-enabled', 'relay-boot-active'))
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, EOFError, HTTPException,
            subprocess.SubprocessError, KeyboardInterrupt):
        print('Tailscale recovery boot needs reconciliation. Check the approved boot plan and unit ownership.',
              file=sys.stderr)
        return 1


def main(argv=None):
    arguments = sys.argv[1:] if argv is None else argv
    health_mode = "--run-secondary-renewal-tls-health"
    if any(value == health_mode or value.startswith(health_mode + "=") for value in arguments):
        from .recovery_secondary_health_entry import run
        return run(arguments)

    protected = any(value == '--bootstrap' or value.startswith('--bootstrap=') for value in arguments)

    staged_review = any(value == '--review-staged-host-source' or value.startswith('--review-staged-host-source=')
                        for value in arguments)

    class Arguments(argparse.ArgumentParser):
        def error(self, message):
            if protected:
                message = 'Invalid bootstrap arguments. Use the hidden prompt to acknowledge a saved key.'
            elif staged_review:
                message = 'Invalid staged Host source review arguments.'
            super().error(message)

    parser = Arguments(description="Orbis Sentinel local status service", allow_abbrev=False)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--socket", help="new socket in an existing private runtime directory")
    source.add_argument("--systemd-socket", action="store_true", help="use the systemd API socket")
    source.add_argument("--recovery-profile", help="use a protected supervisor-enrolled recovery configuration")
    source.add_argument("--verify-host-source", metavar="OPERATION_ID", help="verify a protected Host source publication operation")
    source.add_argument("--review-host-source", metavar="OPERATION_ID", help="stage an exact Host source publication plan for approval")
    source.add_argument("--review-staged-host-source", metavar="OPERATION_ID")
    source.add_argument("--review-recovery-worker", metavar="PUBLISHER_OPERATION_ID")
    source.add_argument("--apply-recovery-worker", metavar="PUBLISHER_OPERATION_ID")
    source.add_argument("--review-recovery-listener", metavar="PUBLISHER_OPERATION_ID")
    source.add_argument("--apply-builtin-recovery-listener", metavar="PUBLISHER_OPERATION_ID")
    source.add_argument("--prepare-recovery-listener-backend", metavar="PUBLISHER_OPERATION_ID")
    source.add_argument("--apply-recovery-listener", metavar="PUBLISHER_OPERATION_ID")
    source.add_argument("--listener-https-probe", action="store_true", help=argparse.SUPPRESS)
    source.add_argument("--recovery-https-edge", action="store_true", help=argparse.SUPPRESS)
    source.add_argument("--recovery-secondary-https-edge", action="store_true", help=argparse.SUPPRESS)
    source.add_argument("--recovery-secondary-proof-broker", action="store_true", help=argparse.SUPPRESS)
    source.add_argument("--relay-recovery-secondary-tailscale", action="store_true", help=argparse.SUPPRESS)
    source.add_argument("--activate-secondary-tailscale-recovery", action="store_true",
                        help="start the approved separate Tailscale recovery path")
    source.add_argument("--resume-secondary-tailscale-recovery", action="store_true", help=argparse.SUPPRESS)
    source.add_argument("--prepare-secondary-tailscale-recovery", action="store_true",
                        help="prepare the enrolled recovery node and independent credentials")
    source.add_argument("--review-secondary-tailscale-recovery", action="store_true",
                        help="verify the prepared recovery node and active administrator policy")
    source.add_argument("--approve-secondary-tailscale-recovery", action="store_true",
                        help="authorize the exact reviewed secondary recovery path")
    source.add_argument("--secondary-tailscale-recovery-status", action="store_true",
                        help="report the verified private recovery location and companion state")
    source.add_argument("--request-secondary-recovery-certificate", action="store_true",
                        help="request and check a later public certificate for the approved recovery node")
    source.add_argument("--stage-secondary-recovery-certificate", action="store_true",
                        help="stage a verified public certificate successor for separate recovery activation")
    source.add_argument("--review-secondary-certificate-successor", nargs=2, metavar=("SLOT", "PREFLIGHT_SHA256"),
                        help="review the exact staged certificate and its native recovery units")
    source.add_argument("--approve-secondary-certificate-successor", nargs=3,
                        metavar=("SLOT", "PREFLIGHT_SHA256", "REVIEW_SHA256"),
                        help="retain approval for exactly one reviewed certificate successor")
    source.add_argument("--promote-secondary-certificate-successor", nargs=2,
                        metavar=("OPERATION", "REVIEW_SHA256"),
                        help="apply or resume the exact approved second recovery certificate")
    source.add_argument("--maintain-secondary-recovery-certificate", action="store_true", help=argparse.SUPPRESS)
    source.add_argument("--prepare-dedicated-tailscale-companion", action="store_true",
                        help="start the separate recovery node with its approved vendor executable")
    source.add_argument("--run-dedicated-tailscale-companion", action="store_true", help=argparse.SUPPRESS)
    source.add_argument("--sign-in-dedicated-tailscale-companion", action="store_true",
                        help="start sign-in on the approved separate recovery companion")
    source.add_argument("--prepare-dedicated-tailscale-ingress", action="store_true",
                        help="verify administrator policy and prepare the private Tailscale route")
    source.add_argument("--verify-recovery-tailscale", metavar="PRIVATE_DIRECTORY",
                        help="verify the selected recovery TLS transport and active Tailscale policy")
    source.add_argument("--relay-recovery-tailscale", metavar="PRIVATE_DIRECTORY", help=argparse.SUPPRESS)
    source.add_argument("--apply-recovery-tailscale-relay", action="store_true",
                        help="start the approved Tailscale relay after current policy verification")
    source.add_argument("--enable-recovery-tailscale-boot", action="store_true",
                        help="enable the approved Tailscale boot revalidation service")
    source.add_argument("--revalidate-recovery-tailscale-boot", action="store_true", help=argparse.SUPPRESS)
    source.add_argument("--prepare-recovery-https", metavar="PRIVATE_DIRECTORY",
                        help="prepare an independently trusted recovery HTTPS request from protected installer inputs")
    source.add_argument("--prepare-local-recovery-https", action="store_true",
                        help="prepare independent localhost recovery HTTPS from the installed Host copy")
    source.add_argument("--activate-local-recovery-https", action="store_true",
                        help="configure default localhost recovery HTTPS from the verified installed Host copy")
    source.add_argument("--prepare-tailscale-recovery-https", metavar="PRIVATE_DIRECTORY",
                        help="prepare a certificate review for an independently enrolled Tailscale recovery node")
    source.add_argument("--review-recovery-https", metavar="OPERATION_ID")
    source.add_argument("--apply-recovery-https", metavar="OPERATION_ID")
    source.add_argument("--export-recovery-https-ca", metavar="OPERATION_ID")
    source.add_argument("--renew-tailscale-recovery-https", action="store_true",
                        help="renew the published dedicated Tailscale recovery certificate when due")
    source.add_argument("--renew-local-recovery-https", action="store_true",
                        help="renew the published localhost recovery certificate when due")
    source.add_argument("--renew-private-recovery-tls", action="store_true",
                        help="renew Sentinel’s approved private recovery TLS pair when due")
    source.add_argument("--migrate-recovery-credential-layout", action="store_true",
                        help="migrate the approved recovery edge to bundled credentials")
    source.add_argument("--adopt-recovery-runtime", action="store_true",
                        help="switch both recovery services to the verified installed Sentinel package")
    source.add_argument("--maintain-recovery-certificates", action="store_true",
                        help="run the retained private TLS and localhost certificate maintenance")
    source.add_argument("--enable-recovery-certificate-maintenance", action="store_true",
                        help="schedule maintenance for the published recovery owner")
    source.add_argument("--bootstrap", choices=('prepare-plan', 'stage', 'status', 'prepare-key', 'save-key', 'acknowledge-key',
                                               'authorize-browser', 'revoke-browser',
                                               *_HOST_ACTIVATION_ACTIONS),
                        help="run a protected existing-installation recovery bootstrap step")
    parser.add_argument("--bootstrap-operation", metavar="SHA256")
    parser.add_argument("--review-sha256", metavar="SHA256")
    parser.add_argument("--plan-sha256", metavar="SHA256")
    parser.add_argument("--request-id", metavar="SHA256")
    parser.add_argument("--activation-packet-sha256", metavar="SHA256")
    parser.add_argument("--activation-approval-sha256", metavar="SHA256")
    parser.add_argument("--publisher-receipt-sha256", metavar="SHA256")
    parser.add_argument("--worker-review-sha256", metavar="SHA256")
    parser.add_argument("--worker-approval-sha256", metavar="SHA256")
    parser.add_argument("--listener-worker-receipt-sha256", metavar="SHA256")
    parser.add_argument("--listener-loopback-port", type=int, metavar="PORT")
    parser.add_argument("--listener-review-sha256", metavar="SHA256")
    parser.add_argument("--listener-approval-sha256", metavar="SHA256")
    parser.add_argument("--listener-origin-operation", metavar="SHA256")
    parser.add_argument("--listener-origin-receipt-sha256", metavar="SHA256")
    parser.add_argument("--https-review-sha256", metavar="SHA256")
    parser.add_argument("--https-approval-sha256", metavar="SHA256")
    parser.add_argument("--save-key-to", metavar="ABSOLUTE_FILE", help="create a private file in an existing Root-only directory")
    parser.add_argument("--installer-selection", metavar="DIRECTORY", help="protected installer selection")
    parser.add_argument("--host-copy-sha256", metavar="SHA256", help="exact installed-copy receipt")
    parser.add_argument("--staged-publisher-bundle", metavar="PROTECTED_FILE")
    parser.add_argument("--staged-publisher-run", metavar="RUN_ID")
    parser.add_argument("--staged-publisher-attempt", metavar="ATTEMPT")
    parser.add_argument("--secondary-provision-sha256", metavar="SHA256")
    parser.add_argument("--secondary-review-sha256", metavar="SHA256")
    parser.add_argument("--secondary-pair-sha256", metavar="SHA256")
    parser.add_argument("--companion-binary", metavar="PATH")
    parser.add_argument("--companion-vendor-sha256", metavar="SHA256")
    parser.add_argument("--companion-installation-id", metavar="SHA256")
    parser.add_argument("--companion-client-sha256", metavar="SHA256")
    parser.add_argument("--disk-path", action="append", dest="paths", help="filesystem to monitor (repeatable)")
    parser.add_argument("--observer-socket", help="enrolled read-only host progress socket")
    parser.add_argument('--upgrade-observer-socket', help='enrolled independent read-only update progress socket')
    args = parser.parse_args(arguments)
    if (args.upgrade_observer_socket is not None
            and ((args.socket is None and not args.systemd_socket) or not args.observer_socket)):
        parser.error('The independent upgrade observer requires the status service and Host observer.')
    bootstrap_args = (args.bootstrap_operation, args.review_sha256, args.plan_sha256, args.request_id, args.save_key_to,
                      args.activation_packet_sha256, args.activation_approval_sha256)
    worker_inputs = (args.publisher_receipt_sha256, args.worker_review_sha256, args.worker_approval_sha256)
    listener_inputs = (args.listener_worker_receipt_sha256, args.listener_loopback_port,
                       args.listener_review_sha256, args.listener_approval_sha256)
    listener_origin = (args.listener_origin_operation,args.listener_origin_receipt_sha256)
    other_modes = (*bootstrap_args, args.paths, args.observer_socket, args.upgrade_observer_socket)
    unrelated = (*other_modes, args.installer_selection, args.host_copy_sha256)
    https_inputs = (args.https_review_sha256, args.https_approval_sha256)
    staged_inputs = (args.staged_publisher_bundle, args.staged_publisher_run, args.staged_publisher_attempt)
    secondary_inputs = (args.secondary_provision_sha256, args.secondary_review_sha256, args.secondary_pair_sha256)
    companion_inputs = (args.companion_binary, args.companion_vendor_sha256, args.companion_installation_id)
    client_sha = args.companion_client_sha256
    companion_sign_in = args.sign_in_dedicated_tailscale_companion or args.prepare_dedicated_tailscale_ingress
    if args.prepare_dedicated_tailscale_companion or args.run_dedicated_tailscale_companion or companion_sign_in:
        from .bootstrap_source import hash_value
        from .recovery_tailscale_companion_plan import BINARY_PATHS
        if (any(item is not None for item in (*unrelated, *worker_inputs, *listener_inputs, *listener_origin,
                                              *https_inputs, *staged_inputs, *secondary_inputs))
                or companion_inputs[0] not in BINARY_PATHS or not all(hash_value(item) for item in companion_inputs[1:])
                or (not hash_value(client_sha) if companion_sign_in else client_sha is not None)):
            parser.error('Companion setup requires the approved vendor executable and paired installation identity.')
        from .recovery_tailscale_companion_install import run_companion_daemon, run_companion_setup
        try:
            if args.run_dedicated_tailscale_companion:
                return run_companion_daemon(*companion_inputs)
            if companion_sign_in:
                from .recovery_tailscale_companion_login import run_companion_sign_in
                return run_companion_sign_in(*companion_inputs, client_sha,
                                             prepare_ingress=args.prepare_dedicated_tailscale_ingress)
            return run_companion_setup(*companion_inputs)
        except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError):
            print('Check the approved Tailscale companion installation and vendor package.', file=sys.stderr)
            return 1
    if any(item is not None for item in (*companion_inputs, client_sha)):
        parser.error('Companion inputs require its explicit setup or service command.')
    if args.prepare_secondary_tailscale_recovery or args.review_secondary_tailscale_recovery or args.approve_secondary_tailscale_recovery:
        from .bootstrap_source import hash_value

        if args.prepare_secondary_tailscale_recovery:
            action, required = 'prepare', 0
        elif args.review_secondary_tailscale_recovery:
            action, required = 'review', 1
        else:
            action, required = 'approve', 3
        if (any(item is not None for item in (*unrelated, *worker_inputs, *listener_inputs, *listener_origin,
                                              *https_inputs, *staged_inputs, *secondary_inputs[required:]))
                or not all(hash_value(item) for item in secondary_inputs[:required])):
            parser.error('Choose the secondary recovery command and provide its exact protected receipts.')
        from .recovery_secondary_provision import run_secondary_setup
        if action == 'approve':
            with _recovery_writer_descriptors():
                return run_secondary_setup(action, *secondary_inputs)
        return run_secondary_setup(action, *secondary_inputs)
    if any(item is not None for item in secondary_inputs):
        parser.error('Secondary recovery receipts require a secondary review or approval.')
    if args.review_staged_host_source is not None:
        if (any(value is not None for value in (*other_modes, *worker_inputs, *listener_inputs,
                                                 *listener_origin, *https_inputs))
                or any(value is None for value in (*staged_inputs, args.installer_selection, args.host_copy_sha256))):
            parser.error('Staged Host source review requires only the exact staged and installer inputs.')
        from .staged_host_source import review as review_staged_host_source
        return review_staged_host_source(
            args.review_staged_host_source, args.installer_selection, args.host_copy_sha256, *staged_inputs)
    if any(value is not None for value in staged_inputs):
        parser.error('Staged publisher inputs require an explicit staged Host source review.')
    if args.migrate_recovery_credential_layout or args.adopt_recovery_runtime:
        if any(value is not None for value in (*unrelated,*worker_inputs,*listener_inputs,*listener_origin,*https_inputs)):
            parser.error('Recovery credential migration uses its fixed protected installation inputs.')
        action = 'adopt-runtime' if args.adopt_recovery_runtime else 'migrate-layout'
        return _run_https_install(action,None,None,None)
    if args.enable_recovery_certificate_maintenance or args.maintain_recovery_certificates:
        if any(value is not None for value in (*unrelated,*worker_inputs,*listener_inputs,*listener_origin,*https_inputs)):
            parser.error('Recovery maintenance uses its fixed protected installation inputs.')
        action = 'schedule-maintenance' if args.enable_recovery_certificate_maintenance else 'maintain-certificates'
        return _run_https_install(action,None,None,None)
    if args.renew_tailscale_recovery_https or args.renew_local_recovery_https or args.renew_private_recovery_tls:
        if any(value is not None for value in (*unrelated, *worker_inputs, *listener_inputs, *listener_origin, *https_inputs)):
            parser.error('Recovery renewal uses its fixed protected installation inputs.')
        action = ('renew-private' if args.renew_private_recovery_tls else
                  'renew-local' if args.renew_local_recovery_https else 'renew-tailscale')
        return _run_https_install(action, None, None, None)
    if args.enable_recovery_tailscale_boot or args.revalidate_recovery_tailscale_boot:
        if any(value is not None for value in (*unrelated, *worker_inputs, *listener_inputs, *listener_origin, *https_inputs)):
            parser.error('Tailscale boot uses its fixed protected installation inputs.')
        action = 'enable' if args.enable_recovery_tailscale_boot else 'revalidate'
        return _run_recovery_tailscale_boot(action)
    if args.apply_recovery_tailscale_relay:
        if any(value is not None for value in (*unrelated, *worker_inputs, *listener_inputs, *listener_origin, *https_inputs)):
            parser.error('Tailscale relay apply reads its fixed protected installation inputs.')
        return _apply_recovery_tailscale_relay()
    if args.verify_recovery_tailscale is not None or args.relay_recovery_tailscale is not None:
        if any(value is not None for value in (*unrelated, *worker_inputs, *listener_inputs, *listener_origin, *https_inputs)):
            parser.error('Tailscale recovery takes only its protected input directory.')
        if args.relay_recovery_tailscale is not None:
            return _relay_recovery_tailscale(args.relay_recovery_tailscale)
        return _verify_recovery_tailscale(args.verify_recovery_tailscale)
    if args.prepare_recovery_https is not None or args.prepare_tailscale_recovery_https is not None:
        from .bootstrap_source import hash_value
        if (any(value is not None for value in (*other_modes, *worker_inputs, *listener_inputs, *listener_origin, *https_inputs))
                or args.installer_selection is None or not hash_value(args.host_copy_sha256)):
            parser.error('Recovery HTTPS preparation requires protected inputs, the installer selection and exact installed-copy receipt.')
        action, inputs = (('prepare-online', args.prepare_recovery_https) if args.prepare_recovery_https is not None
                          else ('prepare-tailscale', args.prepare_tailscale_recovery_https))
        return _run_https_install(action, inputs, None, None,
                                  selection=args.installer_selection, copy_sha=args.host_copy_sha256)
    if args.prepare_local_recovery_https or args.activate_local_recovery_https:
        from .bootstrap_source import hash_value
        if (any(value is not None for value in (*other_modes, *worker_inputs, *listener_inputs, *listener_origin, *https_inputs))
                or args.installer_selection is None or not hash_value(args.host_copy_sha256)):
            parser.error('Local HTTPS preparation requires the installer selection and exact installed-copy receipt.')
        action = 'activate-local' if args.activate_local_recovery_https else 'prepare-local'
        return _run_https_install(action, None, None, None,
                                  selection=args.installer_selection, copy_sha=args.host_copy_sha256)
    if args.recovery_secondary_https_edge or args.recovery_secondary_proof_broker or args.relay_recovery_secondary_tailscale:
        if any(value is not None for value in (*unrelated, *worker_inputs, *listener_inputs, *listener_origin, *https_inputs)):
            parser.error('Secondary recovery uses its fixed socket and independently held startup inputs.')
        if args.recovery_secondary_https_edge:
            from .recovery_secondary_edge import run_secondary_edge
            return run_secondary_edge()
        if args.relay_recovery_secondary_tailscale:
            from .recovery_secondary_relay import run_secondary_relay
            return run_secondary_relay()
        from .recovery_secondary_startup import run_startup_proof_broker
        return run_startup_proof_broker()
    if (args.activate_secondary_tailscale_recovery or args.resume_secondary_tailscale_recovery
            or args.secondary_tailscale_recovery_status or args.request_secondary_recovery_certificate
            or args.stage_secondary_recovery_certificate or args.review_secondary_certificate_successor
            or args.approve_secondary_certificate_successor or args.promote_secondary_certificate_successor
            or args.maintain_secondary_recovery_certificate):
        if any(value is not None for value in (*unrelated, *worker_inputs, *listener_inputs, *listener_origin, *https_inputs)):
            parser.error('Activation uses the exact approved secondary recovery setup.')
        if args.secondary_tailscale_recovery_status:
            from .recovery_secondary_status import run_secondary_status
            return run_secondary_status()
        if args.request_secondary_recovery_certificate:
            from .recovery_secondary_startup import run_secondary_public_renewal
            return run_secondary_public_renewal()
        if args.stage_secondary_recovery_certificate:
            from .recovery_secondary_startup import run_secondary_public_renewal
            return run_secondary_public_renewal(stage=True)
        successor = args.review_secondary_certificate_successor or args.approve_secondary_certificate_successor
        if successor is not None:
            from .recovery_secondary_successor import run_successor
            return run_successor(*successor)
        if args.promote_secondary_certificate_successor is not None:
            from .recovery_secondary_maintenance import run_promotion
            with _recovery_writer_descriptors():
                return run_promotion(*args.promote_secondary_certificate_successor)
        if args.maintain_secondary_recovery_certificate:
            from .recovery_secondary_maintenance import run_maintenance
            with _recovery_writer_descriptors():
                return run_maintenance()
        from .recovery_secondary_install import run_secondary_install
        if args.resume_secondary_tailscale_recovery:
            return run_secondary_install(resume=True)
        return run_secondary_install()
    https_operation = args.review_recovery_https or args.apply_recovery_https or args.export_recovery_https_ca
    if args.recovery_https_edge or https_operation is not None:
        if any(value is not None for value in (*unrelated, *worker_inputs, *listener_inputs, *listener_origin)):
            parser.error('Recovery HTTPS requires only its selected operation inputs.')
        if args.recovery_https_edge:
            if any(value is not None for value in https_inputs):
                parser.error('The recovery HTTPS edge takes only its activated socket and credentials.')
            from .recovery_https_edge import main as edge_main
            return edge_main()
        from .bootstrap_source import hash_value
        applying = args.apply_recovery_https is not None
        if (not hash_value(https_operation)
                or (not all(hash_value(value) for value in https_inputs) if applying
                    else any(value is not None for value in https_inputs))):
            parser.error('Recovery HTTPS requires the exact operation and only the selected approval hashes.')
        action = 'apply' if applying else 'export-ca' if args.export_recovery_https_ca is not None else 'review'
        return _run_https_install(action, https_operation, *https_inputs)
    if any(value is not None for value in https_inputs):
        parser.error('Recovery HTTPS hashes require an explicit setup or rotation step.')
    listener_operation = (args.review_recovery_listener or args.apply_recovery_listener
                          or args.prepare_recovery_listener_backend or args.apply_builtin_recovery_listener)
    if args.listener_https_probe:
        if any(value is not None for value in (*unrelated, *worker_inputs, *listener_inputs, *listener_origin)):
            parser.error('The internal HTTPS probe has no inputs.')
        from .recovery_listener_install import https_child
        import json
        try:
            print(json.dumps(https_child()))
            return 0
        except (OSError, ValueError, RuntimeError, KeyError, EOFError, subprocess.SubprocessError):
            return 1
    if listener_operation is not None:
        from .bootstrap_source import hash_value
        preparing = args.prepare_recovery_listener_backend is not None
        applying = args.apply_recovery_listener is not None
        pairing = args.apply_builtin_recovery_listener is not None
        has_origin = any(value is not None for value in listener_origin)
        port = args.listener_loopback_port
        if (any(value is not None for value in (*unrelated, *worker_inputs[1:]))
                or not all(hash_value(value) for value in (listener_operation,worker_inputs[0],listener_inputs[0]))
                or port is None or not 1024 <= port <= 65535
                or (not all(hash_value(value) for value in listener_inputs[2:]) if applying or preparing or pairing
                    else any(value is not None for value in listener_inputs[2:]))
                or (preparing or pairing) and not has_origin or applying and has_origin
                or has_origin and not all(hash_value(value) for value in listener_origin)):
            parser.error('Recovery listener setup requires the exact worker, port and selected binding hashes.')
        action = ('prepare-backend' if preparing else 'apply-builtin' if pairing else 'apply' if applying else 'review')
        origin = {'builtin':listener_origin} if has_origin else {}
        return _run_listener_install(action,listener_operation,worker_inputs[0],*listener_inputs,**origin)
    if any(value is not None for value in (*listener_inputs,*listener_origin)):
        parser.error('Recovery listener options require an explicit setup step.')
    worker_operation = args.review_recovery_worker or args.apply_recovery_worker
    if worker_operation is not None:
        from .bootstrap_source import hash_value
        applying = args.apply_recovery_worker is not None
        if (any(value is not None for value in (*bootstrap_args, args.paths, args.observer_socket, args.installer_selection,
                                                args.host_copy_sha256))
                or not hash_value(worker_operation) or not hash_value(worker_inputs[0])
                or (not all(hash_value(value) for value in worker_inputs[1:]) if applying
                    else any(value is not None for value in worker_inputs[1:]))):
            parser.error('Recovery worker provisioning requires the exact publisher and selected Root approval hashes.')
        return _run_worker_provision('apply' if applying else 'review', worker_operation, *worker_inputs)
    if any(value is not None for value in worker_inputs):
        parser.error('Recovery worker hashes require a provisioning step.')
    if args.bootstrap is not None:
        from .bootstrap_source import hash_value
        host_activation = args.bootstrap in _HOST_ACTIVATION_ACTIONS
        consent_needed = host_activation and args.bootstrap != 'prepare-activation'
        consent_args = (args.activation_packet_sha256, args.activation_approval_sha256)
        if (args.paths is not None or args.observer_socket is not None or args.installer_selection is not None
                or args.host_copy_sha256 is not None
                or not all(hash_value(value) for value in (args.bootstrap_operation, args.review_sha256))
                or (args.plan_sha256 is not None) != (args.bootstrap != 'prepare-plan')
                or args.plan_sha256 is not None and not hash_value(args.plan_sha256)
                or (args.request_id is not None) != (args.bootstrap in ('stage', 'prepare-activation'))
                or args.request_id is not None and not hash_value(args.request_id)
                or (not all(hash_value(value) for value in consent_args) if consent_needed
                    else any(value is not None for value in consent_args))
                or (args.save_key_to is not None) != (args.bootstrap == 'save-key')):
            parser.error('Bootstrap requires exact operation and review hashes and only the selected step options.')
        if host_activation:
            return _run_host_activation(args.bootstrap, args.bootstrap_operation, args.review_sha256,
                args.plan_sha256, request=args.request_id, packet=args.activation_packet_sha256,
                approval=args.activation_approval_sha256)
        from .bootstrap_supervisor import run_published_bootstrap
        return run_published_bootstrap(args.bootstrap, args.bootstrap_operation, args.review_sha256,
            args.plan_sha256, request=args.request_id, destination=args.save_key_to)
    if any(value is not None for value in bootstrap_args):
        parser.error('Bootstrap options require an explicit bootstrap step.')
    if args.review_host_source is not None:
        if (args.paths is not None or args.observer_socket is not None
                or args.installer_selection is None or args.host_copy_sha256 is None):
            parser.error('Host source review requires an installer selection and copy receipt and excludes service options.')
        from .host_source_publication import review as review_host_source
        return review_host_source(args.review_host_source, args.installer_selection, args.host_copy_sha256)
    if args.installer_selection is not None or args.host_copy_sha256 is not None:
        parser.error('Installer selection and copy receipt require Host source review or HTTPS preparation.')
    if args.verify_host_source is not None:
        if args.paths is not None or args.observer_socket is not None:
            parser.error('Host source verification cannot be combined with status-service options.')
        from .host_source_publication import main as verify_host_source
        return verify_host_source(args.verify_host_source)
    if args.recovery_profile is not None:
        if args.paths or args.observer_socket:
            parser.error('Recovery configuration cannot be combined with status-service options.')
        from .recovery_cli import main as recovery_main
        return recovery_main(args.recovery_profile)
    stop = threading.Event()
    original = {}
    collector = observer = listener = server = thread = None
    try:
        collector = TelemetryCollector(tuple(args.paths) if args.paths else ("/",))
        if args.observer_socket:
            options = {'upgrade_socket': args.upgrade_observer_socket} if args.upgrade_observer_socket is not None else {}
            observer = ObserverCollector(args.observer_socket, **options)
        if args.systemd_socket:
            listener = activation_listener()
        providers = {
            API_PREFIX + "/health": lambda: {"schema": "orbis-sentinel.health.v1", "state": "ready",
                                            "version": __version__, "protocolVersion": PROTOCOL_VERSION},
            API_PREFIX + "/status": lambda: build_status(observer.component_snapshot() if observer else ComponentStatus(None, None, "unknown"),
                                                          ComponentStatus(__version__, None, "healthy")),
            API_PREFIX + "/telemetry": collector.snapshot,
            API_PREFIX + "/system-readings": collector.system_snapshot,
            API_PREFIX + "/handoff-status": observer.handoff_snapshot if observer else unavailable_handoff,
            API_PREFIX + "/progress": observer.snapshot if observer else lambda: {
                "schema": "orbis-sentinel.progress.v1", "available": False,
                "progress": None, "ageMs": None, "sourceState": "unavailable"},
        }
        server = SentinelServer(listener.getsockname() if listener else args.socket, providers, listener=listener,
            capture_provider=observer.capture_snapshot if observer else None)
        for signum in (signal.SIGTERM, signal.SIGINT):
            original[signum] = signal.signal(signum, lambda *_: stop.set())
        collector.start()
        if observer is not None:
            observer.start()
        thread = threading.Thread(target=server.serve_forever, name="orbis-sentinel-api", daemon=True)
        thread.start()
        while not stop.wait(0.25):
            if not thread.is_alive():
                raise RuntimeError("Sentinel API stopped")
            collector.maintain()
            if observer is not None:
                observer.maintain()
        return 0
    except (OSError, ValueError, RuntimeError):
        print("Orbis Sentinel could not start or continue its local service.", file=sys.stderr)
        return 1
    finally:
        if server is not None:
            if thread is not None and thread.is_alive():
                server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=3)
        if listener is not None:
            listener.close()
        if collector is not None:
            collector.close()
        if observer is not None:
            observer.close()
        for signum, handler in original.items():
            signal.signal(signum, handler)
