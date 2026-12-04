"""Use the shared bounded HTTP parser with a secondary-only recovery policy."""

import os
import signal
import socket
import threading

from .bootstrap_source import fail
from .recovery_https_edge import (
    BackendTLS, EdgeServer, LOCAL_UPSTREAM_PORT, SECONDARY_COOKIE_NAMES, SECONDARY_ROUTES,
    TAILSCALE_BIND, TAILSCALE_INGRESS, _Transport, _request, _upstream, loopback_ingress,
)


def read_request(connection, config, expires):
    return _request(connection, config, expires, routes=SECONDARY_ROUTES,
                    cookie_names=SECONDARY_COOKIE_NAMES, return_probe=False)


def forward(config, backend, method, target, headers, body):
    """The caller must hold the approved secondary TLS and client-pair custody."""
    if (type(backend) is not BackendTLS or loopback_ingress(config['origin']) != TAILSCALE_INGRESS
            or config['bind'] != TAILSCALE_BIND or config['upstreamPort'] == LOCAL_UPSTREAM_PORT
            or (method, target) not in SECONDARY_ROUTES):
        fail()
    return _upstream(config, backend, method, target, headers, body,
                     routes=SECONDARY_ROUTES, cookie_names=SECONDARY_COOKIE_NAMES)


class _SecondaryTransport(_Transport):
    def read(self, connection, config, expires):
        return read_request(connection, config, expires)

    def respond(self, config, backend, request):
        return forward(config, backend, *request)


class SecondaryEdgeServer(EdgeServer):
    """Serve only a supplied, separately approved relay socket and mTLS backend."""

    request_handler = _SecondaryTransport

    def __init__(self, listener, *, config, context, backend):
        if (type(backend) is not BackendTLS or loopback_ingress(config['origin']) != TAILSCALE_INGRESS
                or config['bind'] != TAILSCALE_BIND or config['upstreamPort'] == LOCAL_UPSTREAM_PORT):
            fail()
        super().__init__(listener, config=config, context=context, backend=backend)


def run_secondary_edge():
    """Serve only after independent Root authorization of the inherited socket."""
    from .recovery_secondary_credentials import hold_secondary_credentials
    from .recovery_secondary_https_namespace import NAME, namespace
    from .recovery_secondary_proof import hold_broker_activation

    previous = {}
    stop = threading.Event()
    try:
        expected = {'LISTEN_PID': str(os.getpid()), 'LISTEN_FDS': '1', 'LISTEN_FDNAMES': namespace(NAME).descriptor}
        if any(os.environ.get(name) != value for name, value in expected.items()):
            fail()
        with hold_secondary_credentials(hold_broker_activation) as received:
            with socket.socket(fileno=3) as listener:
                for name in expected:
                    os.environ.pop(name)
                os.set_inheritable(3, False)
                with SecondaryEdgeServer(listener, config=received.config, context=received.context,
                                         backend=received.backend) as server:
                    for number in (signal.SIGINT, signal.SIGTERM):
                        previous[number] = signal.signal(number, lambda *_: stop.set())
                    while not stop.is_set():
                        server.handle_request()
        return 0
    except (OSError, ValueError, RuntimeError):
        return 1
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)
