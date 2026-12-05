"""Serve an independently admitted secondary HTTPS backend using the shared Sessions owner."""

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import socketserver
import threading
import time
from typing import Callable

from .bootstrap_source import digest, fail
from .recovery_gateway import BACKEND_HANDSHAKE_TIMEOUT, RecoveryHTTPServer, _Handler
from .recovery_https_edge import LOCAL_ORIGIN, LOCAL_UPSTREAM_PORT
from .recovery_listener_install import SetupBinding
from .recovery_secondary_admission import active_pair_selection
from .recovery_secondary_backend import hold_secondary_backend
from .recovery_secondary_gateway import SecondaryRecoveryGateway
from .recovery_sessions import RecoverySessions


@dataclass(frozen=True)
class SecondaryListenerSource:
    """Supervisor-owned verifier for the exact selected generation."""

    verify_current: Callable

    def __post_init__(self):
        if not callable(self.verify_current):
            fail()


class _SecondaryHandler(_Handler):
    def _application_response(self, headers, body):
        return self.server.application.handle(self.command, self.path, headers, body, transport=self.connection)


class SecondaryRecoveryHTTPServer(RecoveryHTTPServer):
    """Keep admission and certificate custody until the authenticated request ends."""

    request_handler = _SecondaryHandler

    def __init__(self, *, sessions, setup, verify_current, generation, status, progress=None, key_verification,
                 selection_sha256=None):
        if (type(setup) is not SetupBinding or setup.origin != LOCAL_ORIGIN or setup.backend is None
                or type(sessions) is not RecoverySessions or sessions._setup is not setup):
            fail()
        self._verify_current = verify_current
        self._generation = generation
        self._setup = setup
        self._request_peer = ContextVar('secondary-recovery-peer', default=None)
        with hold_secondary_backend(verify_current, generation) as admitted:
            self._selection = admitted.transport
            if selection_sha256 is not None and self._selection.admission.receipt_sha256 != selection_sha256:
                fail()
            self._verify_selection(admitted)
            application = SecondaryRecoveryGateway(
                origin=self._selection.admission.origin, sessions=sessions,
                authenticate_transport=self._authorize_peer, status=status, progress=progress,
                key_verification=key_verification,
            )
        super().__init__((self._selection.address, self._selection.port), application)
        if self.server_address != (self._selection.address, self._selection.port):
            self.server_close()
            fail()

    def _verify_selection(self, observed):
        transport = observed.transport
        scope = transport.admission
        if (transport != self._selection or self._setup.installation != scope.installation
                or self._setup.sha256 != scope.setup_sha256
                or self._setup.backend.pair_sha256 != scope.primary_pair_sha256
                or transport.port == LOCAL_UPSTREAM_PORT):
            fail()
        self._setup.verify()
        observed.verify()

    def check_local_edge_publication(self, binding):
        fail()

    def _accepted(self, request):
        return request, time.monotonic() + BACKEND_HANDSHAKE_TIMEOUT

    @contextmanager
    def _authorize_peer(self, connection):
        peer = self._request_peer.get()
        if peer is None or peer[0] is not connection or self._draining.is_set():
            fail()
        observed = peer[1]
        self._verify_selection(observed)
        if digest(connection.getpeercert(binary_form=True) or b'') != observed.transport.client_leaf_sha256:
            fail()
        yield observed.transport.admission
        self._verify_selection(observed)

    def process_request_thread(self, request, address):
        raw, expires = request
        try:
            with hold_secondary_backend(self._verify_current, self._generation) as observed:
                self._verify_selection(observed)
                with observed.peer.authenticate(raw, expires, self._draining) as secured:
                    token = self._request_peer.set((secured, observed))
                    try:
                        if not self._draining.is_set():
                            socketserver.ThreadingMixIn.process_request_thread(self, secured, address)
                    finally:
                        self._request_peer.reset(token)
        except (OSError, ValueError, RuntimeError):
            self.shutdown_request(raw)
        finally:
            self._slots.release()


def supervise_secondary(source, *, sessions, setup, status, progress, key_verification, stop):
    """Reconcile the optional listener without delaying or stopping primary recovery."""
    server = worker = selection = None

    def close():
        if server is not None:
            server.shutdown()
            worker.join()
            server.server_close()

    try:
        while not stop.is_set():
            try:
                selected = active_pair_selection()
            except (OSError, ValueError, RuntimeError):
                selected = None
            if server is not None and (selected != selection or not worker.is_alive()):
                close()
                server = worker = selection = None
            if server is None and not stop.is_set() and selected is not None:
                generation, selection_sha256 = selected
                try:
                    candidate = SecondaryRecoveryHTTPServer(sessions=sessions, setup=setup,
                        verify_current=source.verify_current, generation=generation, status=status, progress=progress,
                        key_verification=key_verification, selection_sha256=selection_sha256)
                except (OSError, ValueError, RuntimeError):
                    pass
                else:
                    worker = threading.Thread(target=candidate.serve_forever, kwargs={'poll_interval': 0.1},
                                              name='orbis-sentinel-secondary-recovery')
                    try:
                        worker.start()
                    except RuntimeError:
                        candidate.server_close()
                    else:
                        server, selection = candidate, selected
            stop.wait(1)
    finally:
        close()
