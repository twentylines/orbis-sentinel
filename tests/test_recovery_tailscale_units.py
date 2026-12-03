"""Qualify the protected inactive relay unit plan and accepted-FD protocol."""

import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from unittest import TestCase, skipUnless

from orbis_sentinel import recovery_tailscale_units as units


SOURCE = Path(__file__).resolve().parents[1]
LAUNCHER = '/opt/orbis-sentinel/releases/1.2.3-dev.4/bin/orbis-sentinel'
ANALYZE = shutil.which('systemd-analyze') if sys.platform == 'linux' else None
ACTIVATE = shutil.which('systemd-socket-activate') if sys.platform == 'linux' else None


def templates():
    return {name: (SOURCE / 'packaging/systemd' / name).read_bytes() for name in units.NAMES}


class RelayUnitPlanTests(TestCase):
    def test_packaged_defaults_are_closed_and_plan_changes_only_two_placeholders(self):
        source = templates()
        self.assertIn(b'\nListenStream=\n', source[units.SOCKET])
        self.assertIn(b'\nExecStart=/usr/bin/false\n', source[units.SERVICE])
        self.assertTrue(all(b'[Install]' not in body for body in source.values()))
        port = 9445
        result = units.plan(source, LAUNCHER, port)
        self.assertEqual(result, units.plan(source, LAUNCHER, port))
        self.assertEqual(result['listen'], '127.0.0.1:9445')
        self.assertEqual(result['profileDirectory'], '/etc/orbis-sentinel/recovery-tailscale')
        self.assertEqual(set(result['files']), set(units.NAMES))
        socket_unit = result['files'][units.SOCKET]
        service = result['files'][units.SERVICE]
        self.assertEqual(socket_unit.encode().replace(b'ListenStream=127.0.0.1:9445', b'ListenStream='), source[units.SOCKET])
        exact = f'ExecStart=/usr/bin/python3 -I {LAUNCHER} --relay-recovery-tailscale {units.INPUTS}'.encode()
        self.assertEqual(service.encode().replace(exact, b'ExecStart=/usr/bin/false'), source[units.SERVICE])
        self.assertNotIn('127.0.0.2:', socket_unit)
        self.assertNotIn('Requires=', service)

    def test_duplicate_or_foreign_systemd_directives_and_open_defaults_refuse(self):
        source = templates()
        invalid = (
            (units.SOCKET, source[units.SOCKET] + b'ListenStream=0.0.0.0:443\n'),
            (units.SOCKET, source[units.SOCKET] + b'Accept=yes\n'),
            (units.SOCKET, source[units.SOCKET].replace(b'ListenStream=\n', b'ListenStream=127.0.0.1:8443\n')),
            (units.SOCKET, source[units.SOCKET] + b'[Install]\nWantedBy=sockets.target\n'),
            (units.SOCKET, source[units.SOCKET] + b'[Socket]\nListenStream=\n'),
            (units.SERVICE, source[units.SERVICE] + b'EnvironmentFile=/private/other\n'),
            (units.SERVICE, source[units.SERVICE] + b'ExecStart=/usr/bin/false\n'),
            (units.SERVICE, source[units.SERVICE].replace(b'/usr/bin/false', b'/bin/true')),
            (units.SERVICE, source[units.SERVICE].replace(b'ProtectHome=yes', b'ProtectHome=no')),
            (units.SERVICE, source[units.SERVICE] + b'# noncanonical escape\\\n'),
        )
        for name, replacement in invalid:
            with self.subTest(template=name, substitution=replacement[-70:]), self.assertRaises(ValueError):
                units.plan({**source, name: replacement}, LAUNCHER, 9445)
        with self.assertRaises(ValueError):
            units.plan({units.SOCKET: source[units.SOCKET]}, LAUNCHER, 9445)

    def test_non_attested_paths_and_reserved_ports_refuse(self):
        source = templates()
        for path in ('/bin/false', '/opt/orbis-sentinel/current/bin/orbis-sentinel',
                     LAUNCHER + '\nExecStart=/bin/false', LAUNCHER + ' unrelated',
                     LAUNCHER.replace('dev.4', '%i'), LAUNCHER.replace('dev.4', '../tmp')):
            with self.subTest(path=path), self.assertRaises(ValueError):
                units.plan(source, path, 9445)
        for port in (443, 65536, True, '9445'):
            with self.subTest(port=port), self.assertRaises(ValueError):
                units.plan(source, LAUNCHER, port)

    @skipUnless(ANALYZE, 'Native Linux systemd unit analyzer')
    def test_native_systemd_verifies_exact_rendered_units(self):
        with tempfile.TemporaryDirectory(prefix='relay-units-') as directory:
            templates_with_boot = {**templates(), units.BOOT: (SOURCE / 'packaging/systemd' / units.BOOT).read_bytes()}
            plan = units.plan(templates_with_boot, LAUNCHER, 9445, boot=True)
            files = []
            for name, body in {**plan['files'], units.BOOT: plan['boot']['unit']}.items():
                target = Path(directory) / name
                target.write_bytes(body.encode('ascii'))
                files.append(target)
            result = subprocess.run([ANALYZE, '--man=no', 'verify', *files], stdin=subprocess.DEVNULL,
                                    capture_output=True, text=True, timeout=10,
                                    env={**os.environ, 'SYSTEMD_UNIT_PATH': directory + ':', 'LC_ALL': 'C'})
            self.assertEqual(result.returncode, 0, result.stderr)
            for warning in ('Unknown key', 'Unknown lvalue', 'Failed to parse', 'not loaded properly', 'Missing'):
                self.assertNotIn(warning, result.stderr)

    @skipUnless(ACTIVATE, 'Native Linux systemd accepted-descriptor helper')
    def test_native_accepted_descriptor_matches_the_relay_socket_protocol(self):
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            address, port = reservation.getsockname()
        script = (
            'import os\n'
            'from orbis_sentinel.recovery_tailscale import inherited_connection, _relay_tuple\n'
            'with inherited_connection() as peer:\n'
            '    assert not os.environ.get("LISTEN_FDS") and not os.get_inheritable(peer.fileno())\n'
            f'    assert _relay_tuple(peer, {port})[0] == "127.0.0.1"\n'
            '    peer.settimeout(2)\n'
            '    with peer.makefile("rb") as stream:\n'
            '        assert stream.read(len(b"relay-fixture")) == b"relay-fixture"\n'
            '    peer.sendall(b"accepted")\n'
        )
        environment = {**os.environ, 'LC_ALL': 'C'}
        for variable in ('LISTEN_PID', 'LISTEN_FDS', 'LISTEN_FDNAMES'):
            environment.pop(variable, None)
        with subprocess.Popen([ACTIVATE, '--accept', f'--listen={address}:{port}', f'--fdname={units.RELAY_FD_NAME}',
                               f'--setenv=PYTHONPATH={SOURCE / "src"}', sys.executable, '-B', '-c', script],
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                              env=environment) as process:
            try:
                until = time.monotonic() + 4
                while True:
                    try:
                        client = socket.create_connection((address, port), timeout=2)
                        break
                    except ConnectionRefusedError:
                        if process.poll() is not None or time.monotonic() >= until:
                            raise
                        time.sleep(0.02)
                with client:
                    client.sendall(b'relay-fixture')
                    received = b''
                    while len(received) < len(b'accepted'):
                        block = client.recv(len(b'accepted') - len(received))
                        if not block:
                            break
                        received += block
                    self.assertEqual(received, b'accepted')
            finally:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
