"""Build a reproducible Sentinel source release without installing or activating it."""

from __future__ import annotations

import argparse
import ast
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import tempfile


MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_FILES = 512
ENTRYPOINTS = ("orbis-sentinel", "orbis-sentinel-capture", "orbis-sentinel-verify")
RECOVERY_HTTPS_MEMBERS = {
    "src/orbis_sentinel/recovery_https_edge.py",
    "src/orbis_sentinel/recovery_https_install.py",
    "packaging/systemd/orbis-sentinel-recovery-https.socket",
    "packaging/systemd/orbis-sentinel-recovery-https.service",
}
RECOVERY_HTTPS_COMMANDS = {"--recovery-https-edge", "--prepare-local-recovery-https"}

RECOVERY_BACKEND_COMMAND = "--prepare-recovery-listener-backend"
RECOVERY_TAILSCALE_COMMANDS = {
    "--prepare-tailscale-recovery-https",
    "--verify-recovery-tailscale", "--relay-recovery-tailscale", "--apply-recovery-tailscale-relay",
    "--enable-recovery-tailscale-boot", "--revalidate-recovery-tailscale-boot",
}
RECOVERY_TAILSCALE_ENTRY = "src/orbis_sentinel/recovery_tailscale.py"
RECOVERY_TAILSCALE_MEMBERS = {
    RECOVERY_TAILSCALE_ENTRY,
    "src/orbis_sentinel/recovery_tailscale_install.py",
    "src/orbis_sentinel/recovery_tailscale_boot.py",
    "src/orbis_sentinel/recovery_tailscale_units.py",
    "packaging/systemd/orbis-sentinel-recovery-tailscale.socket",
    "packaging/systemd/orbis-sentinel-recovery-tailscale@.service",
    "packaging/systemd/orbis-sentinel-recovery-tailscale-boot.service",
}
RECOVERY_RENEWAL_COMMAND = "--renew-tailscale-recovery-https"

RECOVERY_SECONDARY_COMMANDS = {
    "--recovery-secondary-https-edge", "--recovery-secondary-proof-broker", "--relay-recovery-secondary-tailscale",
    "--activate-secondary-tailscale-recovery",
    "--resume-secondary-tailscale-recovery",
    "--prepare-secondary-tailscale-recovery", "--review-secondary-tailscale-recovery",
    "--approve-secondary-tailscale-recovery",
    "--secondary-tailscale-recovery-status",
    "--prepare-dedicated-tailscale-companion", "--run-dedicated-tailscale-companion",
    "--sign-in-dedicated-tailscale-companion",
    "--prepare-dedicated-tailscale-ingress",
}
RECOVERY_SECONDARY_MEMBERS = {
    *(f"src/orbis_sentinel/recovery_secondary_{name}.py" for name in (
        "admission", "backend", "broker", "credential_writer", "credentials", "edge", "edge_client", "gateway",
        "https_activation", "https_namespace", "https_stage", "install", "listener", "material", "policy", "preflight",
        "proof", "provision", "relay", "review", "startup", "status", "units",
    )),
    "src/orbis_sentinel/runtime.py", "src/orbis_sentinel/recovery_tailscale_companion_plan.py",
    "src/orbis_sentinel/recovery_tailscale_companion_install.py", "src/orbis_sentinel/recovery_tailscale_companion_login.py",
    "web/recovery.html", "web/recovery.js", "web/recovery.css",
}
RECOVERY_SECONDARY_HEALTH_COMMAND = "--run-secondary-renewal-tls-health"
RECOVERY_SECONDARY_PROMOTION_COMMAND = "--promote-secondary-certificate-successor"
RECOVERY_SECONDARY_PROMOTION_MEMBER = "src/orbis_sentinel/recovery_secondary_maintenance.py"
RECOVERY_SECONDARY_MAINTENANCE_COMMAND = "--maintain-secondary-recovery-certificate"
RECOVERY_SECONDARY_MAINTENANCE_MEMBER = "packaging/systemd/orbis-sentinel-secondary-certificate-maintenance.service"
RECOVERY_SECONDARY_HEALTH_WORKER = {
    f"src/orbis_sentinel/recovery_secondary_{name}.py"
    for name in ("health_channel", "health_entry", "health_native", "health_owner", "health_units",
                 "pre_cas_broker", "tls_health")
}
RECOVERY_SECONDARY_HEALTH_MEMBERS = RECOVERY_SECONDARY_HEALTH_WORKER | {
    f"src/orbis_sentinel/recovery_secondary_{name}.py"
    for name in ("renewal", "promotion", "successor", "pair_origin", "native_actuator",
                 "runtime_adoption")
}
RECOVERY_RENEWAL_MEMBERS = {
    "packaging/systemd/orbis-sentinel-recovery-renewal.service",
    "packaging/systemd/orbis-sentinel-recovery-renewal.timer",
}
RECOVERY_MAINTENANCE_COMMANDS = {"--maintain-recovery-certificates", "--enable-recovery-certificate-maintenance",
                                 "--migrate-recovery-credential-layout"}
RECOVERY_MAINTENANCE_MEMBERS = {
    "packaging/systemd/orbis-sentinel-recovery-maintenance.service",
    "packaging/systemd/orbis-sentinel-recovery-maintenance.timer",
}
UPGRADE_OBSERVER_COMMAND = '--upgrade-observer-socket'
UPGRADE_OBSERVER_MEMBERS = {
    'src/orbis_sentinel/observer.py',
    'packaging/systemd/observer-profiles/upgrade-observer.conf',
    'packaging/systemd/orbis-sentinel.service.d/observer.conf',
    'packaging/systemd/orbis-host.service.d/sentinel-observer.conf',
    'packaging/systemd/orbis-host-observer.socket',
    'packaging/sysusers.d/orbis-sentinel-observer.conf',
}
RECOVERY_BACKEND_ENTRY = "src/orbis_sentinel/recovery_backend_tls.py"
RECOVERY_BACKEND_MEMBERS = RECOVERY_HTTPS_MEMBERS | {
    RECOVERY_BACKEND_ENTRY,
    "src/orbis_sentinel/recovery_listener_install.py",
    "src/orbis_sentinel/recovery_cli.py",
    "src/orbis_sentinel/recovery_runtime.py",
    "src/orbis_sentinel/recovery_gateway.py",
    "src/orbis_sentinel/recovery_worker_provision.py",
    "packaging/systemd/orbis-sentinel-recovery.service",
}

def advertises_recovery_https(tree: ast.AST) -> bool:
    return any(isinstance(node, ast.Constant) and isinstance(node.value, str)
               and node.value in RECOVERY_HTTPS_COMMANDS for node in ast.walk(tree))


def release_files(source: Path) -> list[Path]:
    source = source.resolve(strict=True)
    for name in ("bin", "src", "src/orbis_sentinel", "web", "packaging", "packaging/systemd", "packaging/sysusers.d"):
        if (source / name).is_symlink():
            raise ValueError("Linked release directories are not supported")
    files = [source / "LICENSE", *(source / "bin" / name for name in ENTRYPOINTS)]
    selections = (
        ("src/orbis_sentinel", {".py"}),
        ("web", {".html", ".css", ".js", ".json", ".svg", ".png", ".jpg", ".webp", ".woff2", ".ico"}),
        ("packaging/systemd", {".service", ".socket", ".timer", ".conf"}),
        ("packaging/sysusers.d", {".conf"}),
    )
    for directory, suffixes in selections:
        base = source / directory
        if base.is_symlink() or not base.is_dir():
            raise ValueError(f"Missing or linked release directory: {directory}")
        for current, directories, names in os.walk(base, followlinks=False):
            for name in directories:
                if (Path(current) / name).is_symlink():
                    raise ValueError("Linked release directories are not supported")
            directories[:] = [name for name in directories if not name.startswith(".") and name != "__pycache__"]
            files.extend(Path(current) / name for name in names if not name.startswith(".") and Path(name).suffix in suffixes)
    files = sorted(set(files), key=lambda path: path.relative_to(source).as_posix())
    if len(files) > MAX_FILES:
        raise ValueError("Release contains too many files")
    required = ("src/orbis_sentinel/__init__.py", "packaging/systemd/orbis-sentinel.service", "packaging/systemd/orbis-sentinel.socket")
    if any(source / name not in files for name in required):
        raise ValueError("Release is missing its version or service contract")
    members = {path.relative_to(source).as_posix() for path in files}
    edge = members & RECOVERY_HTTPS_MEMBERS
    if edge and edge != RECOVERY_HTTPS_MEMBERS:
        raise ValueError("Release has an incomplete recovery HTTPS contract")
    if RECOVERY_BACKEND_ENTRY in members and not RECOVERY_BACKEND_MEMBERS <= members:
        raise ValueError("Release has an incomplete private recovery contract")
    if (RECOVERY_TAILSCALE_MEMBERS.intersection(members)
            and not (RECOVERY_TAILSCALE_MEMBERS | RECOVERY_HTTPS_MEMBERS).issubset(members)):
        raise ValueError("Release has an incomplete Tailscale recovery contract")
    if (any(name.startswith("src/orbis_sentinel/recovery_secondary_") for name in members)
            and not (RECOVERY_SECONDARY_MEMBERS | RECOVERY_TAILSCALE_MEMBERS | RECOVERY_BACKEND_MEMBERS) <= members):
        raise ValueError("Release has an incomplete secondary recovery contract")
    if RECOVERY_SECONDARY_HEALTH_WORKER & members and not RECOVERY_SECONDARY_HEALTH_MEMBERS <= members:
        raise ValueError("Release has an incomplete secondary certificate health contract")
    if (RECOVERY_RENEWAL_MEMBERS.intersection(members)
            and not (RECOVERY_RENEWAL_MEMBERS | RECOVERY_TAILSCALE_MEMBERS | RECOVERY_HTTPS_MEMBERS).issubset(members)):
        raise ValueError("Release has an incomplete Tailscale recovery renewal contract")
    if (RECOVERY_MAINTENANCE_MEMBERS.intersection(members)
            and not (RECOVERY_MAINTENANCE_MEMBERS | RECOVERY_BACKEND_MEMBERS | RECOVERY_TAILSCALE_MEMBERS).issubset(members)):
        raise ValueError("Release has an incomplete recovery certificate maintenance contract")
    return files


def read_release_file(path: Path) -> tuple[bytes, tuple[int, int, int, int]]:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_FILE_BYTES:
            raise ValueError("Release entries must be bounded regular files")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            data = stream.read(MAX_FILE_BYTES + 1)
        after = os.fstat(descriptor)
        identity = lambda value: (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns)
        if len(data) != before.st_size or identity(before) != identity(after):
            raise ValueError("Release source changed while reading")
        return data, identity(after)
    finally:
        os.close(descriptor)


def component_version(data: bytes) -> str:
    tree = ast.parse(data)
    versions = [
        statement.value.value
        for statement in tree.body
        if isinstance(statement, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == "__version__" for target in statement.targets)
        and isinstance(statement.value, ast.Constant)
        and isinstance(statement.value.value, str)
    ]
    if len(versions) != 1 or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?", versions[0]):
        raise ValueError("Sentinel must declare one literal component version")
    return versions[0]


def embedded_console(shell: bytes, directory: Path) -> bytes:
    """Pin the production console and font inside the signed component inventory."""
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("Expected a console build directory")
    document = read_release_file(directory / "index.html")[0].decode("utf-8")

    def asset(pattern, source):
        matches = re.findall(pattern, source)
        if len(matches) != 1:
            raise ValueError("Invalid console asset reference")
        return matches[0], read_release_file(directory / matches[0])[0]

    _, js = asset(r'src="\./(index-[A-Za-z0-9_-]+\.js)"', document)
    _, css = asset(r'href="\./(index-[A-Za-z0-9_-]+\.css)"', document)
    style = css.decode("utf-8")
    font_name, font = asset(r'url\(\./([A-Za-z0-9_-]+\.woff2)\)', style)
    style = style.replace("./" + font_name, "data:font/woff2;base64," + base64.b64encode(font).decode("ascii"))
    # React creates inert script nodes with this literal. Escape it inside
    # the JS string so the outer HTML parser cannot terminate the module.
    js = js.replace(b'<script></script>', br'\x3cscript>\x3c/script>')
    markup = document.partition("<body>")[2].partition("</body>")[0]
    if ('id="recovery-content"' not in markup or '<script' in markup.lower() or '</style' in style.lower()
            or b'</script' in js.lower() or not font.startswith(b'wOF2')):
        raise ValueError("Unexpected console build")
    # Paint the same non-interactive panel before any probes. The control
    # code still runs only after the dashboard compatibility check.
    start = """const mountControls = () => {
      if (!boot.isConnected) document.body.prepend(boot);
"""
    boot = ('<div id="console-boot"><style>#console-boot{display:contents}#console-boot~#rescue{display:none}' +
            style + '</style>' + markup + '</div>')
    result = shell.decode("utf-8").replace('<body>', '<body>' + boot, 1).replace('<script>', '<script type="module">', 1)
    result = result.replace('const mountControls = null;', start + js.decode("utf-8") + '\n};', 1)
    if boot not in result or len(result.encode()) > 1024 * 1024 or result.count('<script type="module">') != 1 or start not in result:
        raise ValueError("Invalid embedded Sentinel controls")
    return result.encode()


def build_release(source: Path, output: Path, console_dir: Path | None = None) -> dict[str, object]:
    source = source.resolve(strict=True)
    paths = release_files(source)
    payload: dict[str, bytes] = {}
    identities = {}
    total = 0
    for path in paths:
        relative = path.relative_to(source).as_posix()
        data, identity = read_release_file(path)
        total += len(data)
        if total > MAX_TOTAL_BYTES:
            raise ValueError("Release exceeds its size bound")
        if path.suffix == ".py" or relative.startswith("bin/"):
            tree = ast.parse(data, filename=relative, feature_version=(3, 10))
            if relative == "src/orbis_sentinel/runtime.py":
                secondary = {node.value for node in ast.walk(tree)
                             if isinstance(node, ast.Constant) and isinstance(node.value, str)
                             and node.value in RECOVERY_SECONDARY_COMMANDS}
                if (secondary or any(source / name in paths for name in RECOVERY_SECONDARY_MEMBERS
                                     if name.startswith("src/orbis_sentinel/recovery_secondary_"))):
                    if (secondary != RECOVERY_SECONDARY_COMMANDS or any(source / name not in paths for name in
                            RECOVERY_SECONDARY_MEMBERS | RECOVERY_TAILSCALE_MEMBERS | RECOVERY_BACKEND_MEMBERS)):
                        raise ValueError("Release runtime requires the complete secondary recovery contract")
                health_command = any(isinstance(node, ast.Constant) and node.value == RECOVERY_SECONDARY_HEALTH_COMMAND
                                     for node in ast.walk(tree))
                health_worker = any(source / name in paths for name in RECOVERY_SECONDARY_HEALTH_WORKER)
                if ((health_command or health_worker) and
                        (not health_command or any(source / name not in paths for name in
                                                   RECOVERY_SECONDARY_HEALTH_MEMBERS | RECOVERY_SECONDARY_MEMBERS
                                                   | RECOVERY_TAILSCALE_MEMBERS | RECOVERY_BACKEND_MEMBERS))):
                    raise ValueError("Release runtime requires the complete secondary certificate health contract")
                promotion = any(isinstance(node, ast.Constant) and node.value == RECOVERY_SECONDARY_PROMOTION_COMMAND
                                for node in ast.walk(tree))
                if (promotion or source / RECOVERY_SECONDARY_PROMOTION_MEMBER in paths) and (
                        not promotion or not health_command or source / RECOVERY_SECONDARY_PROMOTION_MEMBER not in paths):
                    raise ValueError("Release runtime requires the complete secondary certificate promotion contract")
                maintenance = any(isinstance(node, ast.Constant) and node.value == RECOVERY_SECONDARY_MAINTENANCE_COMMAND
                                  for node in ast.walk(tree))
                if (maintenance or source / RECOVERY_SECONDARY_MAINTENANCE_MEMBER in paths) and (
                        not maintenance or not promotion or source / RECOVERY_SECONDARY_MAINTENANCE_MEMBER not in paths):
                    raise ValueError("Release runtime requires the complete secondary certificate maintenance contract")
                if advertises_recovery_https(tree) and any(source/name not in paths for name in RECOVERY_HTTPS_MEMBERS):
                    raise ValueError("Release runtime requires the recovery HTTPS contract")
                if (any(isinstance(node,ast.Constant) and node.value == RECOVERY_BACKEND_COMMAND for node in ast.walk(tree))
                        and any(source/name not in paths for name in RECOVERY_BACKEND_MEMBERS)):
                    raise ValueError("Release runtime requires the private recovery contract")
                if (any(isinstance(node, ast.Constant) and isinstance(node.value, str)
                        and node.value in RECOVERY_TAILSCALE_COMMANDS for node in ast.walk(tree))
                        and any(source / name not in paths for name in RECOVERY_HTTPS_MEMBERS | RECOVERY_TAILSCALE_MEMBERS)):
                    raise ValueError("Release runtime requires the Tailscale recovery contract")
                if (any(isinstance(node, ast.Constant) and node.value == RECOVERY_RENEWAL_COMMAND for node in ast.walk(tree))
                        and any(source / name not in paths for name in RECOVERY_RENEWAL_MEMBERS)):
                    raise ValueError("Release runtime requires the Tailscale recovery renewal units")
                if (any(isinstance(node, ast.Constant) and isinstance(node.value,str)
                        and node.value in RECOVERY_MAINTENANCE_COMMANDS for node in ast.walk(tree))
                        and any(source/name not in paths for name in
                                RECOVERY_MAINTENANCE_MEMBERS | RECOVERY_BACKEND_MEMBERS | RECOVERY_TAILSCALE_MEMBERS)):
                    raise ValueError("Release runtime requires the recovery certificate maintenance contract")
                if (any(isinstance(node,ast.Constant) and node.value == UPGRADE_OBSERVER_COMMAND for node in ast.walk(tree))
                        and any(source/name not in paths for name in UPGRADE_OBSERVER_MEMBERS)):
                    raise ValueError('Release runtime requires the independent upgrade observer contract')
        payload[relative] = data
        identities[path] = identity
    # The UI is a pinned, local release input. Qualifying a Sentinel checkout
    # must never require a running dashboard, network access or a sibling repo.
    if "src/orbis_sentinel/console_page.py" in payload:
        if "web/console.html" not in payload:
            raise ValueError("Missing Sentinel console shell")
        if console_dir is None:
            console_dir = source / "console"
    if console_dir is not None:
        key = "web/console-app.html"
        app = embedded_console(payload["web/console.html"], console_dir)
        if key in payload or len(payload) >= MAX_FILES or total + len(app) > MAX_TOTAL_BYTES:
            raise ValueError("Invalid console inventory")
        payload[key] = app
    version = component_version(payload["src/orbis_sentinel/__init__.py"])
    manifest = {
        "format": 1,
        "component": "orbis-sentinel",
        "version": version,
        "python": ">=3.10",
        "files": {name: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()} for name, data in payload.items()},
    }
    payload["release.json"] = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
    output.mkdir(parents=True, exist_ok=True)
    artifact = output / f"orbis-sentinel-{version}.tar.gz"
    checksum = artifact.with_name(artifact.name + ".sha256")
    if artifact.exists() or artifact.is_symlink() or checksum.exists() or checksum.is_symlink():
        raise FileExistsError("Release output already exists")
    with tempfile.TemporaryDirectory(prefix=".sentinel-release-", dir=output) as temporary:
        staged = Path(temporary) / "release.tar.gz"
        with staged.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=6) as compressed:
            with tarfile.open(fileobj=compressed, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
                directories = {parent.as_posix() for name in payload for parent in Path(name).parents if parent != Path(".")}
                for name in sorted(directories, key=lambda value: (value.count("/"), value)):
                    entry = tarfile.TarInfo(name)
                    entry.type = tarfile.DIRTYPE
                    entry.mode = 0o755
                    archive.addfile(entry)
                for name, data in sorted(payload.items()):
                    entry = tarfile.TarInfo(name)
                    entry.size = len(data)
                    entry.mode = 0o755 if name.startswith("bin/") else 0o644
                    archive.addfile(entry, io.BytesIO(data))
        if paths != release_files(source):
            raise ValueError("Release inventory changed during packaging")
        for path, expected in identities.items():
            data, current = read_release_file(path)
            if current != expected or data != payload[path.relative_to(source).as_posix()]:
                raise ValueError("Release source changed during packaging")
        digest = hashlib.sha256(staged.read_bytes()).hexdigest()
        os.link(staged, artifact)
        with checksum.open("x") as stream:
            stream.write(f"{digest}  {artifact.name}\n")
    return {"component": "orbis-sentinel", "version": version, "artifact": str(artifact), "sha256": digest, "files": len(manifest["files"])}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--console-dir", type=Path, help="Embed the production Orbis recovery bundle")
    arguments = parser.parse_args()
    print(json.dumps(build_release(arguments.source, arguments.output, arguments.console_dir), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
