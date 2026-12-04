"""Provision durable Core publisher trust with Sentinel's existing pinned Linux verifier."""

import base64
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
from tempfile import TemporaryDirectory

from .core_staged_publisher import ApprovedVerifier, _json

CACHE = Path("/var/lib/orbis/installer/sentinel-verifiers")
STORE = Path("/var/lib/orbis-sentinel/core-publisher-trust")
VERSION = "2.106.1"
PREVIOUS_VERSION = "2.103.3"
LICENSE_BYTES = 1068
LICENSE_SHA256 = "6da4adc42392c8485e40b4251c7e332fc3352df1947c9ffade71dd60b14a7a4f"
# Match packaging/bootstrap_verifier.py in the verified Sentinel toolkit.
PINS = {
    "amd64": {"archiveBytes": 15191210,
              "archiveSha256": "1bbab1a7006c882dcfb729ea48dd592958b0a681b38da26692018f941955266d",
              "binaryBytes": 41611424,
              "binarySha256": "d7c84653fee9e492ca7da25ba8619635e9d7b6d6d7ce3f1f0e0dea67bb61675c",
              "elfMachine": 62},
    "arm64": {"archiveBytes": 13813233,
              "archiveSha256": "b661012cb007e5bb27ddc95946c1a4280d266f93af0c99cae7623b7480b72024",
              "binaryBytes": 38731936,
              "binarySha256": "0e0c50a8a5793ae2b65bde9bf55644f90da090dac8f94846f4f260b86093d8b9",
              "elfMachine": 183},
}
# Previously reviewed operations can reopen an exact offline trust generation.
PREVIOUS_PINS = {
    "amd64": {"archiveBytes": 15031972,
              "archiveSha256": "4c806978ffce1cec70853302a56d70ac6da4f19bae7adca4e1a8ab00633dd91d",
              "binaryBytes": 41070752,
              "binarySha256": "b768184570b12536be4ac1528893f6340d1c6a7b40b56ad45bca9cd0e87ad34d",
              "elfMachine": 62},
    "arm64": {"archiveBytes": 13661485,
              "archiveSha256": "ee32df2323c8847f5fac6cb6b4b69ca75828e9329a8f22f677021f7b3306ce63",
              "binaryBytes": 38142112,
              "binarySha256": "a82a52e1bbe05bcd485f8cbbd5aa67e11a76fce6bdad394a2d179e1c24cfe367",
              "elfMachine": 183},
}
ROOT_LIMIT = 1024 * 1024
GENERATION_LIMIT = 8
RECORD_LIMIT = 4 * ((ROOT_LIMIT + 2) // 3) + 4096
SCHEMA = "orbis.sentinel-core-publisher-trust.v1"
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
HASH = re.compile(r"[a-f0-9]{64}")
_RECORD = re.compile(r"([a-f0-9]{64})\.json")
_ROOT_UID = 0
_LOCK = "trust.lock"
_PENDING = ".generation.pending"


@dataclass(frozen=True)
class RetainedTrust:
    generation: str
    verifier: ApprovedVerifier
    trusted_roots: bytes


class TrustBootstrapError(ValueError):
    pass


def _fail():
    return TrustBootstrapError("Core publisher trust could not be verified.")


def _encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def _digest(body):
    return sha256(body).hexdigest()


def _seal(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@contextmanager
def _directory(path, mode, *, parent_fd=None):
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise _fail()
    for ancestor in path.parents:
        info = ancestor.stat()
        if info.st_uid not in (0, _ROOT_UID) or info.st_mode & 0o022:
            raise _fail()
    descriptor = os.open(path.name if parent_fd is not None else path, DIRECTORY_FLAGS, dir_fd=parent_fd)
    try:
        opened = os.fstat(descriptor)
        if opened.st_uid != _ROOT_UID or stat.S_IMODE(opened.st_mode) != mode:
            raise _fail()
        identity = (opened.st_dev, opened.st_ino, opened.st_uid, opened.st_mode)

        def check():
            for info in (os.fstat(descriptor), path.lstat()):
                if (info.st_dev, info.st_ino, info.st_uid, info.st_mode) != identity:
                    raise _fail()

        check()
        yield descriptor, check
        check()
    finally:
        os.close(descriptor)


def _read(parent, name, maximum, mode):
    with os.fdopen(os.open(name, FILE_FLAGS, dir_fd=parent), "rb") as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != _ROOT_UID or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != mode or not 0 < info.st_size <= maximum):
            raise _fail()
        body = source.read(info.st_size + 1)
        if (len(body) != info.st_size or _seal(os.fstat(source.fileno())) != _seal(info)
                or _seal(os.stat(name, dir_fd=parent, follow_symlinks=False)) != _seal(info)):
            raise _fail()
        return body


def _platform():
    architecture = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
    if os.geteuid() != _ROOT_UID or platform.system() != "Linux":
        raise _fail()
    return architecture[platform.machine().lower()]


def _cache_verifier(architecture, *, version=VERSION):
    pins = {VERSION: PINS, PREVIOUS_VERSION: PREVIOUS_PINS}
    spec = pins[version][architecture]
    receipt = {
        "format": 1, "component": "github-cli", "version": version, "architecture": architecture,
        "archiveSha256": spec["archiveSha256"], "binarySha256": spec["binarySha256"],
        "licenseSha256": LICENSE_SHA256,
    }
    cache_generation = f"gh-{version}-linux-{architecture}-{spec['archiveSha256'][:12]}"
    path = CACHE / cache_generation
    with _directory(CACHE, 0o700), _directory(path, 0o755) as (pinned, _):
        if set(os.listdir(pinned)) != {"gh", "LICENSE", "receipt.json"}:
            raise _fail()
        if _read(pinned, "receipt.json", 4096, 0o444) != _encoded(receipt):
            raise _fail()
        license_body = _read(pinned, "LICENSE", LICENSE_BYTES, 0o444)
        if len(license_body) != LICENSE_BYTES or _digest(license_body) != LICENSE_SHA256:
            raise _fail()
        binary = _read(pinned, "gh", spec["binaryBytes"], 0o555)
        if (len(binary) != spec["binaryBytes"] or _digest(binary) != spec["binarySha256"]
                or binary[:7] != b"\x7fELF\x02\x01\x01"
                or int.from_bytes(binary[18:20], "little") != spec["elfMachine"]):
            raise _fail()
    return path / "gh", binary, receipt


def _validate_roots(body):
    if not 0 < len(body) <= ROOT_LIMIT:
        raise _fail()
    roots = [_json(line) for line in body.splitlines() if line.strip()]
    if not 1 <= len(roots) <= 4 or any(type(root) is not dict for root in roots):
        raise _fail()
    if not any(type(root.get("tlogs")) is list and root["tlogs"]
               and type(root.get("certificateAuthorities")) is list and root["certificateAuthorities"]
               for root in roots):
        raise _fail()


def _acquire_roots(binary):
    with TemporaryDirectory(prefix="tuf-", dir=STORE) as temporary:
        work = Path(temporary)
        # GitHub CLI reserves XDG_CACHE_HOME/gh for its TUF cache.
        executable_dir = work / "bin"
        executable_dir.mkdir(mode=0o700)
        gh = executable_dir / "gh"
        gh.write_bytes(binary)
        gh.chmod(0o500)
        command = [str(gh), "attestation", "trusted-root"]
        environment = {
            "PATH": os.defpath, "HOME": temporary, "TMPDIR": temporary, "GH_HOST": "github.com",
            "GH_CONFIG_DIR": temporary, "XDG_CONFIG_HOME": temporary, "XDG_CACHE_HOME": temporary,
            "XDG_DATA_HOME": temporary, "XDG_STATE_HOME": temporary, "GH_PROMPT_DISABLED": "1",
            "GH_NO_UPDATE_NOTIFIER": "1", "GH_NO_EXTENSION_UPDATE_NOTIFIER": "1",
        }
        with (work / "trusted-root.jsonl").open("w+b") as output:
            subprocess.run(command, cwd=work, env=environment, stdin=subprocess.DEVNULL, stdout=output,
                           stderr=subprocess.DEVNULL, timeout=60, check=True)
            output.seek(0)
            body = output.read(ROOT_LIMIT + 1)
    _validate_roots(body)
    return body


@contextmanager
def _store_directory(publishing):
    with _directory(STORE.parent, 0o700) as (parent, check_parent):
        if publishing:
            try:
                os.mkdir(STORE.name, 0o700, dir_fd=parent)
            except FileExistsError:
                pass
        with _directory(STORE, 0o700, parent_fd=parent) as (directory, check_directory):
            def check():
                check_parent()
                check_directory()

            check()
            if publishing:
                os.fsync(parent)
            yield directory, check


@contextmanager
def _store(*, publishing=False):
    with _store_directory(publishing) as (directory, check_directory):
        flags = FILE_FLAGS | (os.O_RDWR | os.O_CREAT if publishing else 0)
        descriptor = os.open(_LOCK, flags, 0o600, dir_fd=directory)
        try:
            before = os.fstat(descriptor)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != _ROOT_UID or before.st_nlink != 1
                    or before.st_size != 0 or stat.S_IMODE(before.st_mode) != 0o600):
                raise _fail()
            lock = fcntl.LOCK_EX if publishing else fcntl.LOCK_SH
            fcntl.flock(descriptor, lock | fcntl.LOCK_NB)

            def check():
                check_directory()
                if (_seal(os.fstat(descriptor)) != _seal(before)
                        or _seal(os.stat(_LOCK, dir_fd=directory, follow_symlinks=False)) != _seal(before)):
                    raise _fail()

            check()
            yield directory, check
            check()
        finally:
            os.close(descriptor)


def _record(receipt, roots):
    return _encoded({
        "schema": SCHEMA, "verifier": receipt, "rootsSha256": _digest(roots),
        "roots": base64.b64encode(roots).decode("ascii"),
    })


def _load(directory, generation, resolve_verifier):
    if type(generation) is not str or HASH.fullmatch(generation) is None:
        raise _fail()
    body = _read(directory, generation + ".json", RECORD_LIMIT, 0o400)
    if _digest(body) != generation:
        raise _fail()
    value = _json(body)
    roots = base64.b64decode(value["roots"], validate=True)
    _validate_roots(roots)
    executable, receipt = resolve_verifier(value["verifier"]["version"])
    if body != _record(receipt, roots):
        raise _fail()
    return RetainedTrust(generation, ApprovedVerifier(executable, receipt["binarySha256"], _digest(roots)), roots)


def _publish(directory, check, body):
    generation = _digest(body)
    name = generation + ".json"
    entries = set(os.listdir(directory)) - {_LOCK}
    existing = {item for item in entries if _RECORD.fullmatch(item)}
    if entries - existing - {_PENDING}:
        raise _fail()
    if name in existing:
        if _read(directory, name, RECORD_LIMIT, 0o400) != body:
            raise _fail()
        return generation
    if len(existing) >= GENERATION_LIMIT:
        raise _fail()
    if _PENDING in entries:
        # A complete unpublished write may be reused only for the same bytes.
        if _read(directory, _PENDING, RECORD_LIMIT, 0o400) != body:
            raise _fail()
    else:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        with os.fdopen(os.open(_PENDING, flags, 0o400, dir_fd=directory), "wb") as output:
            output.write(body)
            output.flush()
            os.fsync(output.fileno())
    check()
    os.rename(_PENDING, name, src_dir_fd=directory, dst_dir_fd=directory)
    os.fsync(directory)
    return generation


def provision_core_publisher_trust():
    """Acquire vendor TUF trust. No proof or caller input participates."""
    try:
        architecture = _platform()
        with _store(publishing=True) as (directory, check):
            executable, binary, receipt = _cache_verifier(architecture)
            roots = _acquire_roots(binary)
            if _cache_verifier(architecture) != (executable, binary, receipt):
                raise _fail()
            check()
            generation = _publish(directory, check, _record(receipt, roots))
            return _load(directory, generation, lambda _: (executable, receipt))
    except (AttributeError, KeyError, OSError, ValueError, TypeError, RecursionError, subprocess.SubprocessError):
        raise _fail() from None


def read_core_publisher_trust(generation):
    """Reopen a generation already bound by separate protected state, offline."""
    try:
        if type(generation) is not str or HASH.fullmatch(generation) is None:
            raise _fail()
        architecture = _platform()
        with _store() as (directory, _):
            def resolve_verifier(version):
                executable, _, receipt = _cache_verifier(architecture, version=version)
                return executable, receipt

            return _load(directory, generation, resolve_verifier)
    except (AttributeError, KeyError, OSError, ValueError, TypeError, RecursionError):
        raise _fail() from None
