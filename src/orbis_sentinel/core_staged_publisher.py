"""Verify exact staged Core publisher proof with independently approved verifier inputs."""

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from tempfile import TemporaryDirectory

REPOSITORY = "twentylines/orbis"
REPOSITORY_URL = f"https://github.com/{REPOSITORY}"
WORKFLOW = f"{REPOSITORY}/.github/workflows/release.yml"
BRANCH = "refs/heads/main"
ISSUER = "https://token.actions.githubusercontent.com"
PREDICATE = "https://slsa.dev/provenance/v1"
MANIFEST = "qualified-release-manifest.json"
ASSET_LIMITS = {
    MANIFEST: 16 * 1024,
    "install-orbis.py": 1024 * 1024,
    "orbis-installer-manifest.json": 64 * 1024,
    "orbis-installer.tar.gz": 64 * 1024 * 1024,
}
HEX = re.compile(r"[a-f0-9]{64}")
COMMIT = re.compile(r"[a-f0-9]{40}")
ID = re.compile(r"[1-9][0-9]{0,17}")
TAG = re.compile(r"v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}(?:-(?:beta|rc)\.(?:0|[1-9][0-9]*))?")


@dataclass(frozen=True)
class ApprovedBuild:
    """Target identity from the independently reviewed operation."""

    tag: str
    commit: str
    image_digest: str
    run: str
    attempt: str


@dataclass(frozen=True)
class ApprovedVerifier:
    """SHA-256 pins supplied by the trusted bootstrap, outside the proof payload."""

    executable: Path
    executable_sha256: str
    trusted_roots_sha256: str


def _refused():
    return ValueError("The staged Core publisher proof could not be verified.")


def _matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _json(body):
    def unique(entries):
        result = {}
        for key, value in entries:
            if key in result:
                raise _refused()
            result[key] = value
        return result

    def reject_constant(_):
        raise _refused()

    return json.loads(body.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject_constant)


def _verified_executable(approved):
    path = approved.executable
    if not path.is_absolute():
        raise _refused()
    maximum = 128 * 1024 * 1024
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(path, flags), "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= maximum:
            raise _refused()
        body = source.read(info.st_size + 1)
    if len(body) != info.st_size or sha256(body).hexdigest() != approved.executable_sha256:
        raise _refused()
    return body


def _run_verifier(parent, executable, roots, bundles, manifest, commit):
    if not parent.is_absolute() or parent.resolve(strict=True) != parent:
        raise _refused()
    owner = os.geteuid()
    info = parent.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or stat.S_IMODE(info.st_mode) != 0o700:
        raise _refused()
    for ancestor in parent.parents:
        info = ancestor.stat()
        if info.st_uid not in (0, owner) or info.st_mode & 0o022:
            raise _refused()
    with TemporaryDirectory(prefix="core-attestation-", dir=parent) as temporary:
        work = Path(temporary)
        gh = work / "gh"
        gh.write_bytes(executable)
        gh.chmod(0o500)
        for name, body in (("trusted-root.jsonl", roots), ("attestations.jsonl", bundles), (MANIFEST, manifest)):
            (work / name).write_bytes(body)
        command = [
            str(gh), "attestation", "verify", MANIFEST,
            "--bundle", "attestations.jsonl", "--custom-trusted-root", "trusted-root.jsonl",
            "--repo", REPOSITORY, "--signer-workflow", WORKFLOW,
            "--source-digest", commit, "--signer-digest", commit, "--source-ref", BRANCH,
            "--cert-oidc-issuer", ISSUER, "--predicate-type", PREDICATE,
            "--deny-self-hosted-runners", "--format", "json",
        ]
        environment = {
            "PATH": os.defpath, "HOME": temporary, "TMPDIR": temporary, "GH_CONFIG_DIR": temporary,
            "XDG_CONFIG_HOME": temporary, "XDG_CACHE_HOME": temporary, "GH_HOST": "github.com",
            "GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1", "GH_NO_EXTENSION_UPDATE_NOTIFIER": "1",
        }
        with (work / "verified.json").open("w+b") as output:
            subprocess.run(command, cwd=work, env=environment, stdin=subprocess.DEVNULL,
                           stdout=output, stderr=subprocess.DEVNULL, timeout=60, check=True)
            output.seek(0)
            body = output.read(2 * 1024 * 1024 + 1)
        if not 0 < len(body) <= 2 * 1024 * 1024:
            raise _refused()
        return _json(body)


def _verify_claims(record, build, expected):
    verification = record["verificationResult"]
    certificate = verification["signature"]["certificate"]
    workflow = f"https://github.com/{WORKFLOW}@{BRANCH}"
    required = {
        "issuer": ISSUER, "sourceRepositoryURI": REPOSITORY_URL,
        "sourceRepositoryIdentifier": "1419897175", "sourceRepositoryOwnerIdentifier": "46835486",
        "sourceRepositoryDigest": build.commit, "sourceRepositoryRef": BRANCH,
        "buildSignerURI": workflow, "buildSignerDigest": build.commit,
        "buildConfigURI": workflow, "buildConfigDigest": build.commit,
        "buildTrigger": "workflow_dispatch", "runnerEnvironment": "github-hosted",
        "runInvocationURI": f"{REPOSITORY_URL}/actions/runs/{build.run}/attempts/{build.attempt}",
    }
    if any(certificate.get(key) != value for key, value in required.items()):
        raise _refused()
    statement = verification["statement"]
    if statement["_type"] != "https://in-toto.io/Statement/v1" or statement["predicateType"] != PREDICATE:
        raise _refused()
    signed = statement["subject"]
    if type(signed) is not list or len(signed) != len(expected):
        raise _refused()
    if any(type(item) is not dict or item.keys() != {"name", "digest"} for item in signed):
        raise _refused()
    if {item["name"]: item["digest"] for item in signed} != expected:
        raise _refused()
    now = datetime.now(timezone.utc)
    timestamps = [
        datetime.fromisoformat(item["timestamp"].replace("Z", "+00:00"))
        for item in verification["verifiedTimestamps"] if item.get("type") == "Tlog"
    ]
    if not any(timestamp.tzinfo is not None and (now - timestamp).total_seconds() >= -120
               for timestamp in timestamps):
        raise _refused()


def verify_core_staged_publisher(*, build, trust, assets, bundles, trusted_roots, private_work):
    """Verify staged assets from raw bytes. Trust pins must come from an independent bootstrap.

    The caller must supply the external review binding and select the private work directory.
    The returned subject digest map conveys no enrollment or installed-source authority.
    """
    try:
        if (type(build) is not ApprovedBuild or type(trust) is not ApprovedVerifier
                or not _matches(TAG, build.tag) or not _matches(COMMIT, build.commit)
                or not _matches(ID, build.run) or not _matches(ID, build.attempt)
                or type(build.image_digest) is not str or not build.image_digest.startswith("sha256:")
                or not _matches(HEX, build.image_digest.removeprefix("sha256:"))
                or not _matches(HEX, trust.executable_sha256) or not _matches(HEX, trust.trusted_roots_sha256)):
            raise _refused()
        if type(assets) is not dict:
            raise _refused()
        assets = assets.copy()
        if (assets.keys() != ASSET_LIMITS.keys()
                or any(type(assets[name]) is not bytes or not 0 < len(assets[name]) <= limit
                       for name, limit in ASSET_LIMITS.items())
                or type(bundles) is not bytes or not 0 < len(bundles) <= 4 * 1024 * 1024
                or type(trusted_roots) is not bytes or not 0 < len(trusted_roots) <= 1024 * 1024
                or sha256(trusted_roots).hexdigest() != trust.trusted_roots_sha256):
            raise _refused()
        subjects = {name: {"sha256": sha256(assets[name]).hexdigest()} for name in ASSET_LIMITS}
        manifest_body = assets[MANIFEST]
        manifest = _json(manifest_body)
        required = {
            "schema": "orbis.release.v1", "installationProtocol": "orbis.installation-state.v1",
            "image": f"ghcr.io/{REPOSITORY}", "tag": build.tag, "commit": build.commit,
            "digest": build.image_digest,
        }
        if any(manifest.get(key) != value for key, value in required.items()):
            raise _refused()
        verifier = _verified_executable(trust)
        results = _run_verifier(private_work, verifier, trusted_roots, bundles, manifest_body, build.commit)
        if type(results) is not list or not 1 <= len(results) <= 10:
            raise _refused()
        for record in results:
            try:
                _verify_claims(record, build, subjects)
            except (AttributeError, KeyError, TypeError, ValueError, OverflowError):
                continue
            return {name: f"sha256:{value['sha256']}" for name, value in subjects.items()}
    except (AttributeError, KeyError, OSError, TypeError, ValueError, OverflowError, RecursionError,
            subprocess.SubprocessError):
        raise _refused() from None
    raise _refused()
