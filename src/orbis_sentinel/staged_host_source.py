"""Root-reviewed Host source proof for privately staged Core release artifacts."""

from contextlib import closing
import fcntl
import json
from pathlib import Path
import sys

from . import core_trust_bootstrap as trust
from . import host_source_publication as canonical
from .core_staged_publisher import ApprovedBuild, ID, MANIFEST, verify_core_staged_publisher

PLAN = 'orbis.host-source-staged-plan.v1'
APPROVAL = 'orbis.host-source-staged-approval.v1'
INTENT = 'orbis.host-source-staged-intent.v1'
RECEIPT = 'orbis.host-source-staged-receipt.v1'
COMPLETE = 'orbis.host-source-staged-complete.v1'
POLICY = 'orbis.attested-staged-installer.v1'
BUNDLE = 'staged-attestations.jsonl'
BUNDLE_LIMIT = 4 * 1024 * 1024
RUNTIME_FILES = {f'src/orbis_sentinel/{name}.py'
                 for name in ('staged_host_source', 'core_trust_bootstrap', 'core_staged_publisher')}
ASSETS = {'core': MANIFEST, 'launcher': 'install-orbis.py', 'manifest': 'orbis-installer-manifest.json',
          'archive': 'orbis-installer.tar.gz'}


def _project(plan):
    return {**{key: plan[key] for key in plan if key != 'staged'}, 'schema': canonical.PLAN_CUSTODY}


def _record(body):
    return {'bytes': len(body), 'sha256': canonical.sha(body)}


def check_plan(plan, operation):
    if type(plan) is not dict or plan.get('schema') != PLAN or 'staged' not in plan:
        canonical.fail()
    canonical._check_plan(_project(plan), operation)
    if plan['mode'] != 'release' or canonical._core_asset(plan['core']['runtipiCompatibility']) != MANIFEST:
        canonical.fail()
    staged = plan['staged']
    canonical._exact(staged, ('run', 'attempt', 'trustGeneration', 'attestations', 'assets'))
    if not all(canonical._matches(staged[key], ID) for key in ('run', 'attempt')):
        canonical.fail()
    canonical._hash(staged['trustGeneration'])
    canonical._exact(staged['assets'], ASSETS)
    for name, limit in {**canonical._PROOF_LIMITS, 'attestations': BUNDLE_LIMIT}.items():
        record = staged['attestations'] if name == 'attestations' else staged['assets'][name]
        canonical._exact(record, ('bytes', 'sha256'))
        canonical._hash(record['sha256'])
        if type(record['bytes']) is not int or not 0 < record['bytes'] <= limit:
            canonical.fail()


def _verify(pins, plan, proofs, bundle, retained):
    staged = plan['staged']
    if (staged['assets'] != {name: _record(body) for name, body in proofs.items()}
            or staged['attestations'] != _record(bundle) or staged['trustGeneration'] != retained.generation):
        canonical.fail()
    trust_body = pins.file(trust.STORE / (retained.generation + '.json'), trust.RECORD_LIMIT, 0o400)
    if canonical.sha(trust_body) != retained.generation:
        canonical.fail()
    core = plan['core']
    build = ApprovedBuild(core['tag'], core['commit'], core['digest'], staged['run'], staged['attempt'])
    verified = verify_core_staged_publisher(
        build=build, trust=retained.verifier, assets={ASSETS[key]: body for key, body in proofs.items()},
        bundles=bundle, trusted_roots=retained.trusted_roots, private_work=trust.STORE,
    )
    if verified != {ASSETS[key]: 'sha256:' + item['sha256'] for key, item in staged['assets'].items()}:
        canonical.fail()
    pins.verify()


def _require_producer(producer):
    installation = producer.get('installation')
    if type(installation) is not dict or type(installation.get('files')) is not dict or not RUNTIME_FILES <= installation['files'].keys():
        canonical.fail()


def review_copy(operation, selection, copy_sha256, bundle_path, run, attempt):
    canonical._root()
    if not all(canonical._matches(value, ID) for value in (run, attempt)):
        canonical.fail()
    with closing(canonical._Pins()) as pins:
        canonical._activation_lock(pins)
        _require_producer(canonical._producer(pins))
        base, bodies, _ = canonical._selected_copy(pins, operation, selection, copy_sha256)
        if base['mode'] != 'release' or canonical._core_asset(base['core']['runtipiCompatibility']) != MANIFEST:
            canonical.fail()
        proofs = {key: pins.file(selection / name, canonical._PROOF_LIMITS[key], 0o600)
                  for key, name in canonical._SELECTION_PROOFS.items()}
        bundle = pins.file(bundle_path, BUNDLE_LIMIT, 0o600)
        if not bundle or any(not value for value in proofs.values()):
            canonical.fail()
        fd, directory = canonical._review_operation(pins, operation)
        if canonical._exists(fd, 'plan.json'):
            prior = canonical._json(pins.file(directory / 'plan.json', 32768, 0o600))
            check_plan(prior, operation)
            retained = trust.read_core_publisher_trust(prior['staged']['trustGeneration'])
        else:
            if any(canonical._exists(fd, name) for name in ('approval.json', 'intent.json', 'complete.json', 'receipt.json')):
                canonical.fail()
            retained = trust.provision_core_publisher_trust()
        staged = {'run': run, 'attempt': attempt, 'trustGeneration': retained.generation,
                  'attestations': _record(bundle), 'assets': {key: _record(body) for key, body in proofs.items()}}
        plan = {**base, 'schema': PLAN, 'staged': staged}
        check_plan(plan, operation)
        _verify(pins, plan, proofs, bundle, retained)
        payload = {**bodies, BUNDLE: bundle, **{f'proof-{key}.bin': body for key, body in proofs.items()}}
        return canonical._commit_review(pins, fd, directory, plan, payload)


def _authenticated_copy(pins, directory, plan):
    staged = plan['staged']
    proofs = {name: pins.file(directory / f'proof-{name}.bin', record['bytes'], 0o600)
              for name, record in staged['assets'].items()}
    bundle = pins.file(directory / BUNDLE, staged['attestations']['bytes'], 0o600)
    manifest, files = canonical._check_proofs(plan, proofs)
    copied = canonical._installed_copy(pins, plan)
    canonical._check_copy(copied, files)
    canonical._retained_custody(pins, directory, plan, copied, proofs, files)
    retained = trust.read_core_publisher_trust(staged['trustGeneration'])
    _verify(pins, plan, proofs, bundle, retained)
    return manifest, copied


def _intent(plan, plan_sha, approval_sha, producer, copied):
    return {**canonical._intent(plan['operationId'], plan_sha, approval_sha, producer, copied),
            'schema': INTENT, 'policy': POLICY}


def _receipt(intent, plan, copied, manifest):
    staged = plan['staged']
    receipt = canonical._receipt(intent, _project(plan), copied, manifest, staged['assets'])
    return {**receipt, 'schema': RECEIPT, 'staged': staged}


def _completion(intent, receipt_sha):
    return {**canonical._completion(intent, receipt_sha), 'schema': COMPLETE}


def publish(pins, directory, plan, plan_sha, approval_sha, producer):
    _require_producer(producer)
    manifest, copied = _authenticated_copy(pins, directory, plan)
    intent = _intent(plan, plan_sha, approval_sha, producer, copied)
    receipt = _receipt(intent, plan, copied, manifest)
    body = canonical.encoded(receipt)
    result = canonical.sha(body)
    canonical._write_exact(pins, directory, 'intent.json', canonical.encoded(intent))
    canonical._write_exact(pins, directory, 'receipt.json', body)
    canonical._write_exact(pins, directory, 'complete.json', canonical.encoded(_completion(intent, result)))
    pins.verify()
    return canonical.PublishedSourceEvidence(canonical._KEY, pins, receipt, result)


def read(pins, directory, plan, plan_sha, approval_sha):
    body = pins.file(directory / 'receipt.json', canonical.MAX_FILE, 0o600)
    receipt = canonical._json(body)
    if type(receipt) is not dict or receipt.get('schema') != RECEIPT or 'producer' not in receipt:
        canonical.fail()
    canonical._exact(receipt['producer'], ('activationId', 'installation', 'activationSha256', 'admissionSha256'))
    _require_producer(canonical._producer(pins, recorded=receipt['producer']))
    manifest, copied = _authenticated_copy(pins, directory, plan)
    intent = _intent(plan, plan_sha, approval_sha, receipt['producer'], copied)
    result = canonical.sha(body)
    if (body != canonical.encoded(_receipt(intent, plan, copied, manifest))
            or pins.file(directory / 'intent.json', canonical.MAX_FILE, 0o600) != canonical.encoded(intent)
            or pins.file(directory / 'complete.json', 4096, 0o600) != canonical.encoded(_completion(intent, result))):
        canonical.fail()
    pins.verify()
    return canonical.PublishedSourceEvidence(canonical._KEY, pins, receipt, result)


def review(operation, selection, copy_sha256, bundle, run, attempt):
    try:
        print(json.dumps(review_copy(operation, Path(selection), copy_sha256, Path(bundle), run, attempt)))
        return 0
    except (OSError, ValueError, RuntimeError, EOFError):
        print('Host source review plan did not complete; retain its private operation.', file=sys.stderr)
        return 1
