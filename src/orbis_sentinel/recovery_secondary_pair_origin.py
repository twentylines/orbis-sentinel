"""Resolve the original approved mTLS pair for a committed certificate renewal."""

from contextlib import ExitStack, contextmanager
import os

from . import recovery_backend_tls as tls, recovery_secondary_admission as admission
from . import recovery_secondary_https_namespace as secondary, recovery_secondary_startup as startup
from .bootstrap_source import PrivateDirectory, PrivateFile, digest, encoded, fail, hash_value
from .recovery_secondary_material import pair_binding
from .recovery_secondary_promotion import DIRECTORY, NATIVE_EFFECT, SCHEMA, _link, _native_effect_record, _published_records
from .recovery_secondary_successor import _hold_approved_record
from .recovery_worker_provision import _subdirectory


def _binding(plan):
    return pair_binding(plan['operationId'], plan['packageSha256'], plan['localPredecessor'],
                        plan['tailscaleProfile'], plan['tailscaleBinding'])


@contextmanager
def hold_original_pair(current, generation, pair_sha256):
    """Bind an already authorized launch generation to its immutable initial admission."""
    if not hash_value(generation) or not hash_value(pair_sha256):
        fail()
    with (PrivateDirectory(tls.SECONDARY_LISTENER_ROOT) as listeners,
          _subdirectory(listeners, generation) as listener, PrivateFile(listener, tls.MANIFEST, 16384) as material,
          PrivateDirectory(admission.STORE) as store, _subdirectory(store, 'operations') as operations):
        record = tls._document(material.body)
        origin = record.get('binding')
        client = record.get('client')
        operation = origin.get('operationId') if type(origin) is dict else None
        if not hash_value(operation) or type(client) is not dict or digest(material.body) != pair_sha256:
            fail()
        with (_subdirectory(operations, operation) as directory,
              PrivateFile(directory, 'review.json', 16384) as review,
              PrivateFile(directory, 'approval.json', 4096) as approval,
              PrivateFile(directory, 'complete.json', 4096) as terminal):
            original = admission._canonical(review.body)
            initial = admission._check_receipt(operation, review.body, approval.body, terminal.body)
            comparable = ('packageSha256', 'localPredecessor', 'tailscaleProfile', 'tailscaleBinding', 'backendEndpoint')
            remote = ('nodeSha256', 'policySha256', 'nodeBindingSha256', 'backendBindingSha256', 'profileSha256')
            if (origin != _binding(original) or origin['pairId'] != generation or initial.remote_pair_sha256 != pair_sha256
                    or initial.client_leaf_sha256 != client.get('leafSha256')
                    or any(original[key] != current[key] for key in comparable)
                    or any(original['remoteObservation'][key] != current['remoteObservation'][key] for key in remote)):
                fail()

            def verify():
                if set(os.listdir(directory.fd)) != admission.PUBLIC_FILES:
                    fail()
                for item in (material, review, approval, terminal):
                    item.verify()

            verify()
            yield origin, verify
            verify()


@contextmanager
def hold_selected_pair(review_bytes, pair_sha256):
    """Keep legacy pairing or reopen the exact committed renewal while ordinary admission is held."""
    current = admission._canonical(review_bytes)
    operation = current['operationId']
    if not hash_value(operation) or not hash_value(pair_sha256):
        fail()
    state = secondary.namespace(secondary.NAME).state
    sidecar = state / 'launch-authorizations' / (operation + '.renewal-approved.json')
    if not os.path.lexists(sidecar):
        yield _binding(current), lambda: None
        if os.path.lexists(sidecar):
            fail()
        return

    with (_hold_approved_record(operation, None) as approved,
          startup._held_launch_files() as (selected, _, verify_launch),
          PrivateDirectory(state) as protected, _subdirectory(protected, DIRECTORY) as journal,
          PrivateDirectory(admission.STORE) as store, _subdirectory(store, 'operations') as operations,
          ExitStack() as pins):
        renewal, selection, ordinary, _, _, declaration, verify_approved = approved
        if selected != selection or ordinary != review_bytes:
            fail()
        published, transport, verify_published = _published_records(pins, operations, renewal.successor)
        folder = pins.enter_context(_subdirectory(journal, renewal.predecessor_slot))
        names = {'intent.json', 'ready.json', 'promote-selector.json', 'result.json'}
        effect = _native_effect_record(folder, renewal)
        if effect is not None:
            names.add(NATIVE_EFFECT)
        files = {name: pins.enter_context(PrivateFile(folder, name, 8192)) for name in names}
        active = _link(store, 'active')
        previous = admission._canonical(files['intent.json'].body).get('previous')
        base = {'schema': SCHEMA, 'reviewSha256': digest(renewal.body())}
        if (published != current or pair_sha256 != transport.remote_pair_sha256
                or active is None or active[0] != operation or type(previous) is not list or len(previous) != 4
                or previous[0] != renewal.previous.operation or previous[1] != active[1] or previous[3] != active[3]
                or type(previous[2]) is not int or previous[2] <= 0 or previous[2] == active[2]
                or files['intent.json'].body != encoded({**base, 'previous': previous})
                or files['ready.json'].body != encoded(base)
                or files['promote-selector.json'].body != encoded({**base, 'link': active})
                or effect is not None and files[NATIVE_EFFECT].body != encoded(effect)
                or files['result.json'].body != encoded({**base, 'phase': 'committed', 'active': active})):
            fail()

        def verify():
            if _link(store, 'active') != active or set(os.listdir(folder.fd)) != names:
                fail()
            verify_launch()
            verify_approved()
            verify_published()
            for item in files.values():
                item.verify()

        with hold_original_pair(current, declaration['backendGeneration'], pair_sha256) as (owner, verify_pair):
            def check():
                verify()
                verify_pair()

            check()
            yield owner, check
            check()
