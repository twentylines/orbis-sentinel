"""Apply only the four reviewed native certificate-selection replacements."""

from contextlib import closing
import os
from pathlib import Path

from . import host_source_publication as publisher, recovery_https_install as retained
from . import recovery_secondary_admission as admission, recovery_secondary_install as native
from . import recovery_secondary_startup as startup
from .bootstrap_source import PrivateDirectory, PrivateFile, digest, encoded, fail
from .recovery_secondary_https_namespace import NAME, namespace
from .recovery_secondary_pair_origin import hold_original_pair
from .recovery_secondary_promotion import NATIVE_EFFECT, SCHEMA, _native_effect_record
from .recovery_worker_provision import _subdirectory


def remove_reviewed_stage(path, mode, expected, permit):
    with closing(publisher._Pins()) as pins:
        if retained._read_fixed(pins, path, mode) != expected:
            fail()
        directory = pins.directory(path.parent)
        permit()
        pins.verify()
        os.unlink(path.name, dir_fd=directory)
        os.fsync(directory)


class NativeActuator:
    """Switch the reviewed files using only the current exclusive promotion owner."""

    def __init__(self, folder, review, package, approved, previous_review, transport, verify, inspect_scope,
                 healthy_incumbent, *, system=None):
        publisher._root()
        self.folder, self.review, self.verify = folder, review, verify
        self.system = native.SecondaryNativeSystem() if system is None else system
        self.healthy_incumbent = healthy_incumbent
        self.ns = namespace(NAME)
        self.service = retained.UNIT_ROOT / self.ns.service
        self.layout = self.ns.state / 'native-install'
        self.launches = self.ns.state / 'launch-authorizations'
        self.selector = self.launches / startup.SELECTION_FILE
        effect = _native_effect_record(folder, review)
        if effect is None:
            with startup._held_launch_files() as (previous_selection, _, check):
                if previous_selection['operationId'] != review.previous.operation:
                    fail()
                check()
        else:
            previous_selection = effect['previousSelection']
        self.marker = {'schema': SCHEMA, 'reviewSha256': digest(review.body()),
                       'previousSelection': previous_selection}
        _, successor_selection, successor_review, successor_approval, _, _ = approved

        with (PrivateDirectory(self.ns.state) as state, _subdirectory(state, self.launches.name) as launches,
              PrivateFile(launches, review.previous.operation + '.json', 4096) as before_launch,
              PrivateFile(launches, review.successor.operation + '.json', 4096) as after_launch,
              PrivateDirectory(admission.STORE) as store, _subdirectory(store, 'operations') as operations,
              _subdirectory(operations, review.previous.operation) as previous,
              PrivateFile(previous, 'approval.json', 4096) as before_approval):
            generation = admission._canonical(before_launch.body)['backendGeneration']
            with hold_original_pair(previous_review, generation, transport.remote_pair_sha256) as (origin, check_origin):
                before = self._compile(package, review.previous, previous_selection, encoded(previous_review),
                                       before_approval.body, before_launch.body, inspect_scope, origin['pairId'])
                after = self._compile(package, review.successor, successor_selection, successor_review,
                                      successor_approval, after_launch.body, inspect_scope, origin['pairId'])
                check_origin()
        old_plan, old_boot, self.previous = before
        new_plan, new_boot, self.successor = after
        stable = set(old_plan['files']) - {str(self.service)}
        if (old_boot != new_boot or old_plan['units'] != new_plan['units']
                or set(old_plan['files']) != set(new_plan['files'])
                or any(old_plan['files'][path] != new_plan['files'][path] for path in stable)
                or any(self.previous[path] == self.successor[path] for path in self.previous)):
            fail()
        self.plan = old_plan
        self.fixed = {Path(path): (0o644, old_plan['files'][path]['body'].encode('ascii')) for path in stable}
        self.fixed[retained.UNIT_ROOT / native.BOOT] = (0o644, old_boot)
        self.modes = {path: 0o644 if path == self.service else 0o600 for path in self.previous}

    def _compile(self, package, deployment, selection, review_bytes, approval_bytes, raw_launch, inspect_scope, generation):
        if (selection.get('operationId') != deployment.operation or selection.get('packageBinding') != package['binding']
                or selection.get('launchSha256') != deployment.launch_sha256):
            fail()
        approval, _ = admission._approval_parts(deployment.operation, review_bytes, approval_bytes,
                                                selection.get('approvalSha256'))
        launch, parsed = startup._launch_record(raw_launch, selection, approval, retained_backend_generation=generation)
        scope = startup.reviewed_host_scope(package, parsed, inspect_scope)
        plan = native._native_plan(package, selection, launch, parsed, host_scope=scope)
        if digest(encoded(plan)) != deployment.native_sha256:
            fail()
        boot, boot_record = native._boot_plan(package, selection, host_scope=scope)
        return plan, boot, {
            self.service: plan['files'][str(self.service)]['body'].encode('ascii'),
            self.layout / native.INTENT: encoded({'schema': native.SCHEMA, 'operationId': deployment.operation,
                                                   'planSha256': deployment.native_sha256}),
            self.layout / native.BOOT_INTENT: boot_record,
            self.selector: encoded(selection),
        }

    @staticmethod
    def _stage(path):
        return path.with_name('.' + path.name + '.renewal-stage')

    def _snapshot(self):
        self.verify()
        marked = _native_effect_record(self.folder, self.review)
        if marked not in (None, self.marker):
            fail()
        self.system.locate_units(self.plan)
        boot = retained.UNIT_ROOT / native.BOOT
        self.system.locate_units({'units': [native.BOOT], 'files': {str(boot): None}})
        with closing(publisher._Pins()) as pins:
            for path, (mode, body) in self.fixed.items():
                if retained._read_fixed(pins, path, mode) != body:
                    fail()
            native._check_boot_dependency(pins, boot)
            native._check_boot_service(self.system, boot)
            current = {}
            staged = {}
            for path, mode in self.modes.items():
                current[path] = retained._read_fixed(pins, path, mode)
                temporary = self._stage(path)
                pending = temporary.with_name('.' + temporary.name + '.pending')
                ready = retained._read_fixed(pins, temporary, mode, optional=True)
                incomplete = retained._read_fixed(pins, pending, mode, optional=True)
                if ready is not None and incomplete is not None:
                    fail()
                staged[path] = None if ready is None and incomplete is None else (
                    (temporary, ready) if ready is not None else (pending, incomplete))
                allowed = (self.previous[path], self.successor[path])
                if current[path] not in allowed or staged[path] is not None and staged[path][1] not in allowed:
                    fail()
            if marked is None and (current != self.previous or any(staged.values())):
                fail()
            pins.verify()
        return current, staged

    def _service_state(self):
        observed = self.system.state(self.ns.service)
        if (observed['LoadState'] != 'loaded' or observed['FragmentPath'] != str(self.service)
                or observed['DropInPaths'] or observed['ActiveState'] not in ('active', 'inactive', 'failed')):
            fail()
        return observed

    def observe(self):
        current, _ = self._snapshot()
        # A recognized interrupted write still carries its prior logical authority.
        # The transaction calls pending() and reconciles it before a proof or terminal.
        return self.review.previous if current[self.selector] == self.previous[self.selector] else self.review.successor

    def pending(self):
        current, staged = self._snapshot()
        return (current not in (self.previous, self.successor) or any(staged.values())
                or self._service_state()['NeedDaemonReload'] != 'no')

    def healthy(self, target, permit):
        if target != self.review.previous or self.pending() or self.observe() != target:
            fail()
        permit()
        healthy = self.healthy_incumbent(target)
        permit()
        return healthy

    def switch(self, old, target, permit):
        if self.observe() != old or target not in (self.review.previous, self.review.successor):
            fail()
        permit()
        retained._exact_component(self.folder, NATIVE_EFFECT, encoded(self.marker))
        state = self._service_state()
        if state['ActiveState'] != 'inactive':
            permit()
            self.system.stop(self.ns.service)
            if self._service_state()['ActiveState'] != 'inactive':
                fail()

        wanted = self.previous if target == self.review.previous else self.successor
        # The launch pointer identifies the complete side. It is replaced last.
        for path, wanted_bytes in wanted.items():
            current, staged = self._snapshot()
            temporary = self._stage(path)
            mode = self.modes[path]
            prepared = staged[path]
            if prepared is not None and (current[path] == wanted_bytes or prepared[1] != wanted_bytes):
                remove_reviewed_stage(prepared[0], mode, prepared[1], permit)
            if current[path] != wanted_bytes:
                permit()
                retained._new_file(temporary, wanted_bytes, mode)
                retained._replace_layout_file(temporary, path, mode, wanted_bytes, current[path], permit)
        permit()
        self.system.reload()
        if self.observe() != target or self.pending():
            fail()
