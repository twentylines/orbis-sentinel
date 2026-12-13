"""Root-owned lifetime of the dedicated recovery health authority socket."""

from contextlib import ExitStack, contextmanager
import errno
import os
from pathlib import Path
import socket
import stat
import sys

from .writer_journal import directory_entries
from . import recovery_secondary_health_entry as entry
from .bootstrap_source import fail, mount_id, seal
from .recovery_secondary_pre_cas_broker import _process_matches
from .recovery_secondary_tls_health import HEALTH_PORT
from .recovery_secondary_https_activation import SecondaryHttpsProcessIdentity


_DYNAMIC_MIN = 61184
_DYNAMIC_MAX = 65519


def _no_acl(node, attribute):
    try:
        os.getxattr(node, attribute)
    except OSError as error:
        if error.errno == errno.ENODATA:
            return
        raise
    fail()


@contextmanager
def hold_health_listener():
    """Create an exclusive staging socket. Publish it only to a witnessed DynamicUser.

    The caller owns the admission transaction and the separately verified native
    process context. It must hold those facts throughout the two TLS phases.
    This function never starts or stops a service or changes admission state.
    """
    if (sys.platform != 'linux' or os.getuid() != 0 or os.geteuid() != 0
            or os.getgid() != 0 or os.getegid() != 0):
        fail()
    endpoint = Path(entry.AUTHORITY_SOCKET)
    parent = Path(entry.AUTHORITY_DIRECTORY)
    root_path = Path(entry.AUTHORITY_ROOT)
    if endpoint != parent / entry.AUTHORITY_NAME or parent.parent != root_path:
        fail()

    with ExitStack() as held:
        runtime = os.open(root_path.parent, entry._DIR_OPEN)
        held.callback(os.close, runtime)
        base = os.fstat(runtime)
        if base.st_uid != 0 or base.st_gid != 0 or base.st_mode & 0o022:
            fail()
        try:
            os.stat(root_path.name, dir_fd=runtime, follow_symlinks=False)
            created_root = None
        except FileNotFoundError:
            os.mkdir(root_path.name, mode=0o700, dir_fd=runtime)
            created_root = os.stat(root_path.name, dir_fd=runtime, follow_symlinks=False)
        run = os.open(root_path.name, entry._DIR_OPEN, dir_fd=runtime)
        held.callback(os.close, run)
        root = os.fstat(run)
        if (not stat.S_ISDIR(root.st_mode) or root.st_uid != 0 or root.st_gid != 0
                or not os.path.samestat(root, root_path.lstat())):
            fail()
        _no_acl(run, entry._ACL_XATTR)
        _no_acl(run, 'system.posix_acl_default')
        if created_root is not None:
            if not os.path.samestat(root, created_root) or stat.S_IMODE(root.st_mode) != 0o700:
                fail()
            os.fchmod(run, 0o755)
        if stat.S_IMODE(os.fstat(run).st_mode) != 0o755:
            fail()
        os.mkdir(parent.name, mode=0o700, dir_fd=run)
        created = os.stat(parent.name, dir_fd=run, follow_symlinks=False)
        try:
            directory = os.open(parent.name, entry._DIR_OPEN, dir_fd=run)
        except OSError:
            if os.path.samestat(created, os.stat(parent.name, dir_fd=run, follow_symlinks=False)):
                os.rmdir(parent.name, dir_fd=run)
            raise
        held.callback(os.close, directory)
        original = os.fstat(directory)
        if not os.path.samestat(created, original):
            fail()
        node = None

        def check_directory():
            current = os.fstat(directory)
            named = os.stat(parent.name, dir_fd=run, follow_symlinks=False)
            if (not os.path.samestat(root, root_path.lstat()) or not os.path.samestat(current, original)
                    or not os.path.samestat(current, named)
                    or current.st_uid != 0 or current.st_gid != 0 or not stat.S_ISDIR(current.st_mode)):
                fail()
            return current

        def check_node():
            check_directory()
            current = os.stat(entry.AUTHORITY_NAME, dir_fd=directory, follow_symlinks=False)
            if (node is None or not os.path.samestat(current, node) or not stat.S_ISSOCK(current.st_mode)
                    or current.st_uid != 0 or current.st_gid != 0 or current.st_nlink != 1):
                fail()
            return current

        def retire():
            check_directory()
            names = directory_entries(directory)
            if names == [entry.AUTHORITY_NAME]:
                check_node()
                os.unlink(entry.AUTHORITY_NAME, dir_fd=directory)
            elif names:
                fail()
            os.rmdir(parent.name, dir_fd=run)

        # Close the listener before retiring its owned pathname.
        held.callback(retire)
        if stat.S_IMODE(check_directory().st_mode) != 0o700:
            fail()
        _no_acl(directory, entry._ACL_XATTR)
        _no_acl(directory, 'system.posix_acl_default')
        listener = held.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC))
        listener.bind(str(endpoint))
        node = endpoint.lstat()
        check_node()
        os.chmod(entry.AUTHORITY_NAME, 0o600, dir_fd=directory)
        _no_acl(endpoint, entry._ACL_XATTR)
        listener.listen(1)
        listener_stamp = os.fstat(listener.fileno())
        published = False

        def publish(identity, verify_process):
            """Authorize access only after Root observed the exact dedicated service."""
            nonlocal published
            if (published or type(identity) is not SecondaryHttpsProcessIdentity or not callable(verify_process)
                    or type(identity.gid) is not int or not _DYNAMIC_MIN <= identity.gid <= _DYNAMIC_MAX
                    or identity.uid != identity.gid):
                fail()
            _process_matches(identity, identity, HEALTH_PORT)
            if (verify_process(identity) is not True or stat.S_IMODE(check_directory().st_mode) != 0o700
                    or stat.S_IMODE(check_node().st_mode) != 0o600):
                fail()
            gid = identity.gid
            # Publish the directory ACL last so no peer can see an incomplete endpoint.
            os.setxattr(endpoint, entry._ACL_XATTR, entry._gid_acl(gid, 0o6, 0o6), os.XATTR_CREATE,
                        follow_symlinks=False)
            os.setxattr(directory, entry._ACL_XATTR, entry._gid_acl(gid, 0o7, 0o5), os.XATTR_CREATE)
            def observe():
                folder = check_directory()
                socket_node = check_node()
                entry._root_node(folder, stat.S_IFDIR, 0o750, os.getxattr(directory, entry._ACL_XATTR), gid, 0o7, 0o5)
                acl = os.getxattr(endpoint, entry._ACL_XATTR, follow_symlinks=False)
                entry._root_node(socket_node, stat.S_IFSOCK, 0o660, acl, gid, 0o6, 0o6)
                if (directory_entries(directory) != [entry.AUTHORITY_NAME] or seal(check_directory()) != seal(folder)
                        or seal(check_node()) != seal(socket_node)):
                    fail()
                return seal(folder), seal(socket_node), mount_id(directory)

            # The transaction owner retains the writable mount. The child independently checks its read-only bind.
            checkpoint = observe()
            published = True

            def verify():
                if (verify_process(identity) is not True or observe() != checkpoint
                        or not os.path.samestat(listener_stamp, os.fstat(listener.fileno()))
                        or listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1
                        or listener.getsockname() != str(endpoint)):
                    fail()
                return True

            verify()
            return verify

        yield listener, publish
