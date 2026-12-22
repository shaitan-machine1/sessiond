#!/usr/bin/env python3
"""Kernel and PAM integration; host PAM, runtime and containment are not test inputs."""
import os
from pathlib import Path
import select
import signal
import socket
import subprocess as sp
import sys
import time

from cgroup_fixture import TEST_ROOT, test_root

MOUNT = Path('/sys/fs/cgroup')
RUN = Path('/run')


def call(*args, **kwargs):
    return sp.run(args, check=True, timeout=10, **kwargs)


def line(proc):
    assert select.select([proc.stdout], [], [], 10)[0], proc.args
    result = proc.stdout.readline().strip()
    assert result, (proc.args, proc.poll())
    return result


def wait_for(test, detail):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        if test():
            return
        time.sleep(.05)
    raise AssertionError(detail)


def enter(work, user, uid, gid):
    with test_root() as root:
        namespace = os.readlink('/proc/self/ns/cgroup')
        inode = root.stat().st_ino

        def place_child():
            (root / 'cgroup.procs').write_text(str(os.getpid()))

        sp.run(['unshare', '--cgroup', '--mount', '--propagation', 'private',
                sys.executable, '-B', __file__, '--inner', work, user, uid, gid, namespace, str(inode)],
               preexec_fn=place_child, check=True, timeout=150)


def inner(work, user, uid, gid, outer_ns, inode):
    work = Path(work)
    assert os.geteuid() == 0 and os.readlink('/proc/self/ns/cgroup') != outer_ns
    assert Path('/proc/self/cgroup').read_text() == '0::/\n'
    assert sp.check_output(['findmnt', '-n', '-o', 'PROPAGATION', '/'], text=True).strip() == 'private'
    call('mount', '-t', 'cgroup2', 'none', str(MOUNT))
    assert MOUNT.stat().st_ino == int(inode) and MOUNT != TEST_ROOT
    call('mount', '-t', 'tmpfs', '-o', 'mode=0755,size=16m', 'tmpfs', str(RUN))
    assert not (RUN / 'user').exists()
    null = work / 'null'
    null.touch()
    call('mount', '--bind', '/dev/null', str(null))
    call('mount', '-t', 'tmpfs', '-o', 'mode=0755,size=1m', 'tmpfs', '/dev')
    Path('/dev/null').touch()
    call('mount', '--bind', str(null), '/dev/null')
    logs = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    logs.bind('/dev/log')
    logs.setblocking(False)
    pam = RUN / 'fixture-pam'
    pam.mkdir()
    (pam / 'public').write_text(f'session required {work}/target/debug/libpam_sessiond.so timeout=500ms\n')
    (pam / 'sessiond-user').write_text(f'session required {work}/private-pam.so\n')
    call('mount', '--bind', str(pam), '/etc/pam.d')
    bus = RUN / 'bus'
    address = f'unix:path={bus}'
    os.environ['DBUS_SYSTEM_BUS_ADDRESS'] = address
    bus_config = RUN / 'bus.conf'
    bus_config.write_text(f'''<busconfig><type>system</type><listen>{address}</listen>
<auth>EXTERNAL</auth><policy context="default"><allow user="*"/><allow own="*"/>
<allow send_destination="*"/><allow receive_sender="*"/></policy></busconfig>''')
    config = RUN / 'sessiond.conf'
    config.write_text(f'''[user_service_manager]
min_uid={uid}
launcher="{work}/target/debug/sessiond-user-launcher"
ready_timeout="3s"
[user_service_manager.shutdown]
master_timeout="500ms"
scope_timeout="300ms"
''')
    root = MOUNT / 'sessiond' / uid
    scopes = root / 'session'
    shared = RUN / 'user' / uid
    children = []

    def launch(args, **kwargs):
        proc = sp.Popen(args, **kwargs)
        children.append(proc)
        return proc

    def open_login(expected_shared):
        host = launch([str(work / 'host'), str(pam), user], stdin=sp.PIPE, stdout=sp.PIPE, text=True)
        opened = line(host).split()
        assert opened[:2] == ['open', '0'], opened
        sid, path, user_path = opened[2:]
        assert user_path == (str(shared) if expected_shared else '-'), opened
        path = Path(path)
        assert path == RUN / 'session' / sid and path.is_mount(), opened
        assert path.stat().st_uid == int(uid) and path.stat().st_gid == int(gid)
        assert path.stat().st_mode & 0o7777 == 0o700 and (scopes / sid).exists()
        return host, sid, path

    def close_login(host, *, busy=False):
        host.stdin.write('twice\n')
        host.stdin.flush()
        closed = line(host).split()
        assert closed == ['close', '14' if busy else '0', '0', '0::/'], closed
        assert host.wait(timeout=5) == 0

    def reconcile(ok=True):
        result = sp.run([str(work / 'target/debug/sessionctl'), 'reconcile-sessions'],
                        capture_output=True, text=True, timeout=10)
        assert (result.returncode == 0) == ok, result
        return result

    def cleanup_shared(error=None):
        result = sp.run([str(work / 'target/debug/sessionctl'), 'cleanup-user-runtime', uid],
                        capture_output=True, text=True, timeout=10)
        assert (result.returncode == 0) == (error is None), result
        if error is not None:
            assert error in result.stderr, result

    def mount_id(path):
        fd = os.open(path, os.O_PATH | os.O_DIRECTORY)
        try:
            return next(row for row in Path(f'/proc/self/fdinfo/{fd}').read_text().splitlines()
                        if row.startswith('mnt_id:'))
        finally:
            os.close(fd)

    def start_daemon():
        read_fd, write_fd = os.pipe()
        try:
            daemon = launch([str(work / 'target/debug/sessiond'), '--config', str(config), '--ready-fd', str(write_fd)],
                            pass_fds=(write_fd,))
        finally:
            os.close(write_fd)
        try:
            assert select.select([read_fd], [], [], 8)[0] and os.read(read_fd, 1) == b'\n'
        finally:
            os.close(read_fd)
        return daemon

    try:
        # Local mount failure is not a PAM success or a plain-directory fallback.
        failed = launch(['setpriv', '--bounding-set=-sys_admin', str(work / 'host'), str(pam), user],
                        stdin=sp.DEVNULL, stdout=sp.PIPE, text=True)
        assert line(failed).split() == ['open', '14', '-', '-', '-']
        assert failed.wait(timeout=5) == 0
        assert not list((RUN / 'session').iterdir()) and not any(path.is_dir() for path in scopes.iterdir())

        # Daemon absent, stale env overwritten; nonempty tmpfs cleanup needs
        # neither deletion of contained files nor traversal through a symlink.
        offline, sid, runtime = open_login(False)
        outside = RUN / 'untouched'
        outside.write_text('sentinel')
        (runtime / 'link').symlink_to(outside)
        (runtime / 'directory').mkdir()
        (runtime / 'directory/data').write_text('contents')
        close_login(offline)
        assert outside.read_text() == 'sentinel' and not runtime.exists() and not (scopes / sid).exists()

        # Make the disposable cgroup mount read-only only for one close. The
        # failed move must leave the PAM host alive in its original scope.
        stranded, sid, runtime = open_login(False)
        call('mount', '-o', 'remount,bind,ro', str(MOUNT))
        try:
            stranded.stdin.write('close\n')
            stranded.stdin.flush()
            assert line(stranded).split() == ['close', '14', '0', f'0::/sessiond/{uid}/session/{sid}']
            assert stranded.wait(timeout=5) == 0 and runtime.is_mount()
        finally:
            call('mount', '-o', 'remount,bind,rw', str(MOUNT))
        reconcile()
        assert not runtime.exists() and not (scopes / sid).exists()

        broker = launch(['dbus-daemon', '--nofork', f'--config-file={bus_config}'])
        wait_for(bus.is_socket, 'private bus socket')
        assert broker.poll() is None
        daemon = start_daemon()
        daemon.send_signal(signal.SIGSTOP)
        try:
            timed, _, _ = open_login(False)
            close_login(timed)
        finally:
            daemon.send_signal(signal.SIGCONT)

        # Reserve a pre-existing bind mount with different permissions while
        # there is a ready login but no daemon to race setup or claim it.
        daemon.terminate()
        assert daemon.wait(timeout=5) == 0
        first, first_sid, first_runtime = open_login(False)
        shared.mkdir(parents=True)
        backing = RUN / 'shared-backing'
        backing.mkdir(mode=0o750)
        os.chown(backing, int(uid), int(gid))
        call('mount', '--bind', str(backing), str(shared))
        original_mount = mount_id(shared)
        daemon = start_daemon()
        manager = shared / 'manager-instance'
        wait_for(lambda: manager.exists() and manager.read_text().endswith('\n'), 'private manager readiness')
        original = manager.read_text()
        cleanup_shared('ready login')
        second, second_sid, second_runtime = open_login(True)
        assert manager.read_text() == original and first_runtime != second_runtime
        assert mount_id(shared) == original_mount and shared.stat().st_mode & 0o777 == 0o750
        os.kill(int(original.split()[0]), signal.SIGKILL)
        wait_for(lambda: len(manager.read_text().splitlines()) == 2, 'stale manager replacement')
        original = manager.read_text()
        assert mount_id(shared) == original_mount
        # A real, external reference prevents ordinary unmount. Verify normal
        # close removes the scope nevertheless and only manual recovery retries.
        fd = os.open(first_runtime, os.O_RDONLY | os.O_DIRECTORY)
        try:
            close_login(first, busy=True)
            assert not (scopes / first_sid).exists() and first_runtime.is_mount()
            result = reconcile(ok=False)
            assert 'busy' in result.stderr.lower(), result.stderr
        finally:
            os.close(fd)
        reconcile()
        assert not first_runtime.exists() and second_runtime.is_mount() and manager.read_text() == original

        # A dead recorded master does not retire ready inventory, even across
        # daemon restart. The old worker must be reused while the UID is eligible.
        second.kill()
        second.wait(timeout=5)
        daemon.terminate()
        assert daemon.wait(timeout=5) == 0
        daemon = start_daemon()
        time.sleep(1.2)
        assert (scopes / second_sid).exists() and manager.read_text() == original
        assert mount_id(shared) == original_mount
        reconcile()
        assert not (scopes / second_sid).exists() and not second_runtime.exists()
        wait_for(lambda: not shared.exists(), 'shared runtime teardown after manager drain')
        assert (backing / manager.name).read_text() == original

        # Retry with a real busy reference after the daemon has drained the
        # manager, once explicitly and once solely via daemon reconciliation.
        for manual in [True, False]:
            host, _, _ = open_login(True)
            wait_for(lambda: manager.exists() and manager.read_text().endswith('\n'), 'busy fixture manager')
            fd = os.open(shared, os.O_RDONLY | os.O_DIRECTORY)
            try:
                close_login(host)
                wait_for(lambda: not (root / 'manager').exists(), 'manager drain before unmount')
                assert shared.is_mount()
                if manual:
                    cleanup_shared('Device or resource busy')
            finally:
                os.close(fd)
            if manual:
                cleanup_shared()
            wait_for(lambda: not shared.exists(), 'retry after release of busy shared mount')

        # Overmount an unmarked directory without disturbing its contents.
        shared.mkdir()
        sentinel = shared / 'underlying-file'
        sentinel.write_text('preserve me')
        host, _, _ = open_login(True)
        assert shared.is_mount() and not sentinel.exists()
        close_login(host)
        wait_for(lambda: not shared.is_mount(), 'shared unmount before rmdir')
        cleanup_shared('Directory not empty')
        assert sentinel.read_text() == 'preserve me'
        sentinel.unlink()
        cleanup_shared()
        assert not shared.exists()

        # An empty recognized orphan mountpoint is removable; an unexpected
        # mount under the reserved parent must not be detached by recovery.
        empty = RUN / 'session' / ('a' * 32)
        empty.mkdir(mode=0o700)
        unknown = RUN / 'session' / ('b' * 32)
        unknown.mkdir(mode=0o700)
        call('mount', '-t', 'tmpfs', '-o', 'mode=0700,nodev,nosuid', 'foreign', str(unknown))
        try:
            reconcile(ok=False)
            assert not empty.exists() and unknown.is_mount()
        finally:
            call('umount', str(unknown))
            unknown.rmdir()

        # With linger, both shared resources survive ordinary last close and
        # daemon restart. Dropping linger drains manager and mount again.
        daemon.terminate()
        assert daemon.wait(timeout=5) == 0
        original_config = config.read_text()
        config.write_text('linger=true\n' + original_config)
        daemon = start_daemon()
        linger_host, _, linger_runtime = open_login(True)
        wait_for(manager.exists, 'linger manager readiness')
        instance = manager.read_text()
        close_login(linger_host)
        assert not linger_runtime.exists()
        cleanup_shared('linger is enabled')
        daemon.terminate()
        assert daemon.wait(timeout=5) == 0
        daemon = start_daemon()
        time.sleep(1.2)
        assert shared.is_mount() and manager.read_text() == instance
        daemon.terminate()
        assert daemon.wait(timeout=5) == 0
        config.write_text(original_config)
        daemon = start_daemon()
        wait_for(lambda: not shared.exists(), 'teardown with linger disabled')

        # Missing record: young or future scopes and populated old scopes
        # never authorize signalling; only an empty, old scope is removed.
        young = scopes / ('1' * 32)
        future = scopes / ('2' * 32)
        old = scopes / ('3' * 32)
        populated = scopes / ('4' * 32)
        for scope in [young, future, old, populated]:
            scope.mkdir(parents=True, exist_ok=False)
        now = time.time()
        os.utime(future, (now, now + 60))
        os.utime(old, (now, now - 11))
        os.utime(populated, (now, now - 11))
        helper = launch(['sleep', '60'])
        (populated / 'cgroup.procs').write_text(str(helper.pid))
        reconcile()
        assert not old.exists() and young.exists() and future.exists() and populated.exists() and helper.poll() is None
        helper.terminate()
        helper.wait(timeout=5)
        for scope in [young, future, populated]:
            os.utime(scope, (now, now - 11))
        reconcile()
        assert not any(scope.exists() for scope in [young, future, old, populated])
        print('Private Sessiond PAM, normal/busy tmpfs cleanup, UID manager reuse and recovery passed', flush=True)
    finally:
        if sys.exc_info()[0]:
            while True:
                try:
                    print(logs.recv(8192).decode(errors='replace'), file=sys.stderr)
                except BlockingIOError:
                    break
        logs.close()
        for child in reversed(children):
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except sp.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)
    domain = MOUNT / 'sessiond'
    if domain.exists():
        for directory, _, _ in os.walk(domain, topdown=False):
            Path(directory).rmdir()


if __name__ == '__main__':
    if sys.argv[1] == '--inner':
        inner(*sys.argv[2:])
    else:
        enter(*sys.argv[1:])
