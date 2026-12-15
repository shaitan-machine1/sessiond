#!/usr/bin/env python3
"""Run the real default-root sessionctl against private PAM/cgroup fixtures."""
import contextlib
import os
from pathlib import Path
import select
import signal
import struct
import subprocess as sp
import sys
import tempfile

from cgroup_fixture import test_root

CGROUP = Path('/sys/fs/cgroup')
RUNTIME = Path('/run/neosession')
ATTRS = 'user.scoped.attributes'


def mount(*args):
    sp.run(['mount', *args], check=True)


def unmount(path):
    sp.run(['umount', path], check=True)


@contextlib.contextmanager
def default_roots():
    with test_root() as test:
        with contextlib.ExitStack() as undo:
            mount('-t', 'tmpfs', 'tmpfs', '/run')
            undo.callback(unmount, '/run')
            original = Path('/run/fixture-original-cgroup')
            original.mkdir()
            mount('--bind', CGROUP, original)
            undo.callback(unmount, original)
            unmount(CGROUP)
            undo.callback(mount, '--bind', original, CGROUP)
            mount('--bind', original / test.name, CGROUP)
            undo.callback(unmount, CGROUP)
            assert (CGROUP.stat().st_dev, CGROUP.stat().st_ino) == (
                (original / test.name).stat().st_dev, (original / test.name).stat().st_ino)
            yield


def exercise(host, module, cli, account, uid):
    env = dict(os.environ, DBUS_SYSTEM_BUS_ADDRESS='unix:path=/run/absent-bus')
    assert sp.run([cli, 'reconcile'], check=True, env=env, timeout=10).returncode == 0
    assert sp.run([cli, 'reconcile', uid], env=env, timeout=10).returncode == 2
    with tempfile.TemporaryDirectory(dir='/run') as tmp, contextlib.ExitStack() as children:
        (Path(tmp) / 'fixture').write_text(f'session required {module}\n')

        def start(user, user_id):
            pam = sp.Popen([host, user, tmp], stdin=sp.PIPE, stdout=sp.PIPE, text=True, env=env)

            def kill():
                if pam.poll() is None:
                    pam.kill()
                    pam.communicate(timeout=10)

            children.callback(kill)
            assert select.select([pam.stdout], [], [], 10)[0], 'PAM startup timed out'
            sid, directory, child = pam.stdout.readline().split()
            directory = Path(directory)
            assert directory == RUNTIME / sid and directory.stat().st_uid == int(user_id)
            scope = CGROUP / f'sessiond/user/{user_id}/session/{sid}'
            return pam, scope, directory, int(child)

        def run(expected):
            result = sp.run([cli, 'reconcile'], capture_output=True, text=True, env=env, timeout=40)
            assert result.returncode == expected, (result.stdout, result.stderr)
            return result

        live, live_scope, live_dir, _ = start(account, uid)
        one, scope_one, dir_one, child_one = start(account, uid)
        two, scope_two, dir_two, child_two = start('root', '0')
        retry, scope_retry, dir_retry, child_retry = start('root', '0')
        for pam in [one, two, retry]:
            pam.communicate('x', timeout=10)
            assert pam.returncode == 0

        missing = live_scope.with_name('a' * 32)
        missing.mkdir()
        os.setxattr(missing, ATTRS, os.getxattr(live_scope, ATTRS))
        foreign = live_scope.with_name('b' * 32)
        foreign.mkdir()
        os.setxattr(foreign, ATTRS, b'scoped-attributes-v1\0' + struct.pack('<II', 5, 1) + b'ready1')
        # Pretend the first UID's runtime was replaced. Do not act on it even
        # though its exact recorded master has exited. Other scopes must proceed.
        original = dir_one.with_name('saved-generation')
        dir_one.rename(original)
        dir_one.mkdir(mode=0o700)
        mounted = dir_retry / 'busy'
        mounted.mkdir()
        mount('-t', 'tmpfs', 'tmpfs', mounted)
        try:
            result = run(1)
            assert missing.name in result.stderr and 'no exact Neosession master' in result.stderr
            assert scope_one.name in result.stderr and 'unrecognized Neosession runtime' in result.stderr
            assert scope_retry.name in result.stderr and 'remove session runtime' in result.stderr
            assert not scope_two.exists() and not dir_two.exists()
            assert scope_one.exists() and dir_one.exists() and original.exists()
            assert scope_retry.exists() and dir_retry.exists()
            assert b'ready' not in os.getxattr(scope_retry, ATTRS)
            assert live_scope.exists() and live_dir.exists() and foreign.exists()
        finally:
            unmount(mounted)
        dir_one.rmdir()
        original.rename(dir_one)
        missing.rmdir()

        # Ordinary PAM close and another recovery invocation may race this pass.
        live.stdin.write('q')
        live.stdin.flush()
        with sp.Popen([cli, 'reconcile'], env=env) as concurrent:
            run(0)
            assert concurrent.wait(timeout=40) == 0
        live.communicate(timeout=10)
        assert live.returncode == 0
        assert not live_scope.exists() and not live_dir.exists()
        assert not scope_one.exists() and not dir_one.exists()
        assert not scope_retry.exists() and not dir_retry.exists()
        assert foreign.exists()
        for pid in [child_one, child_two, child_retry]:
            _, status = os.waitpid(pid, 0)
            assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL
        assert 'Reconciled 0' in run(0).stdout
        foreign.rmdir()
        assert not list(RUNTIME.iterdir())
        for directory in (CGROUP / 'sessiond').glob('user/*/session'):
            directory.rmdir()
            directory.parent.rmdir()
        for directory in ['user', 'neosession-landing', '.']:
            (CGROUP / 'sessiond' / directory).rmdir()


if __name__ == '__main__':
    assert os.getpid() == 1 and os.geteuid() == 0 and int(sys.argv[-1]) > 0
    with default_roots():
        exercise(*sys.argv[1:])
    print('Default-root sessionctl: all UIDs, retries, refusals, and concurrent cleanup passed')
