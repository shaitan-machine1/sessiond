#!/usr/bin/env python3
"""Exercise real private PAM and cgroups, with no system bus or session daemon."""
import os
from pathlib import Path
import select
import signal
import stat
import subprocess
import sys
import tempfile

from cgroup_fixture import test_root


def exercise(cgroup, work, host, probe, module, account, uid):
    conf = work / 'pam'
    conf.mkdir(mode=0o700)
    runtime = work / 'runtime'
    # Users must be able to traverse the trusted parent, not write in it.
    work.chmod(0o755)
    (conf / 'fixture').write_text(
        f'session required {module} cgroup_root={cgroup} runtime_root={runtime}\n'
    )
    env = dict(os.environ, DBUS_SYSTEM_BUS_ADDRESS=f'unix:path={work}/absent-bus')
    sessions = cgroup / f'sessiond/user/{uid}/session'
    hosts = []

    def command(action, sid):
        return [probe, action, cgroup, runtime, uid, sid]

    def start():
        pam = subprocess.Popen([host, account, conf], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, text=True, env=env)
        hosts.append(pam)
        assert select.select([pam.stdout], [], [], 10)[0], 'PAM startup timed out'
        sid, directory, child = pam.stdout.readline().split()
        directory = Path(directory)
        assert directory == runtime / sid
        info = directory.stat()
        assert info.st_uid == int(uid) and stat.S_IMODE(info.st_mode) == 0o700
        members = (sessions / sid / 'delegated/cgroup.procs').read_text().split()
        assert str(pam.pid) in members and child in members
        subprocess.run(command('inspect', sid), check=True, timeout=10, env=env)
        return pam, sid, directory, int(child)

    try:
        first, sid, directory, _ = start()
        other, other_sid, other_directory, orphan = start()
        assert sid != other_sid
        refusal = subprocess.run(command('reconcile', sid), capture_output=True,
                                 text=True, timeout=10, env=env)
        assert refusal.returncode != 0 and 'Busy' in refusal.stderr, refusal.stderr
        assert directory.is_dir() and other_directory.is_dir()
        sentinel = work / 'outside'
        sentinel.write_text('keep\n')
        (directory / 'foreign').symlink_to(sentinel)
        first.communicate('q', timeout=10)
        assert first.returncode == 0
        assert not directory.exists() and not (sessions / sid).exists()
        assert sentinel.read_text() == 'keep\n' and other_directory.is_dir()

        other.communicate('x', timeout=10)
        assert other.returncode == 0
        assert (sessions / other_sid).is_dir() and Path(f'/proc/{orphan}').exists()
        # Exactly one pass can remove this generation. The other must not
        # adopt any new scope or treat a stale path as authority.
        unrelated = sessions / 'unrelated'
        unrelated.mkdir()
        with subprocess.Popen(command('reconcile', other_sid), env=env, stderr=subprocess.PIPE) as one:
            with subprocess.Popen(command('reconcile', other_sid), env=env, stderr=subprocess.PIPE) as two:
                _, one_error = one.communicate(timeout=10)
                _, two_error = two.communicate(timeout=10)
                assert sorted([one.returncode, two.returncode]) == [0, 1], (one_error, two_error)
        assert unrelated.is_dir()
        unrelated.rmdir()
        assert not other_directory.exists() and not (sessions / other_sid).exists()
        _, status = os.waitpid(orphan, 0)
        assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL

        subprocess.run(command('rollback', '-'), check=True, timeout=10, env=env)
        assert not list(runtime.iterdir())
        assert not any(entry.is_dir() for entry in sessions.iterdir())
        sessions.rmdir()
        sessions.parent.rmdir()
        sessions.parent.parent.rmdir()
        (cgroup / 'sessiond/neosession-landing').rmdir()
        (cgroup / 'sessiond').rmdir()
    finally:
        for pam in hosts:
            if pam.poll() is None:
                pam.kill()
                pam.communicate(timeout=10)


if __name__ == '__main__':
    assert os.getpid() == 1, 'fixture must own its PID namespace'
    with test_root() as cgroup, tempfile.TemporaryDirectory(prefix='neosession-root-') as path:
        exercise(cgroup, Path(path), *sys.argv[1:])
    print('Private Neosession PAM, rollback, drain and exact reconciliation passed')