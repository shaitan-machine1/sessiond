# Daemonless Neosession PAM

Use `neosession-session` in the session PAM stack instead of `sessiond-session`.
Do not run the sessiond daemon against the same cgroup domain when using this
profile. Use one privileged PAM host per login; the host must call close in the
same process after its foreground session ends. In a seat-aware host, verify
withdrawal of seat/device access before PAM close. Neosession does not manage
seats, start a user manager, or install services.

The host clears stale `XDG_SESSION_ID` and `XDG_RUNTIME_DIR`, then records the
same login metadata and exact `master` PID/start time as the daemon profile.
The worker and its children run under `sessiond/user/<uid>/session/<sid>/delegated`.
The child is root-controlled; its name does not grant users write access to
cgroupfs. Neosession creates `/run/neosession/<sid>` exclusively, owns only that
login's runtime, and gives it to the session UID and primary GID with mode
`0700`. It writes both values into the PAM environment and publishes `ready=1`
last. It never adopts `/run/user/<uid>` or falls back to an inherited runtime.

Close derives the session from current containment and authenticates the exact
recorded master, not a PAM environment variable. Open, close and manual
reconciliation serialize via a lock on the pinned root-owned runtime directory.
The public attributes `NEOSESSION_RUNTIME_ROOT` and `NEOSESSION_RUNTIME` record
the root and runtime's device/inode generations. They are not paths or session
credentials. The closer verifies the recorded generations, withdraws `ready`,
and moves to `sessiond/neosession-landing` before bounded freeze/TERM/thaw/wait
and, if necessary, `cgroup.kill` with another bounded wait. Only confirmed drain
permits runtime removal. Cleanup does not traverse symlinks or mount points.

Manual reconciliation takes one explicit UID and SID. It only tears down a
Neosession scope whose exact recorded master has exited, and refuses ambiguous
ownership or missing master records. It uses the same lock and teardown as
normal close. No daemon, background watcher, or automatic sweep reconciles
abandoned logins. A process killed before it records ownership or the master
can leave incomplete state that the tool intentionally will not guess how to
remove. A teardown failure can leave an unready scope for a later explicit
retry after the host exits. Administrative commands are provided by loginctl,
not a separate Neosession daemon or CLI.

The profile defaults to `/sys/fs/cgroup` and `/run/neosession`. The module's
`cgroup_root=` and `runtime_root=` overrides are for an administrator's trusted
alternate roots or disposable fixtures. Neosession rejects symlink components
and unsafe ancestors for its runtime root. Manual repair of a non-default
fixture must be given the same roots; never point a test at the live domain.

Run `bash tests/neosession.sh` as an ordinary user with noninteractive `sudo`
for the isolated root phase. The harness uses private mount and PID namespaces,
`pam_start_confdir`, and an exclusively created `/sys/fs/cgroup/sglogin-tests`.
It checks daemonless inventory, same-UID runtime isolation, normal close,
forced drain, rejection of a live master, serialized abandoned-session cleanup,
and rollback before publication. It changes no host PAM configuration.
