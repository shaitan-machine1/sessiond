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

Run `sessionctl reconcile` as root to check all UIDs and session scopes once,
including unready scopes left by failed cleanup. It takes no session selector.
It skips live masters and non-Neosession sessions, and tears down only
verified Neosession scopes whose exact recorded master has exited. It uses the
same lock and teardown as normal close. Missing or ambiguous ownership or
master records are left alone and reported. One failure does not prevent
cleanup of other logins, but makes the command exit nonzero. No D-Bus, daemon,
background watcher, or automatic sweep is involved.

The profile defaults to `/sys/fs/cgroup` and `/run/neosession`. The module's
`cgroup_root=` and `runtime_root=` overrides are for an administrator's trusted
alternate roots or disposable fixtures. Neosession rejects symlink components
and unsafe ancestors for its runtime root. `sessionctl` uses only the default
roots; the isolated harness exposes its own disposable roots there.

Run `bash tests/neosession.sh` as an ordinary user with noninteractive `sudo`
for the isolated root phase. The harness uses private mount and PID namespaces,
`pam_start_confdir`, and an exclusively created `/sys/fs/cgroup/sglogin-tests`.
It checks daemonless inventory, same-UID runtime isolation, normal close,
forced drain, rejection of a live master, serialized abandoned-session cleanup,
and rollback before publication. It changes no host PAM configuration.
