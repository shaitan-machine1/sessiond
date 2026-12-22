# Sessiond

Sessiond provides local cgroup-v2 login lifecycles and a separate system-bus
service for shared user resources. It is not PAM authentication policy or a
desktop service manager.

- `lib-scoped` owns cgroup operations. It requires Linux cgroup v2, pidfds,
  `cgroup.kill` and writable directory xattrs.
- `lib-sessiond` opens and closes logins locally and exposes read-only
  inventory and a synchronous Rust/C SDK. One privileged PAM host owns each
  login. Local open/close needs access to the writable cgroup hierarchy root,
  and privileges and a mount namespace suitable for dedicated tmpfs mounts.
- `pam_sessiond.so` publishes `XDG_SESSION_ID` and `SESSION_RUNTIME_DIR`. It
  separately asks the daemon for `XDG_RUNTIME_DIR`. A missing daemon, timeout,
  failed acquisition or invisible shared mount does not fail the local login.
- `sessiond` manages shared per-UID resources and the optional per-user manager.
  `sessiond-user-launcher` owns the manager's separate, non-recursive PAM
  transaction and unprivileged child.

## Login and runtime lifetime

A login uses `/sessiond/<uid>/session/<sid>` in the cgroup hierarchy. The local
SDK moves the PAM host into a fresh scope, records its exact identity, mounts
`/run/session/<sid>`, and finally sets `ready=1`. A scope with that marker is
valid even when its master has exited. On close the original host moves to
hierarchy `/`, then the SDK drains the login subtree, removes its child
scopes, and clears readiness. It makes one normal runtime unmount attempt
before removing the empty login scope. A busy runtime is left for manual
recovery, not detached lazily. The SDK never walks the tmpfs contents.

The daemon manages `/run/user/<uid>` and `/sessiond/<uid>/manager` separately.
A valid login retains shared resources; `linger` retains existing ones after
last logout. The daemon can reuse a verified manager across restart and stops
the manager before removing the shared runtime. Manager startup and readiness
are independent of login and of the root-only `EnsureUserResources(uid)`
request, which returns an empty success reply once the shared runtime is
available. `min_uid` applies only to manager startup.

The runtime parent paths are fixed. Sessiond follows administrator-supplied
parent symlinks and creates absent parents with mode `0755`. Administrators
must keep both resolved parents safe from unprivileged modification and
reserve `/run/session` and canonical `/run/user/<uid>` entries for Sessiond.
Do not run a competing runtime manager or place unrelated directories or
mounts at those UID paths. Sessiond reuses mounted UID directories as-is;
it mounts over an unmounted UID directory even if it contains files. It
never follows a UID-entry symlink. Newly created runtime mounts have mode
`0700`, account UID and primary GID, `nodev`, `nosuid` and byte/inode caps
(64 MiB and 16,384 inodes per login; 256 MiB and 65,536 inodes per user).
There is no ordinary-directory fallback. PAM, the daemon, login processes and
recovery must see their corresponding mounts in supported namespaces.

## Recovery

Run `sessionctl reconcile-sessions` as root, in the same containment and
runtime view as the logins. The command does not need D-Bus. An exact live
master protects its scope even after moving out; a confirmed-dead master
permits drain. With no master record only an empty scope with mtime at least
ten seconds old is removable; malformed records are errors. The command then
retries recognized runtimes that have no matching scope, including unready
scopes in its absence check. It never touches per-user resources or X11 locks.
The daemon never reaps login scopes.

Run `sessionctl cleanup-user-runtime UID` as root to ask the daemon for an
immediate shared-runtime cleanup attempt. Ready logins and linger prevent
cleanup. Otherwise the daemon drains the manager, normally unmounts the
runtime if mounted, and removes the directory with `rmdir`. A busy mount stays
mounted for a later retry. An unmounted directory containing files is left
intact and reported as an error. Neither operation recursively deletes files.

See [PAM integration](dist/pam/README.md) and
[public inventory](docs/public-sessions.md).

## Build and test

```sh
cargo fmt --all -- --check
cargo test --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

Build dependencies include PAM and libdbus development files. The manager
entrypoint defaults to `/usr/libexec/user-service-manager`; an integrator can
select it at build time with `SESSIOND_USER_SERVICE_MANAGER`.

`tests/private-bus.sh` checks the SDK and daemon on a private bus using
ordinary-directory inventory. `tests/cgroup.sh` checks kernel containment.
`tests/root-e2e.sh` checks the PAM lifecycle and dedicated mounts in disposable
cgroup and mount namespaces. Run builds as an ordinary user; the latter
harnesses use `sudo -n` for the isolated root phase. Exit 77 means skipped.
EOF
