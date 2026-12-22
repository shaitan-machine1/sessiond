# Sessiond PAM contracts

Use the `sessiond-session` include with one required `pam_sessiond.so` entry.
The Cargo artifact is `libpam_sessiond.so`. Keep the private `sessiond-user`
stack separate: it must never invoke the public module or include
`sessiond-session`.

The public module clears inherited `XDG_SESSION_ID`, `SESSION_RUNTIME_DIR` and
`XDG_RUNTIME_DIR`; opens the local login as the target UID and primary GID;
and saves its handle on the PAM transaction. It publishes the first two
variables before attempting shared acquisition. `timeout=` sets the
best-effort D-Bus call timeout (default `2s`). If shared acquisition fails it
logs the failure and leaves `XDG_RUNTIME_DIR` unset. It does not invent or
substitute a path. Close runs locally in the same privileged PAM host.

Use a distinct PAM host per independent login. Linux-PAM does not roll back a
complete stack on session errors, and `pam_end` is not `pam_close_session`.
Recover abandoned logins with root-only `sessionctl reconcile-sessions`.
