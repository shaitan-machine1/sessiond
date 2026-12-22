# lib-sessiond

Use `inventory::Inventory` to read native login facts synchronously without a
bus. `open_session(uid, gid)` creates a local scope and dedicated login mount
and returns an `OpenedSession` transaction handle. Close it in the original
privileged host with `close_session(&mut handle)`; dropping the handle is not
closing it. Configure the actual PAM transaction through Sessiond's public
module rather than starting a second independent session in the same process.

`bus::Client` uses the system bus and verifies a root-owned unique peer. The
`ensure_user_resources(uid)` method requests the shared runtime for a UID
with a valid login. It has an empty success reply; verify mount visibility in
the caller's namespace before use. The manager is started independently.
`cleanup_user_runtime(uid)` requests an immediate cleanup retry and refuses
if a valid login or linger protects the resources. Both methods are
root-only. Read calls and lifecycle hints do not start or stop logins. Handle owner replacement and missed hints by resubscribing and
refreshing authoritative inventory.

The C ABI is documented in `include/sessiond.h`. A local open returns a
separate opaque transaction handle and information result. Bus clients,
information results, and handles have separate free functions.
EOF
