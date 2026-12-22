# Public sessions

`lib_sessiond::inventory::Inventory` reads the `sessiond` cgroup-v2 domain
without a bus or executor. Public logins are canonical
`sessiond/<uid>/session/<sid>` scopes with `ready=1`; the sibling `manager`
scope is not a login. Scope names are native facts, not authenticated caller
identities. Process lookups pin process identity and resolve containment.

The local SDK publishes readiness after the scope, master record and
per-login tmpfs are established. Readiness does not certify later PAM
modules, shared runtime or manager readiness, or continued master liveness.
An abandoned published session remains visible until manual recovery clears
readiness. Master queries distinguish a live process from retained inventory.

Supply PAM metadata before local open. Query attributes as a snapshot; use no
D-Bus attribute mutation or login lifecycle methods. The daemon's
`SessionNew` and `SessionRemoved` are best-effort invalidation hints from
observed valid-inventory changes. Not all transitions are signalled. Refresh
actual inventory after a hint, owner replacement or overflow. The
`runtime_dir` field on bus read replies is the conventional shared runtime
path, not an acquisition result. Only successful `EnsureUserResources(uid)`
attests that the shared mount was available to the daemon at that point.
