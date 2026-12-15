# Public session records

`lib_sessiond::inventory::Inventory` reads the `sessiond` cgroup-v2 domain
locally, whether or not the system bus or daemon is running. Full, per-UID,
by-ID and process membership queries expose only valid scopes with `ready=1`
and a recorded master identity. The per-UID lookup only scans that UID's
session subtree. The UID comes from containment; processes in the per-user
service subtree have a managed owner but are not in a login session. An
unready session has no public session record, although its containment can
already establish managed ownership. Bad records or failed reads are not
proof that a session does not exist.

Opening a session records the initial attributes and a realtime creation
timestamp (`CREATED_REALTIME_USEC`, microseconds since the Unix epoch). PAM
core copies only supplied metadata: optional `XDG_SESSION_TYPE`,
`XDG_SESSION_CLASS`, `XDG_SESSION_DESKTOP`, `XDG_SEAT` and `XDG_VTNR` from its
PAM environment, and nonempty `PAM_SERVICE`, `PAM_TTY`, `PAM_XDISPLAY`,
`PAM_RHOST` and `PAM_RUSER` items as `SERVICE`, `TTY`, `DISPLAY`, `REMOTE_HOST`
and `REMOTE_USER`. Missing class is not replaced or
required; for example, greetd supplies a class but stock SSH and VT login do
not themselves set it. Compatibility consumers interpret locality and class;
sessiond only records them.

The metadata and exact master record are publicly readable. The marker gates
SDK visibility, not confidentiality. Writes are restricted to trusted
publishers; daemon attribute updates are serialized with readiness in the
same per-UID lane. The creation timestamp and `ready` are not patchable, and
clients cannot patch attributes after publication. The sessiond daemon publishes
`ready=1` after checking caller, target and runtime/manager preparation.
Alternatively, the daemonless Neosession PAM host publishes the same marker
after setting up the per-login runtime and PAM environment.

A ready session remains public after its exact master exits, including when
other processes remain in the tree. The leader query nevertheless requires a
live match of the exact recorded PID/start time; after exit it reports no
leader. A saved identity is not a live process handle or proof of authority.

`ScheduleCloseSession` and `CloseSession` can lead to reconciliation of other
scopes of the same UID under the normal lifecycle rules. Master death alone
does not schedule a pass. There are no public opening or closing states: a
pending sessiond teardown is still visible until the scope is gone. Neosession
withdraws the marker before draining the subtree, so its record no longer
appears once that teardown begins.

Only sessiond sends `SessionNew` on publication and `SessionRemoved` after
it removes a published session tree. A scope removed out of band by root is
absent from the next SDK read but emits no removal signal. Signals are hints;
subscribe to the verified daemon owner before taking an initial local
snapshot, and resubscribe and rescan after detected loss or owner replacement.
