use crate::{
    Error, ErrorCode, Result, inventory,
    runtime::{Instance, Parent, Runtime, SESSION_RUNTIME_PARENT},
};
use lib_scoped::{
    Domain, ProcessIdentity, ScopeHandle, TargetId, TargetStatus, Timestamp, well_known,
};
use std::{
    collections::HashSet,
    io,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone)]
pub struct OpenOptions {
    pub cgroup_root: PathBuf,
    /// Publication and creation-time keys are reserved.
    pub initial_attributes: crate::Attributes,
}
impl Default for OpenOptions {
    fn default() -> Self {
        Self {
            cgroup_root: "/sys/fs/cgroup".into(),
            initial_attributes: crate::Attributes::new(),
        }
    }
}

/// Non-cloneable transaction authority. It is valid only in the process
/// that opened the session, including after that process moves out on close.
#[derive(Debug)]
pub struct OpenedSession {
    sid: String,
    uid: u32,
    runtime_dir: PathBuf,
    domain: Domain,
    scope: ScopeHandle,
    host: ProcessIdentity,
    runtime: Option<Instance>,
    closed: bool,
}
fn master() -> TargetId {
    TargetId::parse("master").expect("literal target")
}
fn fail(code: ErrorCode, message: impl Into<String>) -> Error {
    Error::new(code, message)
}
fn backend(operation: &str, error: impl std::fmt::Display) -> Error {
    fail(ErrorCode::BackendError, format!("{operation}: {error}"))
}
fn root_required() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(fail(
            ErrorCode::NotAuthorized,
            "local login lifecycle requires effective UID 0",
        ));
    }
    Ok(())
}
fn host() -> Result<ProcessIdentity> {
    let pid = std::process::id();
    Ok(ProcessIdentity {
        pid,
        start_time: lib_scoped::read_start_time(pid)
            .map_err(|e| backend("identify PAM host", e))?,
    })
}
fn initial_attributes(options: &OpenOptions) -> Result<crate::Attributes> {
    let created_key = inventory::CREATED_ATTRIBUTE;
    if options.initial_attributes.contains_key("ready")
        || options.initial_attributes.contains_key(created_key)
    {
        return Err(fail(
            ErrorCode::InvalidArgument,
            "reserved session attribute",
        ));
    }
    let created = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| backend("session clock", e))?;
    let mut initial = options.initial_attributes.clone();
    initial.insert(created_key.into(), created.as_micros().to_string());
    initial.insert("ready".into(), "1".into());
    lib_scoped::validate_attributes(&initial)?;
    Ok(initial)
}

pub fn open_session(uid: u32, gid: u32) -> Result<OpenedSession> {
    open_session_with_options(uid, gid, &OpenOptions::default())
}
pub fn open_session_with_options(
    uid: u32,
    gid: u32,
    options: &OpenOptions,
) -> Result<OpenedSession> {
    open_at(uid, gid, options, Path::new(SESSION_RUNTIME_PARENT))
}
fn open_at(uid: u32, gid: u32, options: &OpenOptions, parent: &Path) -> Result<OpenedSession> {
    root_required()?;
    if uid == u32::MAX || gid == u32::MAX || !options.cgroup_root.is_absolute() {
        return Err(fail(
            ErrorCode::InvalidArgument,
            "invalid account or cgroup root",
        ));
    }
    let ready = initial_attributes(options)?;
    let host = host()?;
    let domain = Domain::create(&options.cgroup_root, "sessiond")?;
    if domain
        .scope_of(host.pid)?
        .as_ref()
        .and_then(inventory::login_parts)
        .is_some()
    {
        return Err(fail(
            ErrorCode::AlreadyInSession,
            "PAM host already belongs to a login",
        ));
    }
    // The shared daemon may prune an empty user/session parent concurrently.
    let (sid, scope) = allocate(&domain, uid)?;
    let mut opened = OpenedSession {
        sid: sid.clone(),
        uid,
        runtime_dir: parent.join(&sid),
        domain,
        scope,
        host,
        runtime: None,
        closed: false,
    };
    let mut moved = false;
    let mut recorded = false;
    let setup = (|| -> Result<()> {
        opened.scope.move_process(host.pid)?;
        moved = true;
        opened.scope.assign_target(&master(), host.pid)?;
        recorded = true;
        {
            let root =
                Parent::lock(parent, true).map_err(|e| backend("open login runtime parent", e))?;
            let entry = Runtime::Login(&sid);
            opened.runtime = Some(
                root.create(entry, uid, gid)
                    .map_err(|e| backend("mount login runtime", e))?,
            );
            if !root
                .available(entry, uid, gid)
                .map_err(|e| backend("verify login runtime", e))?
            {
                return Err(fail(
                    ErrorCode::BackendError,
                    "login runtime is not available",
                ));
            }
        }
        opened.scope.replace_attributes(&ready)?;
        Ok(())
    })();
    if let Err(mut error) = setup {
        let rollback = if recorded {
            close_session(&mut opened)
        } else {
            (|| {
                if moved {
                    opened.move_host_out()?;
                }
                // Kernel rmdir refuses any populated or non-leaf scope. There
                // is no drain authority when the master wasn't recorded.
                opened.scope.remove()?;
                Ok(())
            })()
        };
        if let Err(rollback) = rollback {
            error
                .message
                .push_str(&format!("; local rollback incomplete: {rollback}"));
        }
        return Err(error);
    }
    Ok(opened)
}
fn allocate(domain: &Domain, uid: u32) -> Result<(String, ScopeHandle)> {
    let user = well_known::sessiond_user_root(uid);
    let parent = well_known::sessiond_user_session_root(uid);
    for _ in 0..16 {
        let sid = uuid::Uuid::now_v7().simple().to_string();
        let id = well_known::sessiond_user_session(uid, &sid).expect("generated SID");
        let result = (|| {
            for prefix in [&user, &parent] {
                match domain.create_scope(prefix) {
                    Ok(()) => (),
                    Err(e) if e.is_already_exists() => (),
                    Err(e) => return Err(e),
                }
            }
            domain.create_scope(&id)?;
            domain.pin_scope(&id)
        })();
        match result {
            Ok(scope) => return Ok((sid, scope)),
            Err(e) if e.is_not_found() || e.is_already_exists() => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(fail(
        ErrorCode::BackendError,
        "session allocation repeatedly raced",
    ))
}
impl OpenedSession {
    pub fn sid(&self) -> &str {
        &self.sid
    }
    pub fn uid(&self) -> u32 {
        self.uid
    }
    pub fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }

    fn move_host_out(&self) -> Result<()> {
        if host()? != self.host {
            return Err(fail(ErrorCode::NotAuthorized, "not the original PAM host"));
        }
        if self.domain.scope_identity(self.scope.id())? != Some(self.scope.identity()) {
            return Err(fail(
                ErrorCode::SessionNotFound,
                "login scope generation changed",
            ));
        }
        if self
            .domain
            .scope_of(self.host.pid)?
            .is_some_and(|scope| scope.is_or_is_under(self.scope.id()))
        {
            self.domain.move_self_to_hierarchy_root()?;
            if self
                .domain
                .scope_of(self.host.pid)?
                .is_some_and(|scope| scope.is_or_is_under(self.scope.id()))
            {
                return Err(fail(
                    ErrorCode::CleanupFailed,
                    "PAM host remains inside login",
                ));
            }
        }
        Ok(())
    }
}

pub fn close_session(session: &mut OpenedSession) -> Result<()> {
    root_required()?;
    if session.closed {
        return Ok(());
    }
    session.move_host_out()?;
    prepare_teardown(&session.domain, &session.scope)?;
    // An attempt is consumed even if normal unmount returns EBUSY.
    let runtime_result = session.runtime.take().map_or(Ok(()), |instance| {
        remove_runtime(
            session.runtime_dir.parent().expect("runtime parent"),
            &session.sid,
            Some(instance),
        )
    });
    session.scope.remove()?;
    session.closed = true;
    runtime_result
}
fn prepare_teardown(domain: &Domain, scope: &ScopeHandle) -> Result<()> {
    const DRAIN: Duration = Duration::from_secs(2);
    if scope.populated()? {
        let mut watch = domain.watch_scope(scope.id())?;
        if watch.scope_identity() != scope.identity() {
            return Err(fail(
                ErrorCode::CleanupFailed,
                "scope generation changed before drain",
            ));
        }
        let graceful = scope.terminate();
        if graceful.is_err() || !watch.wait_timeout(DRAIN)? {
            scope.kill()?;
            if !watch.wait_timeout(DRAIN)? {
                let message = graceful.err().map_or_else(
                    || "scope did not drain after cgroup.kill".into(),
                    |error| {
                        format!(
                            "scope did not drain after cgroup.kill; graceful termination: {error}"
                        )
                    },
                );
                return Err(fail(ErrorCode::CleanupFailed, message));
            }
        }
    }
    if scope.populated()? {
        return Err(fail(ErrorCode::CleanupFailed, "login subtree is not empty"));
    }
    scope.remove_children()?;
    let mut attrs = scope.get_attributes()?;
    if attrs.remove("ready").is_some() {
        scope.replace_attributes(&attrs)?;
    }
    Ok(())
}
fn remove_runtime(path: &Path, sid: &str, expected: Option<Instance>) -> Result<()> {
    let operation = || -> io::Result<()> {
        let parent = match Parent::lock(path, false) {
            Ok(parent) => parent,
            Err(e) if e.kind() == io::ErrorKind::NotFound && expected.is_none() => return Ok(()),
            Err(e) => return Err(e),
        };
        let entry = Runtime::Login(sid);
        if let Some(instance) = expected.or(parent.inspect(entry)?) {
            parent.remove(entry, instance)?;
        }
        Ok(())
    };
    operation().map_err(|e| {
        fail(
            ErrorCode::CleanupFailed,
            format!("login runtime {sid}: {e}"),
        )
    })
}

#[derive(Debug, Default)]
pub struct RecoveryReport {
    pub scopes_removed: usize,
    pub orphans_removed: usize,
    pub failures: Vec<String>,
}
fn open_domain(root: &Path) -> Result<Option<Domain>> {
    match Domain::open(root, "sessiond") {
        Ok(domain) => Ok(Some(domain)),
        Err(lib_scoped::Error::DomainNotFound(_)) => Ok(None),
        Err(e) => Err(e.into()),
    }
}
fn expired(time: Timestamp, now: Duration) -> bool {
    let Ok(seconds) = u64::try_from(time.seconds) else {
        return false;
    };
    now.checked_sub(Duration::new(seconds, time.nanoseconds))
        .is_some_and(|age| age >= Duration::from_secs(10))
}

pub fn reconcile_sessions() -> Result<RecoveryReport> {
    reconcile_at(
        Path::new("/sys/fs/cgroup"),
        Path::new(SESSION_RUNTIME_PARENT),
    )
}
fn reconcile_at(cgroups: &Path, runtimes: &Path) -> Result<RecoveryReport> {
    root_required()?;
    let mut report = RecoveryReport::default();
    let mut attempted = HashSet::new();
    if let Some(domain) = open_domain(cgroups)? {
        for uid in inventory::user_roots(&domain)? {
            let prefix = well_known::sessiond_user_session_root(uid);
            for id in domain.list_children(&prefix)? {
                let Some((_, sid)) = inventory::login_parts(&id) else {
                    continue;
                };
                let result = (|| -> Result<()> {
                    let scope = match domain.pin_scope(&id) {
                        Ok(scope) => scope,
                        Err(e) if e.is_not_found() => return Ok(()),
                        Err(e) => return Err(e.into()),
                    };
                    let Some(_recovery) = scope.try_lock_recovery()? else {
                        return Ok(());
                    };
                    match scope.target_status(&master())? {
                        TargetStatus::Running(_) => return Ok(()),
                        TargetStatus::Exited(_) => {
                            prepare_teardown(&domain, &scope)?;
                            attempted.insert(sid.to_owned());
                            if let Err(e) = remove_runtime(runtimes, sid, None) {
                                report.failures.push(e.to_string());
                            }
                        }
                        TargetStatus::Untracked => {
                            let mtime = scope.modified_at()?;
                            let now = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map_err(|e| backend("recovery clock", e))?;
                            if !expired(mtime, now)
                                || scope.populated()?
                                || scope.modified_at()? != mtime
                                || scope.target_status(&master())? != TargetStatus::Untracked
                            {
                                return Ok(());
                            }
                            // No signalling, readiness mutation, or runtime action.
                            // A racing opener can cause rmdir to fail, never to kill.
                        }
                    }
                    scope.remove()?;
                    report.scopes_removed += 1;
                    Ok(())
                })();
                if let Err(e) = result {
                    report.failures.push(format!("{id}: {e}"));
                }
            }
        }
    }
    let entries = match Parent::lock(runtimes, false) {
        Ok(parent) => parent
            .entries()
            .map_err(|e| backend("list login runtimes", e))?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(report),
        Err(e) => return Err(backend("open login runtime parent", e)),
    };
    for sid in entries {
        if attempted.contains(&sid) || crate::validate_session_id(&sid).is_err() {
            continue;
        }
        let result = remove_orphan(runtimes, &sid, || {
            if let Some(domain) = open_domain(cgroups)? {
                for uid in inventory::user_roots(&domain)? {
                    let scope =
                        well_known::sessiond_user_session(uid, &sid).expect("validated SID");
                    if domain.scope_identity(&scope)?.is_some() {
                        return Ok(true);
                    }
                }
            }
            Ok(false)
        });
        match result {
            Ok(true) => report.orphans_removed += 1,
            Ok(false) => (),
            Err(e) => report.failures.push(format!("{sid}: {e}")),
        }
    }
    Ok(report)
}

// Hold the parent lock across inspection, complete lookup and removal. An
// error in the lookup is not evidence that removal is safe.
fn remove_orphan(
    runtimes: &Path,
    sid: &str,
    scope_exists: impl FnOnce() -> Result<bool>,
) -> Result<bool> {
    let parent =
        Parent::lock(runtimes, false).map_err(|e| backend("open login runtime parent", e))?;
    let entry = Runtime::Login(sid);
    let Some(instance) = parent
        .inspect(entry)
        .map_err(|e| backend("inspect login runtime", e))?
    else {
        return Ok(false);
    };
    remove_after_scope_lookup(scope_exists, || parent.remove(entry, instance))
}

fn remove_after_scope_lookup(
    scope_exists: impl FnOnce() -> Result<bool>,
    remove: impl FnOnce() -> io::Result<()>,
) -> Result<bool> {
    if scope_exists()? {
        return Ok(false);
    }
    remove().map_err(|e| backend("remove orphan login runtime", e))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn incomplete_scope_lookup_leaves_candidate() {
        let parent = tempfile::tempdir().unwrap();
        let path = parent.path().join("a".repeat(32));
        std::fs::create_dir(&path).unwrap();
        let error = remove_after_scope_lookup(
            || Err(fail(ErrorCode::BackendError, "incomplete cross-UID lookup")),
            || std::fs::remove_dir(&path),
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::BackendError);
        assert!(path.is_dir());
        assert!(remove_after_scope_lookup(|| Ok(false), || std::fs::remove_dir(&path)).unwrap());
        assert!(!path.exists());
    }

    #[test]
    fn missing_master_grace_is_based_on_mtime() {
        let mtime = Timestamp {
            seconds: 20,
            nanoseconds: 1,
        };
        assert!(!expired(mtime, Duration::from_secs(19)));
        assert!(!expired(mtime, Duration::from_secs(30)));
        assert!(expired(mtime, Duration::new(30, 1)));
    }
}
