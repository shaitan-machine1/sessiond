//! Synchronous, daemonless session lifecycle for the privileged PAM host.
mod reconcile;
mod runtime;

pub use reconcile::{ReconcileReport, reconcile_all};

use lib_scoped::{Domain, ScopeHandle, ScopeId, TargetId, TargetStatus, well_known};
use lib_sessiond::{Attributes, Error, ErrorCode, OpenOptions, Result, allocate_session};
use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const ROOT: &str = "NEOSESSION_RUNTIME_ROOT";
const RUNTIME: &str = "NEOSESSION_RUNTIME";
const READY: &str = "ready";

#[derive(Debug, Clone)]
pub struct Options {
    pub containment: OpenOptions,
    pub runtime_root: PathBuf,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            containment: OpenOptions::default(),
            runtime_root: "/run/neosession".into(),
        }
    }
}

fn path_error(context: &str, error: io::Error) -> Error {
    Error::new(ErrorCode::CleanupFailed, format!("{context}: {error}"))
}

fn root_required() -> Result<()> {
    if !rustix::process::geteuid().is_root() {
        return Err(Error::new(
            ErrorCode::NotAuthorized,
            "Neosession needs effective UID 0",
        ));
    }
    Ok(())
}

fn master() -> TargetId {
    TargetId::parse("master").expect("literal target")
}

fn landing(domain: &Domain) -> Result<ScopeHandle> {
    let id = domain
        .root_id()
        .join("neosession-landing")
        .expect("literal scope");
    match domain.create_scope(&id) {
        Ok(()) => {}
        Err(error) if error.is_already_exists() => {}
        Err(error) => return Err(error.into()),
    }
    Ok(domain.pin_scope(&id)?)
}

/// Open and publish a login. `set_environment` updates only this PAM handle's
/// environment; it must not fork or exec clients. No ready record is visible
/// until that callback and all kernel/filesystem preparation have succeeded.
pub fn open(
    uid: u32,
    gid: u32,
    options: &Options,
    set_environment: impl FnOnce(&str, &Path) -> Result<()>,
) -> Result<()> {
    root_required()?;
    if gid == u32::MAX
        || options.containment.initial_attributes.contains_key(ROOT)
        || options.containment.initial_attributes.contains_key(RUNTIME)
    {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "invalid GID or reserved attributes",
        ));
    }
    let root = runtime::lock_root(&options.runtime_root, true)
        .map_err(|e| path_error("prepare Neosession runtime root", e))?;
    let root_id = runtime::generation(&root).map_err(|e| path_error("stat Neosession root", e))?;
    let draft = allocate_session(uid, &options.containment)?;
    let domain = &draft.domain;
    let scope = &draft.scope;
    let sid = draft.session.sid.as_str();
    let mut attributes = draft.attributes;
    attributes.insert(ROOT.into(), root_id);
    let mut runtime = None;
    let mut moved = false;

    let result = (|| {
        landing(domain)?;
        // Check the attribute budget before moving the caller or creating runtime state.
        let mut bounded = attributes.clone();
        bounded.insert(RUNTIME.into(), format!("{}:{}", u64::MAX, u64::MAX));
        bounded.insert(READY.into(), "1".into());
        lib_scoped::validate_attributes(&bounded)?;
        scope.replace_attributes(&attributes)?;
        let worker = std::process::id();
        scope.move_process(worker)?;
        moved = true;
        scope.assign_target(&master(), worker)?;
        let delegated = scope.id().join("delegated").expect("literal scope");
        domain.create_scope(&delegated)?;
        domain.move_process(&delegated, worker)?;
        runtime =
            Some(runtime::create(&root, sid).map_err(|e| path_error("create session runtime", e))?);
        let dir = runtime.as_ref().expect("new runtime");
        attributes.insert(
            RUNTIME.into(),
            runtime::generation(dir).map_err(|e| path_error("stat session runtime", e))?,
        );
        scope.replace_attributes(&attributes)?;
        runtime::grant(dir, uid, gid).map_err(|e| path_error("assign session runtime", e))?;
        set_environment(sid, &options.runtime_root.join(sid))?;
        attributes.insert(READY.into(), "1".into());
        scope.replace_attributes(&attributes)?;
        Ok(())
    })();
    if let Err(error) = result {
        let cleanup = (|| {
            attributes.remove(READY);
            if moved {
                scope.replace_attributes(&attributes)?;
                landing(domain)?.move_process(std::process::id())?;
                drain(domain, scope)?;
            }
            if let Some(dir) = runtime {
                runtime::remove(&root, sid, dir)
                    .map_err(|e| path_error("remove failed login runtime", e))?;
            }
            remove_scopes(domain, scope)
        })();
        return match cleanup {
            Ok(()) => Err(error),
            Err(cleanup) => Err(Error::new(
                ErrorCode::CleanupFailed,
                format!("{error}; rollback for {uid}/{sid}: {cleanup}"),
            )),
        };
    }
    Ok(())
}

/// Close the exact master process's login, never one named in the environment.
/// An already closed or failed-open PAM handle outside session containment is
/// a no-op. A caller inside somebody else's session cannot close it.
pub fn close(options: &Options) -> Result<()> {
    root_required()?;
    let domain = match Domain::open(&options.containment.cgroup_root, "sessiond") {
        Ok(domain) => domain,
        Err(lib_scoped::Error::DomainNotFound(_)) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let worker = std::process::id();
    let Some(location) = domain.scope_of(worker)? else {
        return Ok(());
    };
    let parts: Vec<_> = location.segments().collect();
    let ["sessiond", "user", uid, "session", sid, ..] = parts.as_slice() else {
        return Ok(());
    };
    let uid = uid
        .parse::<u32>()
        .map_err(|_| Error::new(ErrorCode::InvalidArgument, "invalid session UID"))?;
    cleanup(&domain, uid, sid, options, true)
}

/// Reconcile just one explicitly named Neosession login. Refuse to touch a
/// live exact master, an unrecorded master, or another producer's scope.
pub fn reconcile(uid: u32, sid: &str, options: &Options) -> Result<()> {
    root_required()?;
    let domain = Domain::open(&options.containment.cgroup_root, "sessiond")?;
    cleanup(&domain, uid, sid, options, false)
}

fn cleanup(domain: &Domain, uid: u32, sid: &str, options: &Options, close: bool) -> Result<()> {
    lib_sessiond::validate_session_id(sid)?;
    let root = runtime::lock_root(&options.runtime_root, false)
        .map_err(|e| path_error("lock Neosession runtime root", e))?;
    let id = well_known::sessiond_user_session(uid, sid).expect("validated session ID");
    let scope = domain.pin_scope(&id)?;
    let attributes = scope.get_attributes()?;
    cleanup_scope(domain, &scope, &root, attributes, uid, sid, close)
}

fn cleanup_scope(
    domain: &Domain,
    scope: &ScopeHandle,
    root: &File,
    mut attributes: Attributes,
    uid: u32,
    sid: &str,
    close: bool,
) -> Result<()> {
    let id = scope.id();
    current(domain, scope)?;
    let root_id = runtime::generation(root).map_err(|e| path_error("stat Neosession root", e))?;
    if attributes.get(ROOT) != Some(&root_id) {
        return Err(Error::new(
            ErrorCode::NotAuthorized,
            "scope does not belong to this Neosession runtime root",
        ));
    }
    let worker = std::process::id();
    let inside = domain
        .scope_of(worker)?
        .is_some_and(|current| current.is_or_is_under(id));
    match domain.target_status(id, &master())? {
        TargetStatus::Running(master)
            if close
                && inside
                && master.pid == worker
                && master.start_time == lib_sessiond::current_process_start_time()? => {}
        TargetStatus::Exited(_) if !close && !inside => {}
        TargetStatus::Untracked => {
            return Err(Error::new(
                ErrorCode::MasterNotRecorded,
                "no exact Neosession master recorded",
            ));
        }
        _ => {
            return Err(Error::new(
                ErrorCode::Busy,
                "caller is not the exact master or master is still alive",
            ));
        }
    }
    let expected = attributes.get(RUNTIME).map(String::as_str);
    // Verify runtime ownership before any state changes. If the directory is
    // absent, this may be a retry after runtime removal but before final rmdir.
    let runtime = runtime::verify(root, sid, uid, expected)
        .map_err(|e| path_error("verify Neosession runtime", e))?;
    withdraw(scope, &mut attributes)?;
    if close {
        landing(domain)?.move_process(worker)?;
    }
    drain(domain, scope)?;
    if let Some(dir) = runtime {
        runtime::remove(root, sid, dir).map_err(|e| path_error("remove session runtime", e))?;
    }
    remove_scopes(domain, scope)
}

fn withdraw(scope: &ScopeHandle, attributes: &mut Attributes) -> Result<()> {
    attributes.remove(READY);
    Ok(scope.replace_attributes(attributes)?)
}

fn current(domain: &Domain, scope: &ScopeHandle) -> Result<()> {
    if domain.scope_identity(scope.id())? != Some(scope.identity()) {
        return Err(Error::new(
            ErrorCode::CleanupFailed,
            "session scope generation changed",
        ));
    }
    Ok(())
}

fn drain(domain: &Domain, scope: &ScopeHandle) -> Result<()> {
    current(domain, scope)?;
    if domain
        .scope_of(std::process::id())?
        .is_some_and(|s| s.is_or_is_under(scope.id()))
    {
        return Err(Error::new(
            ErrorCode::CleanupFailed,
            "refusing to drain caller's own scope",
        ));
    }
    if !domain.scope_populated(scope.id())? {
        return Ok(());
    }
    // A freeze/TERM failure is recoverable with cgroup.kill. The runtime is
    // never removed while the cgroup remains populated.
    if domain.terminate_scope(scope.id()).is_ok() && wait_empty(domain, scope)? {
        return Ok(());
    }
    current(domain, scope)?;
    domain.kill_scope(scope.id())?;
    if !wait_empty(domain, scope)? {
        return Err(Error::new(
            ErrorCode::CleanupFailed,
            "session did not drain after cgroup.kill",
        ));
    }
    Ok(())
}

fn wait_empty(domain: &Domain, scope: &ScopeHandle) -> Result<bool> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        current(domain, scope)?;
        if !domain.scope_populated(scope.id())? {
            return Ok(true);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn remove_scopes(domain: &Domain, scope: &ScopeHandle) -> Result<()> {
    current(domain, scope)?;
    let mut scopes = domain.list_scopes(scope.id())?;
    scopes.sort_unstable_by_key(|id: &ScopeId| std::cmp::Reverse(id.segments().count()));
    for sub in scopes {
        domain.remove_scope(&sub)?;
    }
    current(domain, scope)?;
    Ok(domain.remove_scope(scope.id())?)
}
