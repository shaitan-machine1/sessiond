use super::{
    Error, ErrorCode, Options, ROOT, RUNTIME, Result, cleanup_scope, master, path_error,
    root_required, runtime,
};
use lib_scoped::{Domain, ScopeHandle, TargetStatus, well_known};
use std::{fs::File, io};

#[derive(Debug, Default)]
pub struct ReconcileReport {
    pub cleaned: usize,
    pub skipped: usize,
    pub failures: Vec<String>,
}

fn lock(options: &Options) -> Result<Option<File>> {
    match runtime::lock_root(&options.runtime_root, false) {
        Ok(root) => Ok(Some(root)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(path_error("lock Neosession runtime root", error)),
    }
}

/// Inspect all canonical login scopes once, including unpublished ones. Only
/// verified Neosession scopes with an exited master can be removed.
pub fn reconcile_all(options: &Options) -> Result<ReconcileReport> {
    root_required()?;
    let mut report = ReconcileReport::default();
    let domain = match Domain::open(&options.containment.cgroup_root, "sessiond") {
        Ok(domain) => domain,
        Err(lib_scoped::Error::DomainNotFound(_)) => return Ok(report),
        Err(error) => return Err(error.into()),
    };

    let users = domain.root_id().join("user").expect("literal scope");
    let mut candidates = Vec::new();
    // Pin the snapshot while PAM open/close and other recovery passes are
    // excluded. Drop the lock between sessions so one sweep does not block
    // unrelated PAM operations for the duration of all drains.
    let snapshot_lock = lock(options)?;
    let mut user_scopes = domain.list_children(&users)?;
    user_scopes.sort_unstable();
    for user in user_scopes {
        let raw = user.segments().next_back().expect("UID segment");
        let Ok(uid) = raw.parse::<u32>() else {
            continue;
        };
        if uid == u32::MAX || uid.to_string() != raw {
            continue;
        }
        let mut sessions = match domain.list_children(&well_known::sessiond_user_session_root(uid))
        {
            Ok(sessions) => sessions,
            Err(error) => {
                report.failures.push(format!("{uid}: {error}"));
                continue;
            }
        };
        sessions.sort_unstable();
        for id in sessions {
            let sid = id.segments().next_back().expect("session segment");
            if lib_sessiond::validate_session_id(sid).is_err() {
                continue;
            }
            match domain.pin_scope(&id) {
                Ok(scope) => candidates.push((uid, scope)),
                Err(error) if error.is_not_found() => report.skipped += 1,
                Err(error) => report.failures.push(format!("{uid}/{sid}: {error}")),
            }
        }
    }
    drop(snapshot_lock);

    for (uid, scope) in candidates {
        let sid = scope.id().segments().next_back().expect("session segment");
        match reconcile_candidate(&domain, &scope, uid, sid, options) {
            Ok(true) => report.cleaned += 1,
            Ok(false) => report.skipped += 1,
            Err(error) => report.failures.push(format!("{uid}/{sid}: {error}")),
        }
    }
    Ok(report)
}

fn reconcile_candidate(
    domain: &Domain,
    scope: &ScopeHandle,
    uid: u32,
    sid: &str,
    options: &Options,
) -> Result<bool> {
    let root = lock(options)?;
    match domain.scope_identity(scope.id())? {
        None => return Ok(false),
        Some(identity) if identity == scope.identity() => (),
        Some(_) => return Err(incomplete("session scope generation changed")),
    }
    let attributes = scope.get_attributes()?;
    if !attributes.contains_key(ROOT) && !attributes.contains_key(RUNTIME) {
        if attributes.is_empty() {
            return Err(incomplete("session has no ownership metadata"));
        }
        return Ok(false); // An ordinary sessiond scope, not a Neosession login.
    }
    let root = root.ok_or_else(|| incomplete("Neosession runtime root is missing"))?;
    let generation =
        runtime::generation(&root).map_err(|e| path_error("stat Neosession root", e))?;
    if attributes.get(ROOT) != Some(&generation) {
        return Err(incomplete(
            "unrecognized Neosession runtime root generation",
        ));
    }
    match domain.target_status(scope.id(), &master())? {
        TargetStatus::Running(_) => return Ok(false),
        TargetStatus::Untracked => return Err(incomplete("no exact Neosession master recorded")),
        TargetStatus::Exited(_) => (),
    }
    if !attributes.get(RUNTIME).is_some_and(|generation| {
        generation
            .split_once(':')
            .is_some_and(|(dev, ino)| dev.parse::<u64>().is_ok() && ino.parse::<u64>().is_ok())
    }) {
        return Err(incomplete(
            "no valid Neosession runtime generation recorded",
        ));
    }
    cleanup_scope(domain, scope, &root, attributes, uid, sid, false)?;
    Ok(true)
}

fn incomplete(message: &str) -> Error {
    Error::new(ErrorCode::CleanupFailed, message)
}
