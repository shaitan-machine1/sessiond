//! Read-only public session inventory. These queries do not use D-Bus.
use crate::{Attributes, Error, ErrorCode, Result, validate_session_id};
use lib_scoped::{
    Domain, ProcessHandle, ProcessIdentity, ScopeId, TargetId, TargetStatus, well_known,
};
use std::{
    io,
    path::{Path, PathBuf},
};

pub const CREATED_ATTRIBUTE: &str = "CREATED_REALTIME_USEC";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRecord {
    pub sid: String,
    pub uid: u32,
    pub attributes: Attributes,
    /// Recorded identity, not proof that this process is still running.
    pub master: Option<ProcessIdentity>,
}

#[derive(Debug, Clone)]
pub struct Inventory {
    root: PathBuf,
}

impl Default for Inventory {
    fn default() -> Self {
        Self::new("/sys/fs/cgroup")
    }
}

impl Inventory {
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_owned(),
        }
    }

    fn domain(&self) -> Result<Option<Domain>> {
        match Domain::open(&self.root, "sessiond") {
            Ok(domain) => Ok(Some(domain)),
            Err(lib_scoped::Error::DomainNotFound(_)) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub fn managed_uids(&self) -> Result<Vec<u32>> {
        let Some(domain) = self.domain()? else {
            return Ok(Vec::new());
        };
        user_roots(&domain)
    }

    pub fn sessions(&self) -> Result<Vec<SessionRecord>> {
        let Some(domain) = self.domain()? else {
            return Ok(Vec::new());
        };
        let mut result = Vec::new();
        for uid in user_roots(&domain)? {
            result.extend(sessions_for_uid(&domain, uid)?);
        }
        Ok(result)
    }

    pub fn sessions_for_uid(&self, uid: u32) -> Result<Vec<SessionRecord>> {
        if uid == u32::MAX {
            return Err(Error::new(ErrorCode::InvalidArgument, "invalid UID"));
        }
        let Some(domain) = self.domain()? else {
            return Ok(Vec::new());
        };
        sessions_for_uid(&domain, uid)
    }

    pub fn session(&self, sid: &str) -> Result<Option<SessionRecord>> {
        validate_session_id(sid)?;
        let Some(domain) = self.domain()? else {
            return Ok(None);
        };
        let mut found = None;
        for uid in user_roots(&domain)? {
            if let Some(record) = read_record(&domain, uid, sid)? {
                if found.is_some() {
                    return Err(Error::new(ErrorCode::BackendError, "ambiguous public SID"));
                }
                found = Some(record);
            }
        }
        Ok(found)
    }

    pub fn live_master(&self, record: &SessionRecord) -> Result<Option<ProcessIdentity>> {
        validate_session_id(&record.sid)?;
        let Some(domain) = self.domain()? else {
            return Ok(None);
        };
        let scope =
            well_known::sessiond_user_session(record.uid, &record.sid).expect("validated SID");
        match domain.target_status(&scope, &master())? {
            TargetStatus::Running(identity) if Some(identity) == record.master => {
                Ok(Some(identity))
            }
            _ => Ok(None),
        }
    }

    pub fn session_of(&self, process: &ProcessHandle) -> Result<Option<SessionRecord>> {
        self.process_lookup(process, session_in_scope)
    }

    pub fn managed_owner_of(&self, process: &ProcessHandle) -> Result<Option<u32>> {
        self.process_lookup(process, managed_owner)
    }

    fn process_lookup<T>(
        &self,
        process: &ProcessHandle,
        read: impl FnOnce(&Domain, &ScopeId) -> Result<Option<T>>,
    ) -> Result<Option<T>> {
        let result = (|| {
            let Some(domain) = self.domain()? else {
                return Ok(None);
            };
            let Some(scope) = domain.scope_of(process.identity().pid)? else {
                return Ok(None);
            };
            read(&domain, &scope)
        })();
        if !process.identity_still_matches().map_err(process_error)? {
            return Err(Error::new(
                ErrorCode::ProcessChanged,
                "process exited during lookup",
            ));
        }
        result
    }

    /// Resolve the public session of an already captured unified cgroup path.
    pub fn session_in_cgroup(&self, path: &str) -> Result<Option<SessionRecord>> {
        self.cgroup_lookup(path, session_in_scope)
    }

    /// Resolve the managed owner of an already captured unified cgroup path.
    pub fn managed_owner_in_cgroup(&self, path: &str) -> Result<Option<u32>> {
        self.cgroup_lookup(path, managed_owner)
    }

    fn cgroup_lookup<T>(
        &self,
        path: &str,
        read: impl FnOnce(&Domain, &ScopeId) -> Result<Option<T>>,
    ) -> Result<Option<T>> {
        let Some(domain) = self.domain()? else {
            return Ok(None);
        };
        let Some(scope) = domain.scope_from_cgroup_path(path)? else {
            return Ok(None);
        };
        read(&domain, &scope)
    }
}

fn uid(raw: &str) -> Option<u32> {
    let uid: u32 = raw.parse().ok()?;
    (uid != u32::MAX && uid.to_string() == raw).then_some(uid)
}

pub(crate) fn user_roots(domain: &Domain) -> Result<Vec<u32>> {
    let mut uids: Vec<_> = domain
        .list_children(&domain.root_id())?
        .iter()
        .filter_map(|scope| uid(scope.segments().next_back()?))
        .collect();
    uids.sort_unstable();
    Ok(uids)
}

fn master() -> TargetId {
    TargetId::parse("master").expect("literal target")
}

fn read_record(domain: &Domain, uid: u32, sid: &str) -> Result<Option<SessionRecord>> {
    let scope = well_known::sessiond_user_session(uid, sid).expect("validated SID");
    let pinned = match domain.pin_scope(&scope) {
        Ok(pinned) => pinned,
        Err(error) if error.is_not_found() => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let attributes = match pinned.get_attributes() {
        Ok(attributes) => attributes,
        Err(error) if error.is_not_found() => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if attributes.get("ready").map(String::as_str) != Some("1") {
        return Ok(None);
    }
    // A broken master record never invalidates readiness or resource
    // retention. Explicit live-master queries and recovery still report it.
    let master = domain
        .read_target_identity(&scope, &master())
        .ok()
        .flatten();
    if domain.scope_identity(&scope)? != Some(pinned.identity()) {
        return Ok(None);
    }
    Ok(Some(SessionRecord {
        sid: sid.to_owned(),
        uid,
        attributes,
        master,
    }))
}

fn sessions_for_uid(domain: &Domain, uid: u32) -> Result<Vec<SessionRecord>> {
    let mut result = Vec::new();
    for scope in domain.list_children(&well_known::sessiond_user_session_root(uid))? {
        let sid = scope.segments().next_back().expect("scope segment");
        if validate_session_id(sid).is_ok()
            && let Some(record) = read_record(domain, uid, sid)?
        {
            result.push(record);
        }
    }
    result.sort_unstable_by(|a, b| a.sid.cmp(&b.sid));
    Ok(result)
}

fn scope_prefix(scope: &ScopeId) -> Option<(u32, &str, Option<&str>)> {
    let mut parts = scope.segments();
    if parts.next()? != "sessiond" {
        return None;
    }
    Some((uid(parts.next()?)?, parts.next()?, parts.next()))
}

#[cfg(feature = "local-open")]
pub(crate) fn login_parts(scope: &ScopeId) -> Option<(u32, &str)> {
    match scope_prefix(scope) {
        Some((uid, "session", Some(sid))) if validate_session_id(sid).is_ok() => Some((uid, sid)),
        _ => None,
    }
}

fn session_in_scope(domain: &Domain, scope: &ScopeId) -> Result<Option<SessionRecord>> {
    match scope_prefix(scope) {
        Some((uid, "session", Some(sid))) if validate_session_id(sid).is_ok() => {
            read_record(domain, uid, sid)
        }
        _ => Ok(None),
    }
}

fn managed_owner(domain: &Domain, scope: &ScopeId) -> Result<Option<u32>> {
    match scope_prefix(scope) {
        Some((uid, "manager", _)) => Ok(domain
            .scope_identity(&well_known::sessiond_user_service(uid))?
            .map(|_| uid)),
        Some((uid, "session", Some(sid))) if validate_session_id(sid).is_ok() => {
            let root = well_known::sessiond_user_session(uid, sid).expect("validated SID");
            Ok(domain.scope_identity(&root)?.map(|_| uid))
        }
        _ => Ok(None),
    }
}

fn process_error(error: io::Error) -> Error {
    let code =
        if error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ESRCH) {
            ErrorCode::ProcessNotFound
        } else {
            ErrorCode::BackendError
        };
    Error::new(code, error.to_string())
}
