//! Read-only login inventory and daemon-owned shared resource effects.
use crate::{config::Config, shutdown, startup};
use lib_scoped::{
    Domain, ProcessHandle, ScopeHandle, ScopeId, SessionTreeWatch, TargetId, TargetStatus,
    well_known,
};
use lib_sessiond::{
    Attributes, ErrorCode, SessionInfo,
    inventory::{Inventory, SessionRecord},
    runtime::{Instance, Parent, Runtime, USER_RUNTIME_PARENT},
};
use std::{
    collections::BTreeSet,
    io,
    path::PathBuf,
    process::Child,
    sync::Mutex,
    time::{Duration, Instant},
};

pub type Result<T> = std::result::Result<T, Error>;
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Containment(#[from] lib_scoped::Error),
    #[error(transparent)]
    Public(#[from] lib_sessiond::Error),
    #[error("invalid configuration: {0}")]
    Configuration(String),
    #[error("{operation}: {source}")]
    Io {
        operation: String,
        #[source]
        source: io::Error,
    },
    #[error("cleanup of {scope} is incomplete: {reason}")]
    Incomplete { scope: String, reason: String },
    #[error("user-manager startup: {0}")]
    Startup(String),
}
impl Error {
    pub(crate) fn io(operation: impl Into<String>, source: io::Error) -> Self {
        Self::Io {
            operation: operation.into(),
            source,
        }
    }
    pub(crate) fn incomplete(scope: &ScopeId, reason: impl Into<String>) -> Self {
        Self::Incomplete {
            scope: scope.to_string(),
            reason: reason.into(),
        }
    }
    pub fn public(&self) -> lib_sessiond::Error {
        let code = match self {
            Self::Public(error) => return error.clone(),
            Self::Incomplete { .. } => ErrorCode::CleanupFailed,
            Self::Startup(_) => ErrorCode::ReadinessFailed,
            _ => ErrorCode::BackendError,
        };
        lib_sessiond::Error::new(code, self.to_string())
    }
}
pub(crate) fn failure(code: ErrorCode, message: impl Into<String>) -> Error {
    lib_sessiond::Error::new(code, message).into()
}
pub(crate) fn master() -> TargetId {
    TargetId::parse("master").expect("literal target")
}

#[derive(Clone, Debug)]
pub enum Signal {
    New { sid: String, uid: u32 },
    Removed { sid: String, uid: u32 },
}

#[derive(Default)]
struct Observation {
    watch: Option<SessionTreeWatch>,
    last: Option<Instant>,
    maintenance: Option<Instant>,
    logins: BTreeSet<(u32, String)>,
    uids: BTreeSet<u32>,
    shared: BTreeSet<u32>,
    watch_error_logged: bool,
}
pub struct SessionCore {
    pub(crate) config: Config,
    pub(crate) children: Mutex<Vec<Child>>,
    signals: tokio::sync::mpsc::Sender<Signal>,
    observation: Mutex<Observation>,
    runtime_parent: PathBuf,
}
impl SessionCore {
    pub fn new(config: Config) -> Result<Self> {
        let (sender, _) = tokio::sync::mpsc::channel(1);
        Self::with_signals(config, sender)
    }
    pub fn with_signals(
        config: Config,
        signals: tokio::sync::mpsc::Sender<Signal>,
    ) -> Result<Self> {
        config
            .validate()
            .map_err(|e| Error::Configuration(e.to_string()))?;
        Ok(Self {
            config,
            children: Mutex::new(Vec::new()),
            signals,
            observation: Mutex::default(),
            runtime_parent: USER_RUNTIME_PARENT.into(),
        })
    }
    pub fn config(&self) -> &Config {
        &self.config
    }
    fn domain(&self) -> Result<Option<Domain>> {
        match Domain::open(&self.config.cgroup_root, "sessiond") {
            Ok(domain) => Ok(Some(domain)),
            Err(lib_scoped::Error::DomainNotFound(_)) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
    fn inventory(&self) -> Inventory {
        Inventory::new(&self.config.cgroup_root)
    }
    fn info(&self, row: SessionRecord) -> SessionInfo {
        SessionInfo {
            sid: row.sid,
            uid: row.uid,
            runtime_dir: format!("{USER_RUNTIME_PARENT}/{}", row.uid),
        }
    }
    fn record(&self, sid: &str) -> Result<SessionRecord> {
        self.inventory()
            .session(sid)?
            .ok_or_else(|| failure(ErrorCode::SessionNotFound, "session is not publicly valid"))
    }
    pub fn get_session(&self, sid: &str) -> Result<SessionInfo> {
        Ok(self.info(self.record(sid)?))
    }
    pub fn get_attrs(&self, sid: &str) -> Result<Attributes> {
        Ok(self.record(sid)?.attributes)
    }
    pub fn get_master(&self, sid: &str) -> Result<(u32, u64)> {
        let record = self.record(sid)?;
        let master = self.inventory().live_master(&record)?.ok_or_else(|| {
            failure(
                ErrorCode::MasterNotRecorded,
                "session has no live recorded master",
            )
        })?;
        Ok((master.pid, master.start_time))
    }
    fn process_for_lookup(pid: u32, start_time: u64) -> Result<ProcessHandle> {
        if pid == 0 || pid > i32::MAX as u32 {
            return Err(failure(ErrorCode::InvalidArgument, "invalid PID"));
        }
        let process = ProcessHandle::open(pid).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH) {
                failure(ErrorCode::ProcessNotFound, e.to_string())
            } else {
                Error::io("pin process lookup", e)
            }
        })?;
        if process.identity().start_time != start_time {
            return Err(failure(
                ErrorCode::ProcessChanged,
                "process start time changed",
            ));
        }
        Ok(process)
    }
    pub fn owner_uid_by_pid(&self, pid: u32, start_time: u64) -> Result<u32> {
        self.inventory()
            .managed_owner_of(&Self::process_for_lookup(pid, start_time)?)?
            .ok_or_else(|| failure(ErrorCode::NoSession, "process is outside managed scopes"))
    }
    pub fn session_by_pid(&self, pid: u32, start_time: u64) -> Result<SessionInfo> {
        self.inventory()
            .session_of(&Self::process_for_lookup(pid, start_time)?)?
            .map(|row| self.info(row))
            .ok_or_else(|| failure(ErrorCode::NoSession, "process is outside a public session"))
    }
    fn has_login(&self, uid: u32) -> Result<bool> {
        Ok(!self.inventory().sessions_for_uid(uid)?.is_empty())
    }
    fn parent(&self, create: bool) -> Result<Option<Parent>> {
        match Parent::lock(&self.runtime_parent, create) {
            Ok(parent) => Ok(Some(parent)),
            Err(e) if e.kind() == io::ErrorKind::NotFound && !create => Ok(None),
            Err(e) => Err(Error::io("open shared runtime parent", e)),
        }
    }
    fn shared(&self, uid: u32) -> Result<Option<Instance>> {
        self.parent(false)?.map_or(Ok(None), |parent| {
            parent
                .inspect(Runtime::User(uid))
                .map_err(|e| Error::io("inspect shared runtime", e))
        })
    }
    pub(crate) fn ensure_user_resources(&self, uid: u32) -> Result<()> {
        if uid == u32::MAX {
            return Err(failure(ErrorCode::InvalidArgument, "invalid UID"));
        }
        let login_required = || -> Result<()> {
            if !self.has_login(uid)? {
                return Err(failure(ErrorCode::NoSession, "UID has no valid login"));
            }
            Ok(())
        };
        login_required()?;
        let gid = startup::lookup_gid(&self.config, uid)?;
        login_required()?;
        self.parent(true)?
            .expect("requested creation")
            .ensure_user(uid, gid)
            .map_err(|e| Error::io("acquire shared runtime", e))?;
        login_required()
    }
    /// Runs in an exclusive UID resource lane, never concurrently with that
    /// UID's manager transition. Returns a request for independent startup.
    pub(crate) fn reconcile(&self, uid: u32) -> Result<bool> {
        let domain = self.domain()?;
        let mut valid = self.has_login(uid)?;
        if valid {
            match self.ensure_user_resources(uid) {
                Ok(()) => (),
                Err(Error::Public(error)) if error.code == ErrorCode::NoSession => {
                    // Last close raced acquisition. Don't drop the teardown
                    // work merely because an inventory observation saw neither
                    // edge of this login's lifetime.
                    valid = false;
                }
                Err(error) => return Err(error),
            }
        }
        if valid || self.config.linger {
            if uid < self.config.user_service_manager.min_uid {
                return Ok(false);
            }
            let (Some(domain), Some(runtime)) = (
                domain,
                self.shared(uid)?.filter(|instance| instance.is_mounted()),
            ) else {
                return Ok(false);
            };
            return Ok(!self.manager_ready(&domain, uid, runtime)?);
        }
        match self.cleanup_idle_user(uid, domain) {
            Err(Error::Public(error)) if error.code == ErrorCode::Busy => Ok(false),
            result => result.map(|()| false),
        }
    }
    pub(crate) fn cleanup_user_runtime(&self, uid: u32) -> Result<()> {
        if uid == u32::MAX {
            return Err(failure(ErrorCode::InvalidArgument, "invalid UID"));
        }
        self.cleanup_idle_user(uid, self.domain()?)
    }
    // Both callers hold the UID resource lane and exclude manager startup.
    fn cleanup_idle_user(&self, uid: u32, domain: Option<Domain>) -> Result<()> {
        let idle = || {
            if self.config.linger || self.has_login(uid)? {
                return Err(failure(
                    ErrorCode::Busy,
                    "UID has a ready login or linger is enabled",
                ));
            }
            Ok(())
        };
        idle()?;
        let old = self.shared(uid);
        if let Some(domain) = &domain {
            self.stop_manager(domain, uid)?;
        }
        idle()?;
        if let Some(instance) = old?
            && let Some(parent) = self.parent(false)?
        {
            idle()?;
            parent.remove(Runtime::User(uid), instance).map_err(|e| {
                failure(
                    ErrorCode::CleanupFailed,
                    format!("remove shared runtime for UID {uid}: {e}"),
                )
            })?;
        }
        if let Some(domain) = domain {
            for id in [
                well_known::sessiond_user_session_root(uid),
                well_known::sessiond_user_root(uid),
            ] {
                // Kernel rmdir protects a concurrently allocated session.
                if let Err(e) = domain.remove_scope(&id)
                    && !e.is_busy()
                {
                    return Err(e.into());
                }
            }
        }
        Ok(())
    }
    const MANAGER: &'static str = "sessiond.manager";
    const GENERATION: &'static str = "sessiond.manager.runtime";
    fn manager_scope(&self, domain: &Domain, uid: u32) -> Result<Option<ScopeHandle>> {
        let id = well_known::sessiond_user_service(uid);
        let scope = match domain.pin_scope(&id) {
            Ok(scope) => scope,
            Err(e) if e.is_not_found() => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if scope.get_attribute(Self::MANAGER)?.as_deref() != Some("1") {
            return Err(Error::incomplete(&id, "unrecognized manager scope"));
        }
        Ok(Some(scope))
    }
    fn manager_ready(&self, domain: &Domain, uid: u32, runtime: Instance) -> Result<bool> {
        let Some(scope) = self.manager_scope(domain, uid)? else {
            return Ok(false);
        };
        Ok(
            scope.get_attribute(Self::GENERATION)?.as_deref()
                == Some(runtime.generation().as_str())
                && matches!(scope.target_status(&master())?, TargetStatus::Running(_))
                && domain.target_exists(scope.id(), &master())?,
        )
    }
    fn stop_manager(&self, domain: &Domain, uid: u32) -> Result<()> {
        if let Some(scope) = self.manager_scope(domain, uid)? {
            for warning in shutdown::shutdown(
                domain,
                scope.id(),
                &master(),
                &self.config.user_service_manager.shutdown,
            )? {
                tracing::warn!(%warning, uid, "manager cleanup warning");
            }
        }
        Ok(())
    }
    /// Independent, fixed-capacity manager lane. Shared acquisition can still
    /// run, but this UID's resource teardown can't start until this returns.
    pub(crate) fn start_manager(&self, uid: u32) -> Result<()> {
        if uid < self.config.user_service_manager.min_uid {
            return Ok(());
        }
        let Some(domain) = self.domain()? else {
            return Ok(());
        };
        let Some(runtime) = self.shared(uid)?.filter(|instance| instance.is_mounted()) else {
            return Ok(());
        };
        let eligible = || -> Result<bool> {
            Ok((self.config.linger || self.has_login(uid)?) && self.shared(uid)? == Some(runtime))
        };
        if !eligible()? || self.manager_ready(&domain, uid, runtime)? {
            return Ok(());
        }
        self.stop_manager(&domain, uid)?;
        if !eligible()? {
            return Ok(());
        }
        let id = well_known::sessiond_user_service(uid);
        domain.create_scope(&id)?;
        let scope = domain.pin_scope(&id)?;
        let mut attrs = Attributes::from([(Self::MANAGER.into(), "1".into())]);
        if let Err(error) = scope.replace_attributes(&attrs) {
            let _ = scope.remove();
            return Err(error.into());
        }
        let result = startup::launch(
            self,
            &scope,
            uid,
            &self.runtime_parent.join(uid.to_string()),
            eligible,
        )
        .and_then(|()| {
            attrs.insert(Self::GENERATION.into(), runtime.generation());
            scope.replace_attributes(&attrs)?;
            Ok(())
        });
        if let Err(error) = result {
            self.stop_manager(&domain, uid).map_err(|cleanup| {
                Error::Startup(format!("{error}; failed-start cleanup: {cleanup}"))
            })?;
            return Err(error);
        }
        Ok(())
    }
    pub(crate) fn observe(&self) -> Result<BTreeSet<u32>> {
        let mut state = self.observation.lock().expect("observation poisoned");
        let now = Instant::now();
        let periodic = state
            .last
            .is_none_or(|last| now - last >= Duration::from_secs(1));
        let watch = (|| -> std::result::Result<bool, lib_scoped::Error> {
            if state.watch.is_none() {
                state.watch = Some(SessionTreeWatch::new()?);
            }
            let watch = state.watch.as_mut().expect("watch initialized");
            let changed = watch.changed()?;
            if periodic || changed {
                watch.arm(&self.config.cgroup_root)?;
            }
            Ok(changed)
        })();
        if let Err(error) = &watch {
            if !state.watch_error_logged {
                tracing::warn!(%error, "scope watch incomplete; using periodic snapshots");
            }
            state.watch_error_logged = true;
        } else {
            state.watch_error_logged = false;
        }
        let topology_changed = watch.unwrap_or(false);
        if !periodic && !topology_changed {
            return Ok(BTreeSet::new());
        }
        state.last = Some(now);
        let inventory = self.inventory();
        let logins: BTreeSet<_> = inventory
            .sessions()?
            .into_iter()
            .map(|row| (row.uid, row.sid))
            .collect();
        let mut uids: BTreeSet<_> = inventory.managed_uids()?.into_iter().collect();
        let mut shared = BTreeSet::new();
        if let Some(parent) = self.parent(false)? {
            for name in parent
                .entries()
                .map_err(|e| Error::io("list shared runtime root", e))?
            {
                if let Ok(uid) = name.parse::<u32>()
                    && uid != u32::MAX
                    && uid.to_string() == name
                    && parent
                        .inspect(Runtime::User(uid))
                        .is_ok_and(|entry| entry.is_some())
                {
                    shared.insert(uid);
                }
            }
        }
        uids.extend(&shared);
        let mut dirty: BTreeSet<_> = uids.symmetric_difference(&state.uids).copied().collect();
        // A login can acquire a mount and close between snapshots. The UID
        // parent may already have been known, so track the runtime separately.
        dirty.extend(shared.difference(&state.shared).copied());
        if topology_changed && !self.config.linger {
            let logged_in: BTreeSet<_> = logins.iter().map(|(uid, _)| *uid).collect();
            dirty.extend(shared.difference(&logged_in).copied());
        }
        if state
            .maintenance
            .is_none_or(|last| now - last >= Duration::from_secs(10))
        {
            dirty.extend(&uids);
            state.maintenance = Some(now);
        }
        for (uid, sid) in state.logins.difference(&logins) {
            dirty.insert(*uid);
            self.emit(Signal::Removed {
                sid: sid.clone(),
                uid: *uid,
            });
        }
        for (uid, sid) in logins.difference(&state.logins) {
            dirty.insert(*uid);
            self.emit(Signal::New {
                sid: sid.clone(),
                uid: *uid,
            });
        }
        state.logins = logins;
        state.uids = uids;
        state.shared = shared;
        Ok(dirty)
    }
    fn emit(&self, signal: Signal) {
        if let Err(error) = self.signals.try_send(signal) {
            tracing::warn!(%error, "best-effort lifecycle hint dropped");
        }
    }
    pub fn reap_workers(&self) {
        self.children
            .lock()
            .expect("child registry poisoned")
            .retain_mut(|child| match child.try_wait() {
                Ok(Some(_)) => false,
                Ok(None) => true,
                Err(error) => {
                    tracing::warn!(%error, "manager worker reap failed");
                    true
                }
            });
    }
}

#[cfg(test)]
#[path = "core_tests.rs"]
mod tests;
