use crate::{
    core::Signal,
    scheduler::{Permit, Scheduler},
};
use lib_sessiond::{Error, ErrorCode};
use std::time::Duration;
use zbus::{Connection, message::Header};

pub const BUS_NAME: &str = "org.SGLogin.Sessiond1";
pub const OBJECT_PATH: &str = "/org/SGLogin/Sessiond1";
const MANAGER: &str = "org.SGLogin.Sessiond1.Manager";
const REPLY_BUDGET: Duration = Duration::from_secs(25);

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.SGLogin.Sessiond1.Error")]
pub enum WireError {
    InvalidArgument(String),
    NotAuthorized(String),
    SessionNotFound(String),
    NoSession(String),
    ProcessNotFound(String),
    ProcessChanged(String),
    MasterNotRecorded(String),
    AlreadyInSession(String),
    Busy(String),
    LimitExceeded(String),
    NotReady(String),
    Stopping(String),
    ReadinessFailed(String),
    CleanupFailed(String),
    Pending(String),
    BackendError(String),
}
impl From<Error> for WireError {
    fn from(error: Error) -> Self {
        let message = error.message;
        match error.code {
            ErrorCode::InvalidArgument => Self::InvalidArgument(message),
            ErrorCode::NotAuthorized => Self::NotAuthorized(message),
            ErrorCode::SessionNotFound => Self::SessionNotFound(message),
            ErrorCode::NoSession => Self::NoSession(message),
            ErrorCode::ProcessNotFound => Self::ProcessNotFound(message),
            ErrorCode::ProcessChanged => Self::ProcessChanged(message),
            ErrorCode::MasterNotRecorded => Self::MasterNotRecorded(message),
            ErrorCode::AlreadyInSession => Self::AlreadyInSession(message),
            ErrorCode::Busy => Self::Busy(message),
            ErrorCode::LimitExceeded => Self::LimitExceeded(message),
            ErrorCode::NotReady => Self::NotReady(message),
            ErrorCode::Stopping => Self::Stopping(message),
            ErrorCode::ReadinessFailed => Self::ReadinessFailed(message),
            ErrorCode::CleanupFailed => Self::CleanupFailed(message),
            ErrorCode::Pending => Self::Pending(message),
            _ => Self::BackendError(message),
        }
    }
}
type Result<T> = std::result::Result<T, WireError>;
pub(crate) struct Manager {
    scheduler: Scheduler,
    permit: Permit,
}
impl Manager {
    pub(crate) fn new(scheduler: Scheduler, permit: Permit) -> Self {
        Self { scheduler, permit }
    }
    async fn execute<R: Send + 'static>(
        &self,
        uid: Option<u32>,
        effect: impl FnOnce(&crate::SessionCore) -> crate::Result<R> + Send + 'static,
    ) -> Result<R> {
        tokio::time::timeout(
            REPLY_BUDGET,
            self.scheduler.execute(self.permit.clone(), uid, effect),
        )
        .await
        .map_err(|_| {
            WireError::Pending(
                "reply deadline expired; admitted effects retain their worker and UID lane".into(),
            )
        })?
        .map_err(Into::into)
    }
    async fn require_root(connection: &Connection, header: &Header<'_>) -> Result<()> {
        let sender = header
            .sender()
            .ok_or_else(|| WireError::NotAuthorized("missing unique sender".into()))?;
        let proxy = zbus::fdo::DBusProxy::new(connection)
            .await
            .map_err(|e| WireError::BackendError(e.to_string()))?;
        let credentials = tokio::time::timeout(
            Duration::from_secs(5),
            proxy.get_connection_credentials(sender.clone().into()),
        )
        .await
        .map_err(|_| WireError::BackendError("bus credential lookup timed out".into()))?
        .map_err(|e| WireError::BackendError(e.to_string()))?;
        if credentials.unix_user_id() != Some(0) {
            return Err(WireError::NotAuthorized(
                "shared runtime administration is root-only".into(),
            ));
        }
        Ok(())
    }
    async fn ensure_user_resources(
        &self,
        uid: u32,
        connection: &Connection,
        header: &Header<'_>,
    ) -> Result<()> {
        Self::require_root(connection, header).await?;
        let scheduler = self.scheduler.clone();
        self.execute(Some(uid), move |core| {
            core.ensure_user_resources(uid)?;
            scheduler.reconcile(uid);
            Ok(())
        })
        .await
    }
    async fn cleanup_user_runtime(
        &self,
        uid: u32,
        connection: &Connection,
        header: &Header<'_>,
    ) -> Result<()> {
        Self::require_root(connection, header).await?;
        tokio::time::timeout(
            REPLY_BUDGET,
            self.scheduler
                .execute_exclusive(self.permit.clone(), uid, move |core| {
                    core.cleanup_user_runtime(uid)
                }),
        )
        .await
        .map_err(|_| {
            WireError::Pending("reply deadline expired; admitted cleanup may still run".into())
        })?
        .map_err(Into::into)
    }
}

pub async fn serve(
    session_bus: bool,
    scheduler: Scheduler,
    signals: tokio::sync::mpsc::Receiver<Signal>,
    ready: Option<std::fs::File>,
) -> anyhow::Result<()> {
    crate::dispatch::serve(session_bus, scheduler, signals, ready).await
}
pub(crate) async fn emit(connection: &Connection, signal: Signal) -> zbus::Result<()> {
    let (name, sid, uid) = match signal {
        Signal::New { sid, uid } => ("SessionNew", sid, uid),
        Signal::Removed { sid, uid } => ("SessionRemoved", sid, uid),
    };
    connection
        .emit_signal(None::<&str>, OBJECT_PATH, MANAGER, name, &(sid, uid))
        .await
}

pub(crate) async fn handle(
    manager: Manager,
    connection: &Connection,
    message: zbus::Message,
) -> zbus::Result<()> {
    let header = message.header();
    let interface = header.interface().map(|name| name.as_str()).unwrap_or("");
    let member = header.member().map(|name| name.as_str()).unwrap_or("");
    macro_rules! args {
        ($ty:ty) => {
            match message.body().deserialize::<$ty>() {
                Ok(args) => args,
                Err(error) => {
                    return connection
                        .reply_dbus_error(&header, zbus::fdo::Error::InvalidArgs(error.to_string()))
                        .await
                }
            }
        };
    }
    macro_rules! respond {
        ($result:expr) => {
            match $result {
                Ok(value) => connection.reply(&header, &value).await,
                Err(error) => connection.reply_dbus_error(&header, error).await,
            }
        };
    }
    if interface == "org.freedesktop.DBus.Peer" {
        args!(());
        return match member {
            "Ping" => connection.reply(&header, &()).await,
            "GetMachineId" => respond!(
                manager
                    .execute(None, |_| {
                        std::fs::read_to_string("/etc/machine-id")
                            .map(|id| (id.trim().to_owned(),))
                            .map_err(|e| crate::Error::io("read machine ID", e))
                    })
                    .await
            ),
            _ => {
                connection
                    .reply_dbus_error(&header, zbus::fdo::Error::UnknownMethod(member.into()))
                    .await
            }
        };
    }
    if header.path().map(|path| path.as_str()) != Some(OBJECT_PATH) {
        return connection
            .reply_dbus_error(
                &header,
                zbus::fdo::Error::UnknownObject("unknown sessiond path".into()),
            )
            .await;
    }
    if interface == "org.freedesktop.DBus.Introspectable" && member == "Introspect" {
        args!(());
        return connection
            .reply(
                &header,
                &(include_str!("../../../dist/dbus/org.SGLogin.Sessiond1.xml"),),
            )
            .await;
    }
    if interface != MANAGER {
        return connection
            .reply_dbus_error(
                &header,
                zbus::fdo::Error::UnknownInterface(interface.into()),
            )
            .await;
    }
    match member {
        "GetSession" => {
            let (sid,) = args!((String,));
            respond!(
                manager
                    .execute(None, move |core| core.get_session(&sid))
                    .await
                    .map(|row| (row,))
            )
        }
        "GetSessionByPid" => {
            let (pid, start) = args!((u32, u64));
            respond!(
                manager
                    .execute(None, move |core| core.session_by_pid(pid, start))
                    .await
                    .map(|row| (row,))
            )
        }
        "GetOwnerUidByPid" => {
            let (pid, start) = args!((u32, u64));
            respond!(
                manager
                    .execute(None, move |core| core.owner_uid_by_pid(pid, start))
                    .await
                    .map(|uid| (uid,))
            )
        }
        "GetSessionMasterPid" => {
            let (sid,) = args!((String,));
            respond!(
                manager
                    .execute(None, move |core| core.get_master(&sid))
                    .await
            )
        }
        "GetSessionAttrs" => {
            let (sid,) = args!((String,));
            respond!(
                manager
                    .execute(None, move |core| core.get_attrs(&sid))
                    .await
                    .map(|attrs| (attrs,))
            )
        }
        "EnsureUserResources" => {
            let (uid,) = args!((u32,));
            respond!(
                manager
                    .ensure_user_resources(uid, connection, &header)
                    .await
            )
        }
        "CleanupUserRuntime" => {
            let (uid,) = args!((u32,));
            respond!(manager.cleanup_user_runtime(uid, connection, &header).await)
        }
        _ => {
            connection
                .reply_dbus_error(&header, zbus::fdo::Error::UnknownMethod(member.into()))
                .await
        }
    }
}
