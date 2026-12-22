use lib_sessiond::{
    bus::Client,
    close_session, open_session_with_options,
    runtime::{Parent, Runtime, USER_RUNTIME_PARENT},
    OpenOptions, OpenedSession,
};
use nix::unistd::User;
use pamsm::{pam_module, LogLvl, Pam, PamError, PamFlags, PamLibExt, PamServiceModule};
use std::{
    ffi::{c_char, c_int, c_void, CStr},
    path::Path,
    time::Duration,
};

unsafe extern "C" {
    fn pam_get_item(pamh: *const c_void, item: c_int, out: *mut *const c_void) -> c_int;
    fn pam_set_data(
        pamh: *const c_void,
        name: *const c_char,
        data: *mut c_void,
        cleanup: unsafe extern "C" fn(*const c_void, *mut c_void, c_int),
    ) -> c_int;
    fn pam_get_data(pamh: *const c_void, name: *const c_char, data: *mut *const c_void) -> c_int;
}
const KEY: &CStr = c"sglogin.sessiond.opened";
const PAM_NO_MODULE_DATA: c_int = 18;
const VARIABLES: [&str; 3] = ["XDG_SESSION_ID", "SESSION_RUNTIME_DIR", "XDG_RUNTIME_DIR"];
fn handle(pam: &Pam) -> *const c_void {
    // pamsm's transparent Pam wraps exactly the incoming pam_handle_t pointer.
    unsafe { std::ptr::from_ref(pam).cast::<*const c_void>().read() }
}
fn transaction(pam: &Pam) -> Result<Option<*mut OpenedSession>, PamError> {
    let mut data = std::ptr::null();
    match unsafe { pam_get_data(handle(pam), KEY.as_ptr(), &mut data) } {
        0 if !data.is_null() => Ok(Some(data.cast_mut().cast())),
        PAM_NO_MODULE_DATA => Ok(None),
        _ => Err(PamError::SESSION_ERR),
    }
}
unsafe extern "C" fn free_transaction(_: *const c_void, data: *mut c_void, _: c_int) {
    // pam_end is not pam_close_session. Do not undo a login from this callback.
    drop(unsafe { Box::from_raw(data.cast::<OpenedSession>()) });
}
fn unset(pam: &Pam, name: &str) -> Result<(), PamError> {
    if pam.getenv(name)?.is_some() {
        pam.putenv(name)?;
    }
    Ok(())
}

fn extra_item(pam: &Pam, item: c_int) -> Result<Option<&CStr>, PamError> {
    // pamsm lacks getters for PAM_TTY and PAM_XDISPLAY.
    let mut value = std::ptr::null();
    if unsafe { pam_get_item(handle(pam), item, &mut value) } != 0 {
        return Err(PamError::SESSION_ERR);
    }
    Ok((!value.is_null()).then(|| unsafe { CStr::from_ptr(value.cast()) }))
}

struct Options {
    local: OpenOptions,
    timeout: Duration,
}
fn options(args: &[String]) -> Result<Options, String> {
    let mut local = OpenOptions::default();
    let mut timeout = Duration::from_secs(2);
    for arg in args {
        if let Some(root) = arg.strip_prefix("cgroup_root=") {
            local.cgroup_root = root.into();
            if !local.cgroup_root.is_absolute() || root.contains('\0') {
                return Err("cgroup_root must be absolute and NUL-free".into());
            }
        } else if let Some(value) = arg.strip_prefix("timeout=") {
            timeout = humantime::parse_duration(value).map_err(|e| e.to_string())?;
            if timeout.is_zero() || timeout > Duration::from_secs(3600) {
                return Err("timeout must be in (0, 1 hour]".into());
            }
        } else {
            return Err(format!("unknown session option: {arg}"));
        }
    }
    Ok(Options { local, timeout })
}
fn failed(pam: &Pam, status: PamError, message: impl std::fmt::Display) -> PamError {
    let message = message.to_string().replace('\0', "\\0");
    let _ = pam.syslog(LogLvl::ERR, &format!("pam_sessiond: {message}"));
    status
}
fn record_item(
    attributes: &mut lib_sessiond::Attributes,
    key: &str,
    item: Result<Option<&CStr>, PamError>,
) -> Result<(), PamError> {
    if let Some(value) = item? {
        let value = value.to_str().map_err(|_| PamError::SESSION_ERR)?;
        if !value.is_empty() {
            attributes.insert(key.into(), value.into());
        }
    }
    Ok(())
}
struct Module;
impl PamServiceModule for Module {
    fn open_session(pam: Pam, _: PamFlags, args: Vec<String>) -> PamError {
        let mut options = match options(&args) {
            Ok(options) => options,
            Err(error) => return failed(&pam, PamError::SERVICE_ERR, error),
        };
        match transaction(&pam) {
            Ok(None) => (),
            _ => {
                return failed(
                    &pam,
                    PamError::SESSION_ERR,
                    "a transaction already exists or cannot be read",
                )
            }
        }
        for key in VARIABLES {
            if let Err(error) = unset(&pam, key) {
                return failed(&pam, error, format_args!("cannot clear inherited {key}"));
            }
        }
        // Read only metadata supplied by the PAM entrypoint, never process env.
        for key in [
            "XDG_SESSION_TYPE",
            "XDG_SESSION_CLASS",
            "XDG_SESSION_DESKTOP",
            "XDG_SEAT",
            "XDG_VTNR",
        ] {
            match pam.getenv(key) {
                Ok(Some(value)) => match value.to_str() {
                    Ok(value) if !value.is_empty() => {
                        options
                            .local
                            .initial_attributes
                            .insert(key.into(), value.into());
                    }
                    Ok(_) => {}
                    Err(error) => return failed(&pam, PamError::SESSION_ERR, error),
                },
                Ok(None) => {}
                Err(error) => return failed(&pam, PamError::SESSION_ERR, error),
            }
        }
        for (key, item) in [
            ("SERVICE", pam.get_service()),
            ("TTY", extra_item(&pam, 3)),      // PAM_TTY
            ("DISPLAY", extra_item(&pam, 11)), // PAM_XDISPLAY
            ("REMOTE_HOST", pam.get_rhost()),
            ("REMOTE_USER", pam.get_ruser()),
        ] {
            if let Err(error) = record_item(&mut options.local.initial_attributes, key, item) {
                return failed(&pam, error, format_args!("cannot record {key}: {error}"));
            }
        }
        let user = match pam.get_user(None) {
            Ok(Some(user)) => match user.to_str() {
                Ok(user) => user,
                Err(error) => return failed(&pam, PamError::USER_UNKNOWN, error),
            },
            Ok(None) => return failed(&pam, PamError::USER_UNKNOWN, "PAM_USER is unset"),
            Err(error) => return failed(&pam, error, error),
        };
        let (uid, gid) = match User::from_name(user) {
            Ok(Some(user)) => (user.uid.as_raw(), user.gid.as_raw()),
            Ok(None) => return failed(&pam, PamError::USER_UNKNOWN, "PAM_USER has no account"),
            Err(error) => return failed(&pam, PamError::USER_UNKNOWN, error),
        };
        let opened = match open_session_with_options(uid, gid, &options.local) {
            Ok(opened) => opened,
            Err(error) => return failed(&pam, PamError::SESSION_ERR, error),
        };
        let data = Box::into_raw(Box::new(opened));
        // A successful pam_set_data owns the allocation until pam_end.
        if unsafe { pam_set_data(handle(&pam), KEY.as_ptr(), data.cast(), free_transaction) } != 0 {
            let mut opened = unsafe { Box::from_raw(data) };
            if let Err(error) = close_session(&mut opened) {
                failed(&pam, PamError::SESSION_ERR, error);
            }
            return failed(
                &pam,
                PamError::SESSION_ERR,
                "cannot save local session handle",
            );
        }
        let opened = unsafe { &mut *data };
        let publication = pam
            .putenv(&format!("XDG_SESSION_ID={}", opened.sid()))
            .and_then(|()| {
                pam.putenv(&format!(
                    "SESSION_RUNTIME_DIR={}",
                    opened.runtime_dir().display()
                ))
            });
        if let Err(error) = publication {
            for key in VARIABLES {
                let _ = unset(&pam, key);
            }
            if let Err(cleanup) = close_session(opened) {
                failed(&pam, PamError::SESSION_ERR, cleanup);
            }
            return failed(&pam, error, "cannot publish local session variables");
        }
        let shared = (|| -> Result<(), String> {
            Client::system(options.timeout)
                .and_then(|client| client.ensure_user_resources(uid))
                .map_err(|error| error.to_string())?;
            let parent = Path::new(USER_RUNTIME_PARENT);
            if !Parent::read(parent)
                .and_then(|runtime| runtime.inspect(Runtime::User(uid)))
                .map_err(|e| e.to_string())?
                .is_some_and(|entry| entry.is_mounted())
            {
                return Err("shared runtime is not visible in the PAM host mount namespace".into());
            }
            pam.putenv(&format!(
                "XDG_RUNTIME_DIR={}",
                parent.join(uid.to_string()).display()
            ))
            .map_err(|e| e.to_string())
        })();
        if let Err(error) = shared {
            let _ = unset(&pam, "XDG_RUNTIME_DIR");
            failed(
                &pam,
                PamError::SESSION_ERR,
                format_args!("shared resources unavailable: {error}"),
            );
        }
        PamError::SUCCESS
    }
    fn close_session(pam: Pam, _: PamFlags, _: Vec<String>) -> PamError {
        match transaction(&pam) {
            Ok(Some(data)) => match close_session(unsafe { &mut *data }) {
                Ok(()) => PamError::SUCCESS,
                Err(error) => failed(&pam, PamError::SESSION_ERR, error),
            },
            Ok(None) => PamError::SUCCESS,
            Err(error) => failed(&pam, error, "cannot read local session handle"),
        }
    }
}
pam_module!(Module);

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn copies_nonempty_remote_items_only() {
        let mut attrs = lib_sessiond::Attributes::new();
        record_item(&mut attrs, "REMOTE_HOST", Ok(Some(c"localhost"))).unwrap();
        record_item(&mut attrs, "REMOTE_USER", Ok(Some(c""))).unwrap();
        record_item(&mut attrs, "XDG_SESSION_CLASS", Ok(None)).unwrap();
        assert_eq!(attrs, [("REMOTE_HOST".into(), "localhost".into())].into());
    }
    #[test]
    fn minimal_local_options_reject_legacy_lifecycle_configuration() {
        let options = options(&[
            "cgroup_root=/explicit/disposable".into(),
            "timeout=2s".into(),
        ])
        .unwrap();
        assert_eq!(
            options.local.cgroup_root.to_str(),
            Some("/explicit/disposable")
        );
        assert_eq!(options.timeout, Duration::from_secs(2));
        for arg in [
            "config=/etc/sessiond.conf",
            "fail_open",
            "cgroup_root=relative",
            "timeout=0s",
            "timeout=overflow",
        ] {
            assert!(super::options(&[arg.into()]).is_err());
        }
    }
}
