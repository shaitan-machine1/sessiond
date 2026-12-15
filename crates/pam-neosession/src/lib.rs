use lib_sessiond::{Attributes, Error, ErrorCode};
use neosession::Options;
use nix::unistd::User;
use pamsm::{pam_module, LogLvl, Pam, PamError, PamFlags, PamLibExt, PamServiceModule};
use std::ffi::{c_int, c_void, CStr};

unsafe extern "C" {
    fn pam_get_item(pamh: *const c_void, item: c_int, out: *mut *const c_void) -> c_int;
}

fn item(pam: &Pam, kind: c_int) -> Result<Option<&CStr>, PamError> {
    // pamsm 0.5.5 wraps the incoming pam_handle_t pointer transparently,
    // but does not expose PAM_TTY or PAM_XDISPLAY in PamLibExt.
    let handle = unsafe { std::ptr::from_ref(pam).cast::<*const c_void>().read() };
    let mut value = std::ptr::null();
    if unsafe { pam_get_item(handle, kind, &mut value) } != 0 {
        return Err(PamError::SESSION_ERR);
    }
    Ok((!value.is_null()).then(|| unsafe { CStr::from_ptr(value.cast()) }))
}

fn options(args: &[String]) -> Result<Options, PamError> {
    let mut options = Options::default();
    let mut cgroup = false;
    let mut runtime = false;
    for arg in args {
        let (key, value) = arg.split_once('=').ok_or(PamError::SERVICE_ERR)?;
        if !value.starts_with('/') || value.contains('\0') {
            return Err(PamError::SERVICE_ERR);
        }
        match key {
            "cgroup_root" if !cgroup => {
                options.containment.cgroup_root = value.into();
                cgroup = true;
            }
            "runtime_root" if !runtime => {
                options.runtime_root = value.into();
                runtime = true;
            }
            _ => return Err(PamError::SERVICE_ERR),
        }
    }
    Ok(options)
}

fn record(attributes: &mut Attributes, key: &str, value: Option<&CStr>) -> Result<(), PamError> {
    if let Some(value) = value {
        let value = value.to_str().map_err(|_| PamError::SESSION_ERR)?;
        if !value.is_empty() {
            attributes.insert(key.into(), value.into());
        }
    }
    Ok(())
}

fn metadata(pam: &Pam, attributes: &mut Attributes) -> Result<(), PamError> {
    for key in [
        "XDG_SESSION_TYPE",
        "XDG_SESSION_CLASS",
        "XDG_SESSION_DESKTOP",
        "XDG_SEAT",
        "XDG_VTNR",
    ] {
        record(attributes, key, pam.getenv(key)?)?;
    }
    for (key, value) in [
        ("SERVICE", pam.get_service()),
        ("TTY", item(pam, 3)),      // PAM_TTY
        ("DISPLAY", item(pam, 11)), // PAM_XDISPLAY
        ("REMOTE_HOST", pam.get_rhost()),
        ("REMOTE_USER", pam.get_ruser()),
    ] {
        record(attributes, key, value?)?;
    }
    Ok(())
}

fn clear_session_environment(pam: &Pam) -> Result<(), PamError> {
    for key in ["XDG_RUNTIME_DIR", "XDG_SESSION_ID"] {
        if pam.getenv(key)?.is_some() {
            pam.putenv(key)?;
        }
    }
    Ok(())
}

fn account(pam: &Pam) -> Result<User, PamError> {
    let name = pam.get_user(None)?.ok_or(PamError::USER_UNKNOWN)?;
    User::from_name(name.to_str().map_err(|_| PamError::USER_UNKNOWN)?)
        .map_err(|_| PamError::USER_UNKNOWN)?
        .ok_or(PamError::USER_UNKNOWN)
}

fn failed(pam: &Pam, status: PamError, error: impl std::fmt::Display) -> PamError {
    let message = error.to_string().replace('\0', "\\0");
    let _ = pam.syslog(LogLvl::ERR, &format!("pam_neosession: {message}"));
    status
}

struct Neosession;
impl PamServiceModule for Neosession {
    fn open_session(pam: Pam, _: PamFlags, args: Vec<String>) -> PamError {
        if let Err(error) = clear_session_environment(&pam) {
            return failed(&pam, error, "cannot clear stale session environment");
        }
        let mut options = match options(&args) {
            Ok(options) => options,
            Err(error) => return failed(&pam, error, "invalid module option"),
        };
        if let Err(error) = metadata(&pam, &mut options.containment.initial_attributes) {
            return failed(&pam, error, "cannot read session metadata");
        }
        let account = match account(&pam) {
            Ok(account) => account,
            Err(error) => return failed(&pam, error, "cannot resolve PAM_USER"),
        };
        match neosession::open(
            account.uid.as_raw(),
            account.gid.as_raw(),
            &options,
            |sid, runtime| {
                let environment_error = || {
                    Error::new(
                        ErrorCode::ReadinessFailed,
                        "cannot publish Neosession PAM environment",
                    )
                };
                let runtime = runtime.to_str().ok_or_else(environment_error)?;
                pam.putenv(&format!("XDG_SESSION_ID={sid}"))
                    .map_err(|_| environment_error())?;
                pam.putenv(&format!("XDG_RUNTIME_DIR={runtime}"))
                    .map_err(|_| environment_error())?;
                Ok(())
            },
        ) {
            Ok(()) => PamError::SUCCESS,
            Err(error) => {
                if let Err(clear_error) = clear_session_environment(&pam) {
                    let _ = failed(
                        &pam,
                        clear_error,
                        "cannot clear failed login's PAM environment",
                    );
                }
                failed(&pam, PamError::SESSION_ERR, error)
            }
        }
    }

    fn close_session(pam: Pam, _: PamFlags, args: Vec<String>) -> PamError {
        let options = match options(&args) {
            Ok(options) => options,
            Err(error) => return failed(&pam, error, "invalid module option"),
        };
        match neosession::close(&options) {
            Ok(()) => PamError::SUCCESS,
            Err(error) => failed(&pam, PamError::SESSION_ERR, error),
        }
    }
}
pam_module!(Neosession);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_accepts_explicit_absolute_root_overrides() {
        assert!(options(&[]).is_ok());
        assert!(options(&[
            "cgroup_root=/fixture".into(),
            "runtime_root=/run/fixture".into()
        ])
        .is_ok());
        for value in [
            "runtime_root=relative",
            "cgroup_root=",
            "runtime_root=/bad\0name",
            "timeout=2s",
            "fail_open",
        ] {
            assert!(options(&[value.into()]).is_err(), "{value}");
        }
        assert!(options(&["runtime_root=/one".into(), "runtime_root=/two".into()]).is_err());
    }
}
