fn main() -> std::process::ExitCode {
    let mut args = std::env::args_os().skip(1);
    let usage = || {
        eprintln!("usage: sessionctl reconcile-sessions | cleanup-user-runtime UID");
        std::process::ExitCode::from(2)
    };
    match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("reconcile-sessions") if args.next().is_none() => (),
        Some("cleanup-user-runtime") => {
            let Some(uid) = args.next().and_then(|arg| {
                let uid = arg.to_str()?.parse::<u32>().ok()?;
                (uid != u32::MAX && arg == uid.to_string().as_str()).then_some(uid)
            }) else {
                return usage();
            };
            if args.next().is_some() {
                return usage();
            }
            if unsafe { libc::geteuid() } != 0 {
                eprintln!("sessionctl: shared runtime cleanup is root-only");
                return std::process::ExitCode::FAILURE;
            }
            return match lib_sessiond::bus::Client::system(std::time::Duration::from_secs(30))
                .and_then(|client| client.cleanup_user_runtime(uid))
            {
                Ok(()) => std::process::ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("sessionctl: {error}");
                    std::process::ExitCode::FAILURE
                }
            };
        }
        _ => return usage(),
    }
    match lib_sessiond::reconcile_sessions() {
        Ok(report) => {
            println!(
                "Removed {} login scopes and {} orphan runtimes",
                report.scopes_removed, report.orphans_removed
            );
            for error in &report.failures {
                eprintln!("sessionctl: {error}");
            }
            if report.failures.is_empty() {
                std::process::ExitCode::SUCCESS
            } else {
                std::process::ExitCode::FAILURE
            }
        }
        Err(error) => {
            eprintln!("sessionctl: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
