fn main() -> std::process::ExitCode {
    let mut args = std::env::args_os().skip(1);
    if !args
        .next()
        .is_some_and(|command| command == "reconcile-sessions")
        || args.next().is_some()
    {
        eprintln!("usage: sessionctl reconcile-sessions");
        return std::process::ExitCode::from(2);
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
