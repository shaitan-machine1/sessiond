use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if matches!(args.as_slice(), [arg] if arg == "--help" || arg == "-h") {
        println!("Usage: sessionctl reconcile");
        return ExitCode::SUCCESS;
    }
    if !matches!(args.as_slice(), [arg] if arg == "reconcile") {
        eprintln!("Usage: sessionctl reconcile");
        return ExitCode::from(2);
    }
    match neosession::reconcile_all(&neosession::Options::default()) {
        Ok(report) => {
            for failure in &report.failures {
                eprintln!("sessionctl: {failure}");
            }
            println!(
                "Reconciled {}, skipped {}, errors {}",
                report.cleaned,
                report.skipped,
                report.failures.len()
            );
            if report.failures.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(error) => {
            eprintln!("sessionctl: {error}");
            ExitCode::FAILURE
        }
    }
}
