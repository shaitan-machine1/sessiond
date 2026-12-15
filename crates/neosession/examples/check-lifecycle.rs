// Used only by the private PAM/cgroup fixture.
use lib_sessiond::{Error, ErrorCode, inventory::Inventory};
use neosession::Options;
use std::{path::PathBuf, process::ExitCode};

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [command, cgroup, runtime, uid, sid] = args.as_slice() else {
        return ExitCode::from(2);
    };
    let mut options = Options::default();
    options.containment.cgroup_root = PathBuf::from(cgroup);
    options.runtime_root = PathBuf::from(runtime);
    let inventory = Inventory::new(cgroup);
    let uid: u32 = uid.parse().expect("fixture UID");
    match command.as_str() {
        "inspect" => {
            let record = inventory.session(sid).unwrap().expect("ready login");
            assert_eq!(record.uid, uid);
            assert_eq!(record.attributes["XDG_SEAT"], "fixture-seat");
            assert_eq!(record.attributes["TTY"], "fixture-tty");
            let proc = lib_sessiond::ProcessHandle::open(record.master.pid).unwrap();
            assert_eq!(inventory.session_of(&proc).unwrap(), Some(record));
        }
        "reconcile" => {
            if let Err(error) = neosession::reconcile(uid, sid, &options) {
                eprintln!("{error}");
                return ExitCode::FAILURE;
            }
        }
        "rollback" => {
            let error = neosession::open(uid, uid, &options, |sid, path| {
                assert!(path.is_dir());
                assert!(inventory.session(sid).unwrap().is_none());
                Err(Error::new(
                    ErrorCode::ReadinessFailed,
                    "fixture callback rejected setup",
                ))
            })
            .unwrap_err();
            assert_eq!(error.code, ErrorCode::ReadinessFailed, "{error}");
        }
        _ => return ExitCode::from(2),
    }
    ExitCode::SUCCESS
}
