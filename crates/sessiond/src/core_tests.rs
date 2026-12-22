use super::*;
const SID: &str = "0123456789abcdef0123456789abcdef";
fn fixture() -> (
    tempfile::TempDir,
    SessionCore,
    Domain,
    tokio::sync::mpsc::Receiver<Signal>,
) {
    let root = tempfile::tempdir().unwrap();
    let domain = Domain::create(root.path(), "sessiond").unwrap();
    let (signals, receiver) = tokio::sync::mpsc::channel(32);
    let mut core = SessionCore::with_signals(
        Config {
            cgroup_root: root.path().into(),
            ..Config::default()
        },
        signals,
    )
    .unwrap();
    core.runtime_parent = root.path().join("shared");
    (root, core, domain, receiver)
}

#[test]
fn watcher_publishes_ready_and_withdrawal_without_a_live_master() {
    let (_root, core, domain, mut signals) = fixture();
    core.observe().unwrap();
    let prefix = well_known::sessiond_user_root(1000);
    let sessions = well_known::sessiond_user_session_root(1000);
    let login = sessions.join(SID).unwrap();
    for id in [&prefix, &sessions, &login] {
        domain.create_scope(id).unwrap();
    }
    core.observe().unwrap();
    assert!(signals.try_recv().is_err());
    let scope = domain.pin_scope(&login).unwrap();
    scope
        .replace_attributes(&Attributes::from([("ready".into(), "1".into())]))
        .unwrap();
    assert_eq!(core.observe().unwrap(), [1000].into());
    assert!(matches!(signals.try_recv().unwrap(), Signal::New { sid, uid: 1000 } if sid == SID));
    assert!(core.has_login(1000).unwrap());
    assert_eq!(core.get_session(SID).unwrap().runtime_dir, "/run/user/1000");
    assert_eq!(
        core.get_master(SID).unwrap_err().public().code,
        ErrorCode::MasterNotRecorded
    );
    scope.replace_attributes(&Attributes::new()).unwrap();
    assert_eq!(core.observe().unwrap(), [1000].into());
    assert!(
        matches!(signals.try_recv().unwrap(), Signal::Removed { sid, uid: 1000 } if sid == SID)
    );
    assert!(
        domain.scope_identity(&login).unwrap().is_some(),
        "observer must never reap"
    );
}

#[test]
fn acquisition_refuses_invalid_uid_or_absent_login_before_any_runtime_effect() {
    let (_root, core, _domain, _) = fixture();
    for (uid, code) in [
        (u32::MAX, ErrorCode::InvalidArgument),
        (1000, ErrorCode::NoSession),
    ] {
        assert_eq!(
            core.ensure_user_resources(uid).unwrap_err().public().code,
            code
        );
    }
    assert!(!core.runtime_parent.exists());
}

#[test]
fn reconciliation_does_not_remove_unready_scopes() {
    let (_root, core, domain, _) = fixture();
    let prefix = well_known::sessiond_user_root(1000);
    let sessions = well_known::sessiond_user_session_root(1000);
    let login = sessions.join(SID).unwrap();
    for id in [&prefix, &sessions, &login] {
        domain.create_scope(id).unwrap();
    }
    assert!(!core.reconcile(1000).unwrap());
    assert!(domain.scope_identity(&login).unwrap().is_some());
}

#[test]
fn reconcile_never_removes_an_unrecognized_manager_scope() {
    let (_root, core, domain, _) = fixture();
    domain
        .create_scope(&well_known::sessiond_user_root(1000))
        .unwrap();
    let manager = well_known::sessiond_user_service(1000);
    domain.create_scope(&manager).unwrap();
    assert!(core.reconcile(1000).is_err());
    assert!(domain.scope_identity(&manager).unwrap().is_some());
}
