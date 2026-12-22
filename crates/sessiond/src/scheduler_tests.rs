use super::*;
use std::time::Duration;

#[test]
fn manager_start_never_blocks_acquisition_but_keeps_teardown_out_of_lane() {
    let mut state = State::default();
    state.starts.insert(1000);
    assert_eq!(state.take_start(), Some(1000));
    state.dirty(1000);
    let (reply, _) = oneshot::channel();
    state.requests.push_back(Request {
        uid: Some(1000),
        exclude_manager: false,
        effect: Box::new(|_| Ok(Box::new(()))),
        reply,
        _permit: Arc::new(Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap()),
    });
    assert!(matches!(state.take(), Some(Work::Request(_))));
    state.active_uids.remove(&1000);
    assert!(state.take().is_none());
    state.starting.remove(&1000);
    assert!(matches!(state.take(), Some(Work::Reconcile(1000))));
}

#[test]
fn manual_cleanup_cannot_overlap_manager_start() {
    let mut state = State::default();
    state.starts.insert(1000);
    assert_eq!(state.take_start(), Some(1000));
    let (reply, _) = oneshot::channel();
    state.requests.push_back(Request {
        uid: Some(1000),
        exclude_manager: true,
        effect: Box::new(|_| Ok(Box::new(()))),
        reply,
        _permit: Arc::new(Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap()),
    });
    assert!(state.take().is_none());
    state.starting.remove(&1000);
    state.starts.insert(1000);
    assert_eq!(state.take_start(), None);
    assert!(matches!(state.take(), Some(Work::Request(_))));
    assert_eq!(state.take_start(), None);
}

#[test]
fn saturation_resnapshots_rotate_uids() {
    let mut state = State::default();
    let all: BTreeSet<_> = (0..MAX_DIRTY as u32 + 17).collect();
    state.observed(all.clone());
    assert_eq!(state.reconcile.len(), MAX_DIRTY);
    assert!(!state.reconcile.contains(&(MAX_DIRTY as u32)));
    state.reconcile.clear();
    state.observed(all);
    assert!(state.reconcile.contains(&(MAX_DIRTY as u32)));
}

#[tokio::test]
async fn admission_is_bounded_and_shutdown_drains_admitted_effects() {
    let scheduler = Scheduler::new(Arc::new(
        SessionCore::new(crate::config::Config::default()).unwrap(),
    ));
    let permits: Vec<_> = (0..QUEUE + WORKERS)
        .map(|_| scheduler.admit().unwrap())
        .collect();
    assert_eq!(scheduler.admit().unwrap_err().code, ErrorCode::Busy);
    drop(permits);
    let permit = scheduler.admit().unwrap();
    assert_eq!(
        tokio::time::timeout(
            Duration::from_secs(3),
            scheduler.execute(permit, Some(1000), |_| Ok(42))
        )
        .await
        .unwrap()
        .unwrap(),
        42
    );
    scheduler.shutdown();
    assert_eq!(scheduler.admit().unwrap_err().code, ErrorCode::Stopping);
}
