//! Bounded wire admission, fixed effect workers and independent manager starts.
use crate::SessionCore;
use lib_sessiond::{Error, ErrorCode, Result};
use std::{
    any::Any,
    collections::{BTreeSet, HashSet, VecDeque},
    sync::{Arc, Condvar, Mutex},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
const WORKERS: usize = 4;
const MANAGER_WORKERS: usize = 2;
const QUEUE: usize = 128;
const MAX_DIRTY: usize = 4096;
pub type Permit = Arc<OwnedSemaphorePermit>;
type Value = Box<dyn Any + Send>;
type Effect = Box<dyn FnOnce(&SessionCore) -> Result<Value> + Send>;
struct Request {
    uid: Option<u32>,
    exclude_manager: bool,
    effect: Effect,
    reply: oneshot::Sender<Result<Value>>,
    _permit: Permit,
}
#[derive(Default)]
struct State {
    requests: VecDeque<Request>,
    reconcile: BTreeSet<u32>,
    starts: BTreeSet<u32>,
    active_uids: HashSet<u32>,
    starting: HashSet<u32>,
    observe: bool,
    observing: bool,
    stopping: bool,
    turn: usize,
    cursor: u32,
}
impl State {
    fn dirty(&mut self, uid: u32) {
        if !self.stopping && self.reconcile.len() < MAX_DIRTY {
            self.reconcile.insert(uid);
        }
    }
    fn observed(&mut self, uids: BTreeSet<u32>) {
        // On saturation later periodic full snapshots rotate from the last
        // queued UID, so a large inventory does not starve high UIDs.
        for uid in uids.range(self.cursor..).chain(uids.range(..self.cursor)) {
            if self.reconcile.len() >= MAX_DIRTY {
                break;
            }
            self.dirty(*uid);
            self.cursor = uid.wrapping_add(1);
        }
    }
    fn take(&mut self) -> Option<Work> {
        for _ in 0..3 {
            let turn = self.turn;
            self.turn = (turn + 1) % 3;
            match turn {
                0 if self.observe && !self.observing && !self.stopping => {
                    self.observe = false;
                    self.observing = true;
                    return Some(Work::Observe);
                }
                1 if !self.stopping => {
                    let uid = self
                        .reconcile
                        .iter()
                        .find(|uid| !self.active_uids.contains(uid) && !self.starting.contains(uid))
                        .copied();
                    if let Some(uid) = uid {
                        self.reconcile.remove(&uid);
                        self.active_uids.insert(uid);
                        return Some(Work::Reconcile(uid));
                    }
                }
                2 => {
                    let pos = self.requests.iter().position(|r| {
                        r.uid.is_none_or(|uid| {
                            !self.active_uids.contains(&uid)
                                && (!r.exclude_manager || !self.starting.contains(&uid))
                        })
                    });
                    if let Some(pos) = pos {
                        let request = self.requests.remove(pos).expect("selected request");
                        if let Some(uid) = request.uid {
                            self.active_uids.insert(uid);
                        }
                        return Some(Work::Request(request));
                    }
                }
                _ => (),
            }
        }
        None
    }
    fn take_start(&mut self) -> Option<u32> {
        if self.stopping {
            return None;
        }
        let uid = self
            .starts
            .iter()
            .find(|uid| {
                !self.active_uids.contains(uid)
                    && !self.starting.contains(uid)
                    && !self.reconcile.contains(uid)
                    && !self
                        .requests
                        .iter()
                        .any(|r| r.exclude_manager && r.uid == Some(**uid))
            })
            .copied()?;
        self.starts.remove(&uid);
        self.starting.insert(uid);
        Some(uid)
    }
}
struct Inner {
    core: Arc<SessionCore>,
    state: Mutex<State>,
    changed: Condvar,
    admission: Arc<Semaphore>,
}
#[derive(Clone)]
pub struct Scheduler {
    inner: Arc<Inner>,
    workers: Arc<Mutex<Vec<std::thread::JoinHandle<()>>>>,
}
enum Work {
    Request(Request),
    Reconcile(u32),
    Observe,
}
impl Scheduler {
    pub fn new(core: Arc<SessionCore>) -> Self {
        let inner = Arc::new(Inner {
            core,
            state: Mutex::default(),
            changed: Condvar::new(),
            admission: Arc::new(Semaphore::new(QUEUE + WORKERS)),
        });
        let workers = (0..WORKERS + MANAGER_WORKERS)
            .map(|index| {
                let inner = inner.clone();
                std::thread::Builder::new()
                    .name(format!("sessiond-effects-{index}"))
                    .spawn(move || {
                        if index < WORKERS {
                            effect_worker(inner);
                        } else {
                            manager_worker(inner);
                        }
                    })
                    .expect("spawn fixed worker")
            })
            .collect();
        Self {
            inner,
            workers: Arc::new(Mutex::new(workers)),
        }
    }
    pub fn core(&self) -> &Arc<SessionCore> {
        &self.inner.core
    }
    pub fn admit(&self) -> Result<Permit> {
        if self
            .inner
            .state
            .lock()
            .expect("scheduler poisoned")
            .stopping
        {
            return Err(stopping());
        }
        self.inner
            .admission
            .clone()
            .try_acquire_owned()
            .map(Arc::new)
            .map_err(|_| Error::new(ErrorCode::Busy, "sessiond request capacity exhausted"))
    }
    pub async fn execute<R: Send + 'static>(
        &self,
        permit: Permit,
        uid: Option<u32>,
        effect: impl FnOnce(&SessionCore) -> crate::Result<R> + Send + 'static,
    ) -> Result<R> {
        self.request(permit, uid, false, effect).await
    }
    pub(crate) async fn execute_exclusive<R: Send + 'static>(
        &self,
        permit: Permit,
        uid: u32,
        effect: impl FnOnce(&SessionCore) -> crate::Result<R> + Send + 'static,
    ) -> Result<R> {
        self.request(permit, Some(uid), true, effect).await
    }
    async fn request<R: Send + 'static>(
        &self,
        permit: Permit,
        uid: Option<u32>,
        exclude_manager: bool,
        effect: impl FnOnce(&SessionCore) -> crate::Result<R> + Send + 'static,
    ) -> Result<R> {
        let (reply, receiver) = oneshot::channel();
        {
            let mut state = self.inner.state.lock().expect("scheduler poisoned");
            if state.stopping {
                return Err(stopping());
            }
            if state.requests.len() >= QUEUE {
                return Err(Error::new(
                    ErrorCode::Busy,
                    "sessiond waiting queue is full",
                ));
            }
            state.requests.push_back(Request {
                uid,
                exclude_manager,
                effect: Box::new(move |core| {
                    effect(core)
                        .map(|value| Box::new(value) as Value)
                        .map_err(|e| e.public())
                }),
                reply,
                _permit: permit,
            });
        }
        self.inner.changed.notify_all();
        let value = receiver.await.map_err(|_| stopping())??;
        value
            .downcast::<R>()
            .map(|value| *value)
            .map_err(|_| Error::new(ErrorCode::BackendError, "internal reply type mismatch"))
    }
    pub(crate) fn reconcile(&self, uid: u32) {
        self.inner
            .state
            .lock()
            .expect("scheduler poisoned")
            .dirty(uid);
        self.inner.changed.notify_all();
    }
    pub(crate) fn observe(&self) {
        let mut state = self.inner.state.lock().expect("scheduler poisoned");
        if !state.stopping {
            state.observe = true;
        }
        self.inner.changed.notify_all();
    }
    pub fn stop_admission(&self) {
        let mut state = self.inner.state.lock().expect("scheduler poisoned");
        state.stopping = true;
        self.inner.admission.close();
        self.inner.changed.notify_all();
    }
    pub fn shutdown(&self) {
        self.stop_admission();
        for worker in self.workers.lock().expect("worker list poisoned").drain(..) {
            worker.join().expect("fixed worker panicked");
        }
        self.inner.core.reap_workers();
    }
}
fn stopping() -> Error {
    Error::new(ErrorCode::Stopping, "sessiond is stopping")
}
fn effect_worker(inner: Arc<Inner>) {
    loop {
        let work = {
            let mut state = inner.state.lock().expect("scheduler poisoned");
            loop {
                if let Some(work) = state.take() {
                    break work;
                }
                if state.stopping && state.requests.is_empty() {
                    return;
                }
                state = inner.changed.wait(state).expect("scheduler poisoned");
            }
        };
        match work {
            Work::Request(request) => {
                let reply = (request.effect)(&inner.core);
                let mut state = inner.state.lock().expect("scheduler poisoned");
                let _ = request.reply.send(reply);
                if let Some(uid) = request.uid {
                    state.active_uids.remove(&uid);
                }
            }
            Work::Observe => {
                let result = inner.core.observe();
                let mut state = inner.state.lock().expect("scheduler poisoned");
                state.observing = false;
                match result {
                    Ok(uids) => state.observed(uids),
                    Err(error) => tracing::warn!(%error, "scope inventory observation failed"),
                }
            }
            Work::Reconcile(uid) => {
                let result = inner.core.reconcile(uid);
                let mut state = inner.state.lock().expect("scheduler poisoned");
                state.active_uids.remove(&uid);
                match result {
                    Ok(true) if state.starts.len() < MAX_DIRTY => {
                        state.starts.insert(uid);
                    }
                    Ok(false) => {
                        state.starts.remove(&uid);
                    }
                    Ok(true) => (),
                    Err(error) => {
                        state.starts.remove(&uid);
                        tracing::warn!(uid, %error, "shared resource reconciliation incomplete");
                    }
                }
            }
        }
        inner.changed.notify_all();
    }
}
fn manager_worker(inner: Arc<Inner>) {
    loop {
        let uid = {
            let mut state = inner.state.lock().expect("scheduler poisoned");
            loop {
                if state.stopping {
                    return;
                }
                if let Some(uid) = state.take_start() {
                    break uid;
                }
                state = inner.changed.wait(state).expect("scheduler poisoned");
            }
        };
        if let Err(error) = inner.core.start_manager(uid) {
            tracing::warn!(uid, %error, "manager startup incomplete");
        }
        inner
            .state
            .lock()
            .expect("scheduler poisoned")
            .starting
            .remove(&uid);
        inner.changed.notify_all();
    }
}

#[cfg(test)]
#[path = "scheduler_tests.rs"]
mod tests;
