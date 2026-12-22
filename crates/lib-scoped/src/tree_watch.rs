//! Inotify hints for canonical Sessiond scope topology and scope attributes.
//! Consumers must resnapshot; no event is interpreted as authoritative state.
use crate::{Domain, Error, Result, well_known};
use std::{
    collections::HashSet,
    ffi::CString,
    fs::File,
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
    },
    path::Path,
};

pub struct SessionTreeWatch {
    fd: File,
    watches: HashSet<libc::c_int>,
}
impl SessionTreeWatch {
    pub fn new() -> Result<Self> {
        // SAFETY: flags only; ownership is taken after the result is checked.
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if fd < 0 {
            return Err(Error::io(
                "create cgroup topology watch",
                io::Error::last_os_error(),
            ));
        }
        Ok(Self {
            fd: unsafe { File::from_raw_fd(fd) },
            watches: HashSet::new(),
        })
    }
    fn add(&self, path: &Path, watched: &mut HashSet<libc::c_int>) -> Result<()> {
        let name = CString::new(path.as_os_str().as_bytes())
            .map_err(|e| Error::io("watch path", e.into()))?;
        let mask = libc::IN_CREATE
            | libc::IN_DELETE
            | libc::IN_MOVED_FROM
            | libc::IN_MOVED_TO
            | libc::IN_ATTRIB
            | libc::IN_DELETE_SELF
            | libc::IN_MOVE_SELF
            | libc::IN_ONLYDIR;
        let watch = unsafe { libc::inotify_add_watch(self.fd.as_raw_fd(), name.as_ptr(), mask) };
        if watch >= 0 {
            watched.insert(watch);
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound {
            return Ok(());
        }
        Err(Error::io("add cgroup topology watch", error))
    }
    /// Install watches from parents to children before the caller's snapshot.
    /// Re-arm after events to handle newly created and pruned directories.
    pub fn arm(&mut self, root: &Path) -> Result<()> {
        let mut watched = HashSet::new();
        self.add(root, &mut watched)?;
        let outcome = (|| {
            let domain_path = root.join("sessiond");
            self.add(&domain_path, &mut watched)?;
            let domain = match Domain::open(root, "sessiond") {
                Ok(domain) => domain,
                Err(Error::DomainNotFound(_)) => return Ok(()),
                Err(e) => return Err(e),
            };
            for scope in domain.list_children(&domain.root_id())? {
                let Some(text) = scope.segments().next_back() else {
                    continue;
                };
                let Ok(uid) = text.parse::<u32>() else {
                    continue;
                };
                if uid == u32::MAX || uid.to_string() != text {
                    continue;
                }
                let path = domain_path.join(text);
                self.add(&path, &mut watched)?;
                self.add(&path.join("session"), &mut watched)?;
                for login in domain.list_children(&well_known::sessiond_user_session_root(uid))? {
                    self.add(&root.join(login.as_str()), &mut watched)?;
                }
            }
            Ok(())
        })();
        for watch in self.watches.difference(&watched) {
            // The kernel may already have invalidated a removed directory.
            unsafe { libc::inotify_rm_watch(self.fd.as_raw_fd(), *watch) };
        }
        self.watches = watched;
        outcome
    }
    /// Any bytes, including IN_IGNORED and IN_Q_OVERFLOW, request a rescan.
    /// Read at most one buffer so a flood doesn't indefinitely delay a snapshot.
    pub fn changed(&mut self) -> Result<bool> {
        match self.fd.read(&mut [0u8; 16 * 1024]) {
            Ok(n) => Ok(n != 0),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(false),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(true),
            Err(e) => Err(Error::io("read cgroup topology watch", e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn watches_new_and_recreated_scope_parents() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path();
        let mut watch = SessionTreeWatch::new().unwrap();
        watch.arm(path).unwrap();
        let domain = Domain::create(path, "sessiond").unwrap();
        assert!(watch.changed().unwrap());
        let uid = well_known::sessiond_user_root(42);
        domain.create_scope(&uid).unwrap();
        watch.arm(path).unwrap();
        let sessions = well_known::sessiond_user_session_root(42);
        domain.create_scope(&sessions).unwrap();
        assert!(watch.changed().unwrap());
        watch.arm(path).unwrap();
        let login = sessions.join("login").unwrap();
        domain.create_scope(&login).unwrap();
        watch.arm(path).unwrap();
        assert!(watch.changed().unwrap());
        domain
            .pin_scope(&login)
            .unwrap()
            .replace_attributes(&[("ready".into(), "1".into())].into())
            .unwrap();
        assert!(watch.changed().unwrap());
        domain.remove_scope(&login).unwrap();
        domain.remove_scope(&sessions).unwrap();
        domain.remove_scope(&uid).unwrap();
        assert!(watch.changed().unwrap());
        watch.arm(path).unwrap();
        domain.create_scope(&uid).unwrap();
        assert!(watch.changed().unwrap());
    }
}
