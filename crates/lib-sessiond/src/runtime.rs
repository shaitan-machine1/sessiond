//! Dedicated runtime tmpfs mounts. Parent paths are administrator-managed.
use std::{
    ffi::{CStr, CString},
    fs::{self, File, OpenOptions},
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::Path,
};

pub const SESSION_RUNTIME_PARENT: &str = "/run/session";
pub const USER_RUNTIME_PARENT: &str = "/run/user";
// These limits are caps, not reservations. Session logs and sockets are ephemeral.
const LOGIN_BYTES: u64 = 64 * 1024 * 1024;
const SHARED_BYTES: u64 = 256 * 1024 * 1024;
const LOGIN_INODES: u32 = 16_384;
const SHARED_INODES: u32 = 65_536;
// The marker lives on the underlying root-owned 0700 mountpoint, never
// on the user-owned tmpfs. tmpfs can be mounted in user namespaces where
// trusted.* xattrs are unavailable even to the privileged mount owner.
const SHARED_MARK: &CStr = c"user.sessiond.mountpoint";

#[derive(Clone, Copy)]
pub enum Runtime<'a> {
    Login(&'a str),
    User(u32),
}
impl Runtime<'_> {
    fn name(self) -> io::Result<CString> {
        Ok(match self {
            Self::Login(sid) => {
                crate::validate_session_id(sid).map_err(io::Error::other)?;
                CString::new(sid).expect("validated SID")
            }
            Self::User(uid) if uid != u32::MAX => CString::new(uid.to_string()).unwrap(),
            Self::User(_) => {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid UID"));
            }
        })
    }
    fn source(self) -> io::Result<CString> {
        let kind = if matches!(self, Self::Login(_)) {
            "login"
        } else {
            "user"
        };
        Ok(CString::new(format!(
            "sessiond-{kind}-{}",
            self.name()?.to_string_lossy()
        ))
        .unwrap())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Instance {
    mount: u64,
    dev: u64,
    ino: u64,
    mounted: bool,
}
impl Instance {
    pub fn is_mounted(self) -> bool {
        self.mounted
    }
    pub fn generation(self) -> String {
        format!("{}:{}:{}", self.mount, self.dev, self.ino)
    }
}

pub struct Parent {
    directory: File,
    mount: u64,
}
fn result(value: libc::c_int) -> io::Result<()> {
    if value >= 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
fn foreign() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "unrecognized runtime mount or mountpoint",
    )
}
fn mount_id(file: &File) -> io::Result<u64> {
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))?;
    info.lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))
        .and_then(|id| id.trim().parse().ok())
        .ok_or_else(|| io::Error::other("runtime descriptor has no mount ID"))
}
fn identity(dir: &File, parent_mount: u64) -> io::Result<Instance> {
    let metadata = dir.metadata()?;
    let mount = mount_id(dir)?;
    Ok(Instance {
        mount,
        dev: metadata.dev(),
        ino: metadata.ino(),
        mounted: mount != parent_mount,
    })
}
fn owned_mount(mountinfo: &str, instance: Instance, parent_mount: u64, source: &str) -> bool {
    mountinfo.lines().any(|line| {
        let Some((left, right)) = line.split_once(" - ") else {
            return false;
        };
        let mut fields = left.split_whitespace();
        let id = fields.next().and_then(|value| value.parse().ok());
        let parent = fields.next().and_then(|value| value.parse().ok());
        let root = fields.nth(1);
        let options = fields.nth(1).unwrap_or_default();
        let mut fs = right.split_whitespace();
        id == Some(instance.mount)
            && parent == Some(parent_mount)
            && root == Some("/")
            && fs.next() == Some("tmpfs")
            && fs.next() == Some(source)
            && options.split(',').any(|opt| opt == "nodev")
            && options.split(',').any(|opt| opt == "nosuid")
    })
}

impl Parent {
    /// Read-only parent lookup for PAM namespace verification after the bus
    /// reply, without waiting on another process's filesystem lock.
    pub fn read(path: &Path) -> io::Result<Self> {
        Self::open(path, false, false)
    }

    /// A short, process-shared lock only for runtime namespace operations, not
    /// for lifetime of a login, D-Bus calls, or draining a cgroup.
    pub fn lock(path: &Path, create: bool) -> io::Result<Self> {
        Self::open(path, create, true)
    }

    fn open(path: &Path, create: bool, lock: bool) -> io::Result<Self> {
        let open = || {
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY)
                .open(path)
        };
        let directory = match open() {
            Ok(dir) => dir,
            Err(e) if create && e.kind() == io::ErrorKind::NotFound => {
                use std::os::unix::fs::DirBuilderExt;
                let created = match fs::DirBuilder::new().mode(0o755).create(path) {
                    Ok(()) => true,
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
                    Err(e) => return Err(e),
                };
                let dir = open()?;
                if created {
                    dir.set_permissions(fs::Permissions::from_mode(0o755))?;
                }
                dir
            }
            Err(e) => return Err(e),
        };
        if lock {
            loop {
                // SAFETY: directory remains open until the lock guard is dropped.
                match result(unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX) }) {
                    Ok(()) => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        let mount = mount_id(&directory)?;
        Ok(Self { directory, mount })
    }
    fn fd(&self) -> libc::c_int {
        self.directory.as_raw_fd()
    }
    fn path(&self, name: &CStr) -> CString {
        CString::new(format!(
            "/proc/self/fd/{}/{}",
            self.fd(),
            name.to_string_lossy()
        ))
        .unwrap()
    }
    fn child(&self, name: &CStr) -> io::Result<File> {
        // SAFETY: live directory descriptor and checked single-component name.
        let fd = unsafe {
            libc::openat(
                self.fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            )
        };
        result(fd)?;
        Ok(unsafe { File::from_raw_fd(fd) })
    }
    pub fn entries(&self) -> io::Result<Vec<String>> {
        fs::read_dir(format!("/proc/self/fd/{}", self.fd()))?
            .filter_map(|entry| match entry {
                Ok(entry) => entry.file_name().into_string().ok().map(Ok),
                Err(e) => Some(Err(e)),
            })
            .collect()
    }
    pub fn inspect(&self, runtime: Runtime<'_>) -> io::Result<Option<Instance>> {
        let dir = match self.child(&runtime.name()?) {
            Ok(dir) => dir,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let instance = identity(&dir, self.mount)?;
        if instance.mounted {
            let info = fs::read_to_string("/proc/self/mountinfo")?;
            if !owned_mount(
                &info,
                instance,
                self.mount,
                &runtime.source()?.to_string_lossy(),
            ) {
                return Err(foreign());
            }
        } else if dir.metadata()?.uid() != 0 || dir.metadata()?.mode() & 0o7777 != 0o700 {
            return Err(foreign());
        } else if matches!(runtime, Runtime::User(_)) {
            let mut mark = 0u8;
            // SAFETY: open descriptor, valid name and one-byte output buffer.
            let size = unsafe {
                libc::fgetxattr(
                    dir.as_raw_fd(),
                    SHARED_MARK.as_ptr(),
                    (&mut mark as *mut u8).cast(),
                    1,
                )
            };
            if size != 1 || mark != 1 {
                return Err(foreign());
            }
        }
        Ok(Some(instance))
    }
    pub fn available(&self, runtime: Runtime<'_>, uid: u32, gid: u32) -> io::Result<bool> {
        let Some(instance) = self.inspect(runtime)? else {
            return Ok(false);
        };
        if !instance.mounted {
            return Ok(false);
        }
        let dir = self.child(&runtime.name()?)?;
        let mode = dir.metadata()?;
        if identity(&dir, self.mount)? != instance
            || mode.uid() != uid
            || mode.gid() != gid
            || mode.mode() & 0o7777 != 0o700
        {
            return Err(foreign());
        }
        Ok(true)
    }
    pub fn create(&self, runtime: Runtime<'_>, uid: u32, gid: u32) -> io::Result<Instance> {
        let name = runtime.name()?;
        let source = runtime.source()?;
        let path = self.path(&name);
        // Never adopt an existing login allocation, even if empty.
        result(unsafe { libc::mkdirat(self.fd(), name.as_ptr(), 0o700) })?;
        let (bytes, inodes) = match runtime {
            Runtime::Login(_) => (LOGIN_BYTES, LOGIN_INODES),
            Runtime::User(_) => (SHARED_BYTES, SHARED_INODES),
        };
        let options = CString::new(format!(
            "uid={uid},gid={gid},mode=0700,size={bytes},nr_inodes={inodes}"
        ))
        .unwrap();
        let mount = (|| {
            let dir = self.child(&name)?;
            dir.set_permissions(fs::Permissions::from_mode(0o700))?;
            if matches!(runtime, Runtime::User(_)) {
                result(unsafe {
                    libc::fsetxattr(
                        dir.as_raw_fd(),
                        SHARED_MARK.as_ptr(),
                        [1u8].as_ptr().cast(),
                        1,
                        libc::XATTR_CREATE,
                    )
                })?;
            }
            // SAFETY: arguments are NUL terminated; mountpoint is under the pinned trusted parent.
            result(unsafe {
                libc::mount(
                    source.as_ptr(),
                    path.as_ptr(),
                    c"tmpfs".as_ptr(),
                    libc::MS_NODEV | libc::MS_NOSUID,
                    options.as_ptr().cast(),
                )
            })
        })();
        if let Err(error) = mount {
            let _ = self.rmdir(&name);
            return Err(error);
        }
        let checked = self
            .inspect(runtime)
            .and_then(|instance| instance.filter(|value| value.mounted).ok_or_else(foreign));
        if checked.is_err() {
            // This instance was mounted by the successful syscall above while
            // the trusted parent was locked. Leave it for recovery on failure.
            let _ = result(unsafe { libc::umount2(path.as_ptr(), libc::UMOUNT_NOFOLLOW) })
                .and_then(|_| self.rmdir(&name));
        }
        checked
    }
    pub fn ensure_user(&self, uid: u32, gid: u32) -> io::Result<()> {
        let runtime = Runtime::User(uid);
        if self.available(runtime, uid, gid)? {
            return Ok(());
        }
        if let Some(instance) = self.inspect(runtime)? {
            self.remove(runtime, instance)?;
        }
        self.create(runtime, uid, gid)?;
        if !self.available(runtime, uid, gid)? {
            return Err(foreign());
        }
        Ok(())
    }
    fn rmdir(&self, name: &CStr) -> io::Result<()> {
        result(unsafe { libc::unlinkat(self.fd(), name.as_ptr(), libc::AT_REMOVEDIR) })
    }
    pub fn remove(&self, runtime: Runtime<'_>, expected: Instance) -> io::Result<()> {
        match self.inspect(runtime)? {
            None => return Ok(()),
            Some(instance) if instance == expected => (),
            Some(_) => return Err(foreign()),
        }
        let name = runtime.name()?;
        if expected.mounted {
            let path = self.path(&name);
            // No descriptor into the child remains open here. A normal
            // unmount preserves busy mounts and never descends into contents.
            result(unsafe { libc::umount2(path.as_ptr(), libc::UMOUNT_NOFOLLOW) })?;
            if self
                .inspect(runtime)?
                .is_none_or(|instance| instance.mounted)
            {
                return Err(foreign());
            }
        }
        self.rmdir(&name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_only_the_expected_direct_mount() {
        let line = "31 7 0:23 / /run/user/42 rw,nosuid,nodev - tmpfs sessiond-user-42 rw,size=123k";
        let mounted = Instance {
            mount: 31,
            dev: 0,
            ino: 0,
            mounted: true,
        };
        assert!(owned_mount(line, mounted, 7, "sessiond-user-42"));
        assert!(!owned_mount(line, mounted, 8, "sessiond-user-42"));
        assert!(!owned_mount(line, mounted, 7, "sessiond-user-43"));
        assert!(!owned_mount(
            &line.replace(" / /run", " /sub /run"),
            mounted,
            7,
            "sessiond-user-42"
        ));
        assert!(!owned_mount(
            &line.replace(",nodev", ""),
            mounted,
            7,
            "sessiond-user-42"
        ));
    }
    #[test]
    fn trusts_parent_symlinks_but_not_shared_children() {
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real");
        fs::create_dir(&real).unwrap();
        let path = root.path().join("parent");
        std::os::unix::fs::symlink(&real, &path).unwrap();
        let parent = Parent::lock(&path, false).unwrap();
        assert!(parent.inspect(Runtime::User(42)).unwrap().is_none());
        std::os::unix::fs::symlink(&real, real.join("42")).unwrap();
        assert!(parent.inspect(Runtime::User(42)).is_err());
    }
}
