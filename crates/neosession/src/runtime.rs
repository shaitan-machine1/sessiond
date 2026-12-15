use rustix::{
    fs::{self as at, AtFlags, FlockOperation, Mode, OFlags, ResolveFlags},
    io::Errno,
    process::{Gid, Uid},
};
use std::{
    fs::File,
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Component, Path},
};

fn unsafe_path(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

pub(crate) fn generation(directory: &File) -> io::Result<String> {
    let stat = directory.metadata()?;
    Ok(format!("{}:{}", stat.dev(), stat.ino()))
}

pub(crate) fn lock_root(path: &Path, create: bool) -> io::Result<File> {
    if !path.is_absolute() || path.file_name().is_none() {
        return Err(unsafe_path("expected an absolute runtime root below /"));
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut directory = File::open("/")?;
    let mut components = path.components().peekable();
    assert_eq!(components.next(), Some(Component::RootDir));
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            return Err(unsafe_path("invalid runtime root component"));
        };
        let final_component = components.peek().is_none();
        directory = match at::openat(&directory, name, flags, Mode::empty()) {
            Ok(fd) => fd.into(),
            Err(Errno::NOENT) if create && final_component => {
                // The only writable ancestor allowed is root-owned and sticky.
                let created = match at::mkdirat(&directory, name, Mode::from_raw_mode(0o755)) {
                    Ok(()) => true,
                    Err(Errno::EXIST) => false,
                    Err(error) => return Err(error.into()),
                };
                let dir: File = at::openat(&directory, name, flags, Mode::empty())?.into();
                if created {
                    at::fchmod(&dir, Mode::from_raw_mode(0o755))?;
                }
                dir
            }
            Err(error) => return Err(error.into()),
        };
        let stat = directory.metadata()?;
        if stat.uid() != 0
            || stat.nlink() == 0
            || stat.mode() & 0o022 != 0 && (final_component || stat.mode() & 0o1000 == 0)
        {
            return Err(unsafe_path("runtime root has an unsafe owner or mode"));
        }
    }
    loop {
        match at::flock(&directory, FlockOperation::LockExclusive) {
            Ok(()) => return Ok(directory),
            Err(Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

fn child(parent: &File, name: &Path) -> io::Result<File> {
    Ok(at::openat2(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH,
    )?
    .into())
}

pub(crate) fn create(parent: &File, sid: &str) -> io::Result<File> {
    at::mkdirat(parent, sid, Mode::from_raw_mode(0o700))?;
    match child(parent, Path::new(sid)) {
        Ok(dir) => Ok(dir),
        Err(error) => {
            let _ = at::unlinkat(parent, sid, AtFlags::REMOVEDIR);
            Err(error)
        }
    }
}

pub(crate) fn grant(directory: &File, uid: u32, gid: u32) -> io::Result<()> {
    at::fchmod(directory, Mode::from_raw_mode(0o700))?;
    at::fchown(
        directory,
        Some(Uid::from_raw(uid)),
        Some(Gid::from_raw(gid)),
    )?;
    Ok(())
}

pub(crate) fn verify(
    parent: &File,
    sid: &str,
    uid: u32,
    expected: Option<&str>,
) -> io::Result<Option<File>> {
    let dir = match child(parent, Path::new(sid)) {
        Ok(dir) => dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let owner = dir.metadata()?.uid();
    if expected != Some(generation(&dir)?.as_str()) || (owner != uid && owner != 0) {
        return Err(unsafe_path("unrecognized Neosession runtime directory"));
    }
    Ok(Some(dir))
}

pub(crate) fn remove(parent: &File, sid: &str, dir: File) -> io::Result<()> {
    // Restrict new traversal while draining the already unpopulated session's
    // files. Existing descriptors aren't revoked by changing the root owner.
    at::fchown(&dir, Some(Uid::ROOT), Some(Gid::ROOT))?;
    at::fchmod(&dir, Mode::from_raw_mode(0o700))?;
    remove_contents(&dir, 0)?;
    at::unlinkat(parent, sid, AtFlags::REMOVEDIR)?;
    Ok(())
}

fn remove_contents(dir: &File, depth: usize) -> io::Result<()> {
    if depth == 128 {
        return Err(io::Error::other(
            "Neosession runtime directory nesting limit exceeded",
        ));
    }
    for entry in std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))? {
        let entry = entry?;
        let name = entry.file_name();
        let flags = match child(dir, Path::new(&name)) {
            Ok(subdir) => {
                remove_contents(&subdir, depth + 1)?;
                AtFlags::REMOVEDIR
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error)
                if [Errno::NOTDIR, Errno::LOOP]
                    .iter()
                    .any(|&e| error.raw_os_error() == Some(e.raw_os_error())) =>
            {
                AtFlags::empty()
            }
            Err(error) => return Err(error),
        };
        match at::unlinkat(dir, &name, flags) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn refuses_unknown_generation_and_does_not_follow_links() {
        let temp = tempfile::tempdir().unwrap();
        let root = File::open(temp.path()).unwrap();
        let uid = root.metadata().unwrap().uid();
        let dir = create(&root, "sid").unwrap();
        assert!(create(&root, "sid").is_err());
        assert!(verify(&root, "sid", uid, None).is_err());
        assert!(verify(&root, "sid", uid, Some("0:0")).is_err());
        let id = generation(&dir).unwrap();
        let sentinel = temp.path().join("keep");
        std::fs::write(&sentinel, "outside").unwrap();
        let path = temp.path().join("sid");
        symlink(&sentinel, path.join("foreign")).unwrap();
        std::fs::create_dir(path.join("sub")).unwrap();
        std::fs::write(path.join("sub/file"), "inside").unwrap();
        let dir = verify(&root, "sid", uid, Some(&id)).unwrap().unwrap();
        remove_contents(&dir, 0).unwrap();
        assert_eq!(std::fs::read_dir(path).unwrap().count(), 0);
        assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "outside");
    }
}
