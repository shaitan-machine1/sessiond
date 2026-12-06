//! Open the administrator-managed runtime parent, accepting trusted symlinks.
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path};

fn validate_directory(directory: &File, allow_sticky: bool) -> io::Result<()> {
    let metadata = directory.metadata()?;
    if !metadata.is_dir()
        || metadata.uid() != 0
        || metadata.nlink() == 0
        || (metadata.mode() & 0o022 != 0 && !(allow_sticky && metadata.mode() & 0o1000 != 0))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe lifecycle directory ownership/mode",
        ));
    }
    Ok(())
}
pub(crate) fn open_parent(path: &Path, create: bool) -> io::Result<File> {
    const MODE: u32 = 0o755;
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "lifecycle path must be absolute",
        ));
    }
    let mut directory = File::open("/")?;
    for component in path.components() {
        let name = match component {
            Component::RootDir => continue,
            Component::Normal(name) => name.to_str().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "non-UTF8 lifecycle path")
            })?,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unsafe lifecycle path component",
                ));
            }
        };
        validate_directory(&directory, true)?;
        let name =
            CString::new(name).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        directory = match open_directory_at(&directory, &name) {
            Ok(dir) => dir,
            Err(e) if create && e.kind() == io::ErrorKind::NotFound => {
                // SAFETY: pinned directory, validated relative C name.
                let created =
                    unsafe { libc::mkdirat(directory.as_raw_fd(), name.as_ptr(), MODE) } == 0;
                if !created {
                    let e = io::Error::last_os_error();
                    if e.kind() != io::ErrorKind::AlreadyExists {
                        return Err(e);
                    }
                }
                let opened = open_directory_at(&directory, &name)?;
                validate_directory(&opened, true)?;
                if created {
                    opened.set_permissions(std::fs::Permissions::from_mode(MODE))?;
                }
                opened
            }
            Err(e) => return Err(e),
        };
        validate_directory(&directory, true)?;
    }
    validate_directory(&directory, false)?;
    Ok(directory)
}
pub(crate) fn open_directory_at(directory: &File, name: &std::ffi::CStr) -> io::Result<File> {
    // SAFETY: live directory, valid C name and checked return value.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful openat transferred fresh ownership.
    Ok(unsafe { File::from_raw_fd(fd) })
}
