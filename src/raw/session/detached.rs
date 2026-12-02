//! Mounting with the new mount API (`fsopen`, `fsmount`, `move_mount`), which
//! makes the mount before it is attached anywhere, so the root can be loaded
//! while nobody else can see it.

use std::ffi::CString;
use std::io::{Error as IoError, Result as IoResult};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use nix::mount::MsFlags;

use crate::MountOptions;

const FSOPEN_CLOEXEC: libc::c_uint = 1;
const FSCONFIG_SET_FLAG: libc::c_uint = 0;
const FSCONFIG_SET_STRING: libc::c_uint = 1;
const FSCONFIG_CMD_CREATE: libc::c_uint = 6;
const FSMOUNT_CLOEXEC: libc::c_uint = 1;
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 4;

/// A FUSE filesystem context, or the error that says this process may not
/// mount: `EPERM` without `CAP_SYS_ADMIN` over its mount namespace, `ENOSYS`
/// on kernels older than 5.2.
pub(crate) fn open_context() -> IoResult<OwnedFd> {
    let fd = unsafe { libc::syscall(libc::SYS_fsopen, c"fuse".as_ptr(), FSOPEN_CLOEXEC) };
    if fd < 0 {
        return Err(IoError::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Whether the error from [`open_context`] means "mount another way".
pub(crate) fn cannot_mount(err: &IoError) -> bool {
    matches!(err.raw_os_error(), Some(libc::EPERM | libc::ENOSYS))
}

/// Creates the filesystem served on `fuse_fd` and returns its mount, attached
/// nowhere yet.
pub(crate) fn create(
    context: &OwnedFd,
    options: &MountOptions,
    fuse_fd: RawFd,
) -> IoResult<OwnedFd> {
    let source = options.fs_name.as_deref().unwrap_or("fuse");
    set(context, "source", Some(source))?;
    let built = options.build(fuse_fd);
    for option in built.as_bytes().split(|b| *b == b',') {
        let option = String::from_utf8_lossy(option);
        match option.split_once('=') {
            Some((key, value)) => set(context, key, Some(value))?,
            None => set(context, &option, None)?,
        }
    }
    let flags = options.flags();
    if flags.contains(MsFlags::MS_SYNCHRONOUS) {
        set(context, "sync", None)?;
    }
    if flags.contains(MsFlags::MS_DIRSYNC) {
        set(context, "dirsync", None)?;
    }
    let null = std::ptr::null::<libc::c_char>();
    let created = unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            context.as_raw_fd(),
            FSCONFIG_CMD_CREATE,
            null,
            null,
            0,
        )
    };
    if created < 0 {
        return Err(IoError::last_os_error());
    }
    let fd = unsafe {
        libc::syscall(
            libc::SYS_fsmount,
            context.as_raw_fd(),
            FSMOUNT_CLOEXEC,
            mount_attributes(flags),
        )
    };
    if fd < 0 {
        return Err(IoError::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

fn set(context: &OwnedFd, key: &str, value: Option<&str>) -> IoResult<()> {
    let key = CString::new(key)?;
    let value = value.map(CString::new).transpose()?;
    let (command, value_ptr) = match &value {
        Some(value) => (FSCONFIG_SET_STRING, value.as_ptr()),
        None => (FSCONFIG_SET_FLAG, std::ptr::null()),
    };
    let result = unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            context.as_raw_fd(),
            command,
            key.as_ptr(),
            value_ptr,
            0,
        )
    };
    if result < 0 {
        return Err(IoError::last_os_error());
    }
    Ok(())
}

fn mount_attributes(flags: MsFlags) -> u64 {
    let pairs = [
        (MsFlags::MS_RDONLY, libc::MOUNT_ATTR_RDONLY),
        (MsFlags::MS_NOSUID, libc::MOUNT_ATTR_NOSUID),
        (MsFlags::MS_NODEV, libc::MOUNT_ATTR_NODEV),
        (MsFlags::MS_NOEXEC, libc::MOUNT_ATTR_NOEXEC),
        (MsFlags::MS_NOATIME, libc::MOUNT_ATTR_NOATIME),
        (MsFlags::MS_NODIRATIME, libc::MOUNT_ATTR_NODIRATIME),
    ];
    pairs
        .iter()
        .filter(|(flag, _)| flags.contains(*flag))
        .fold(0, |attrs, (_, attr)| attrs | attr)
}

/// Stats the mount's root from a forked child, so the kernel replaces the
/// root inode it made up, owned by uid 0, with the one the filesystem
/// reports. The child keeps only `mount`: a request a process sends to its
/// own FUSE server is never answered if the server dies meanwhile, and a
/// process still holding `/dev/fuse` would keep the connection from closing.
pub(crate) fn load_root(mount: &OwnedFd) -> IoResult<()> {
    let fd = mount.as_raw_fd();
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(IoError::last_os_error());
    }
    if pid == 0 {
        // Only async-signal-safe calls between fork and _exit.
        unsafe {
            if fd > 3 {
                libc::close_range(3, fd as libc::c_uint - 1, 0);
            }
            libc::close_range(fd as libc::c_uint + 1, libc::c_uint::MAX, 0);
            let mut stat: libc::stat = std::mem::zeroed();
            let code = if libc::fstat(fd, &mut stat) == 0 {
                0
            } else {
                1
            };
            libc::_exit(code);
        }
    }
    let mut status = 0;
    loop {
        if unsafe { libc::waitpid(pid, &mut status, 0) } >= 0 {
            break;
        }
        let err = IoError::last_os_error();
        if err.raw_os_error() != Some(libc::EINTR) {
            return Err(err);
        }
    }
    if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
        return Ok(());
    }
    Err(IoError::other("loading the root of the new mount failed"))
}

/// Attaches the mount at `path`, where it becomes visible.
pub(crate) fn attach(mount: &OwnedFd, path: &Path) -> IoResult<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let result = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            mount.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_FDCWD,
            path.as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH,
        )
    };
    if result < 0 {
        return Err(IoError::last_os_error());
    }
    Ok(())
}
