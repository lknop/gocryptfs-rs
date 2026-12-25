//! Thin helpers over the `*at()` system calls. Every path below the volume
//! root is resolved one component at a time with `O_NOFOLLOW`, like the Go
//! reference does with `openat` and friends, so a symlink in the ciphertext
//! directory can never redirect an operation outside of it.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::sync::Once;

use rustix::fs::{AtFlags, FallocateFlags, Mode, OFlags, Statx, StatxFlags};
use rustix::io::Errno;

pub(crate) fn err(e: Errno) -> io::Error {
    io::Error::from(e)
}

/// Retry a syscall on EINTR.
pub(crate) fn retry<T>(mut f: impl FnMut() -> rustix::io::Result<T>) -> io::Result<T> {
    loop {
        match f() {
            Err(Errno::INTR) => continue,
            r => return r.map_err(err),
        }
    }
}

pub(crate) fn openat(
    dirfd: BorrowedFd<'_>,
    name: &[u8],
    flags: OFlags,
    mode: u32,
) -> io::Result<OwnedFd> {
    retry(|| {
        rustix::fs::openat(
            dirfd,
            name,
            flags | OFlags::CLOEXEC,
            Mode::from_raw_mode(mode),
        )
    })
}

/// Open a directory below `dirfd` as an `O_PATH` handle, refusing symlinks.
pub(crate) fn open_dir_path(dirfd: BorrowedFd<'_>, name: &[u8]) -> io::Result<OwnedFd> {
    match openat(
        dirfd,
        name,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        0,
    ) {
        Err(e) if e.raw_os_error() == Some(Errno::LOOP.raw_os_error()) => Err(err(Errno::NOTDIR)),
        r => r,
    }
}

/// Open the directory `dirfd` refers to (possibly an `O_PATH` handle) for
/// reading its entries.
pub(crate) fn open_dir_read(dirfd: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    openat(dirfd, b".", OFlags::RDONLY | OFlags::DIRECTORY, 0)
}

/// Read a small file below `dirfd` without following symlinks. Reads at most
/// `max + 1` bytes so callers can detect oversized files.
pub(crate) fn read_small_file(
    dirfd: BorrowedFd<'_>,
    name: &[u8],
    max: usize,
) -> io::Result<Vec<u8>> {
    let fd = openat(
        dirfd,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        0,
    )?;
    let mut buf = vec![0u8; max + 1];
    let n = pread_full(fd.as_fd(), &mut buf, 0)?;
    buf.truncate(n);
    Ok(buf)
}

/// Create `name` below `dirfd` exclusively and write `data` to it.
/// On a write error the incomplete file is deleted.
pub(crate) fn write_new_file(
    dirfd: BorrowedFd<'_>,
    name: &[u8],
    data: &[u8],
    mode: u32,
    fsync: bool,
) -> io::Result<()> {
    let fd = openat(
        dirfd,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW,
        mode,
    )?;
    let res = pwrite_all(fd.as_fd(), data, 0).and_then(|_| {
        if fsync {
            retry(|| rustix::fs::fsync(&fd))
        } else {
            Ok(())
        }
    });
    drop(fd);
    if res.is_err() {
        let _ = unlinkat(dirfd, name, AtFlags::empty());
    }
    res
}

pub(crate) fn unlinkat(dirfd: BorrowedFd<'_>, name: &[u8], flags: AtFlags) -> io::Result<()> {
    retry(|| rustix::fs::unlinkat(dirfd, name, flags))
}

/// `statx` without following symlinks. An empty `name` stats `dirfd` itself.
pub(crate) fn statx_at(dirfd: BorrowedFd<'_>, name: &[u8]) -> io::Result<Statx> {
    let mut flags = AtFlags::SYMLINK_NOFOLLOW;
    if name.is_empty() {
        flags |= AtFlags::EMPTY_PATH;
    }
    retry(|| {
        rustix::fs::statx(
            dirfd,
            name,
            flags,
            StatxFlags::BASIC_STATS | StatxFlags::BTIME,
        )
    })
}

pub(crate) fn fstatx(fd: BorrowedFd<'_>) -> io::Result<Statx> {
    statx_at(fd, b"")
}

/// `pread` until `buf` is full or EOF. Returns the number of bytes read.
pub(crate) fn pread_full(fd: BorrowedFd<'_>, buf: &mut [u8], off: u64) -> io::Result<usize> {
    let mut done = 0;
    while done < buf.len() {
        let n = retry(|| rustix::io::pread(fd, &mut buf[done..], off + done as u64))?;
        if n == 0 {
            break;
        }
        done += n;
    }
    Ok(done)
}

pub(crate) fn pwrite_all(fd: BorrowedFd<'_>, buf: &[u8], off: u64) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        let n = retry(|| rustix::io::pwrite(fd, &buf[done..], off + done as u64))?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "pwrite wrote 0 bytes",
            ));
        }
        done += n;
    }
    Ok(())
}

static PREALLOC_WARN: Once = Once::new();

/// Preallocate space with `FALLOC_FL_KEEP_SIZE` so that running out of space
/// cannot leave a partially written block. Filesystems that do not support
/// fallocate are tolerated, as in `syscallcompat.EnospcPrealloc`.
pub(crate) fn prealloc(fd: BorrowedFd<'_>, off: u64, len: u64) -> io::Result<()> {
    match retry(|| rustix::fs::fallocate(fd, FallocateFlags::KEEP_SIZE, off, len)) {
        Err(e) if e.raw_os_error() == Some(Errno::OPNOTSUPP.raw_os_error()) => {
            PREALLOC_WARN.call_once(|| {
                log::warn!(
                    "The underlying filesystem does not support fallocate(2). gocryptfs-rs will continue \
                     working but is no longer resistant against out-of-space errors."
                )
            });
            Ok(())
        }
        r => r,
    }
}

/// `/proc/self/fd/N` or `/proc/self/fd/N/name`, used for operations that
/// have no `*at()` variant (xattrs, chmod on `O_PATH` handles).
pub(crate) fn proc_path(fd: BorrowedFd<'_>, name: &[u8]) -> CString {
    let mut p = format!("/proc/self/fd/{}", fd.as_raw_fd()).into_bytes();
    if !name.is_empty() {
        p.push(b'/');
        p.extend_from_slice(name);
    }
    CString::new(p).expect("names never contain NUL")
}

/// Is `e` the given errno?
pub(crate) fn is(e: &io::Error, errno: Errno) -> bool {
    e.raw_os_error() == Some(errno.raw_os_error())
}
