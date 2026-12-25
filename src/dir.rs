//! Open directories: a handle that keeps referring to the same directory when
//! it is renamed, for servers whose clients hold directory handles.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use rustix::fs::Mode;

use crate::sys;
use crate::volume::{DirCtx, components, metadata_from_statx, qino, to_timespec};
use crate::xattr::child_loc;
use crate::{DirEntry, Inner, Metadata, Volume};

/// An open directory of a [`Volume`]. It follows the directory through
/// renames, like an open file descriptor.
pub struct Dir {
    pub(crate) inner: Arc<Inner>,
    ctx: DirCtx,
}

impl Volume {
    /// Open the directory `path` (`""` for the root). Fails with `ENOTDIR`
    /// if it is not a directory (a symlink to a directory included).
    pub fn open_dir(&self, path: impl AsRef<Path>) -> io::Result<Dir> {
        let comps = components(path.as_ref())?;
        let walked = self.inner.walk(&comps)?;
        // walk() gives an O_PATH handle; listing and f*xattr need a real one.
        let fd = sys::open_dir_read(walked.fd.as_fd())?;
        Ok(Dir {
            inner: self.inner.clone(),
            ctx: DirCtx {
                fd,
                iv: walked.iv,
                is_root: walked.is_root,
            },
        })
    }
}

impl Dir {
    pub(crate) fn raw_fd(&self) -> BorrowedFd<'_> {
        self.ctx.fd.as_fd()
    }

    /// The entries, as [`Volume::read_dir`] lists them.
    pub fn read_dir(&self) -> io::Result<Vec<DirEntry>> {
        self.inner.read_dir_ctx(&self.ctx)
    }

    /// Metadata of the directory.
    pub fn metadata(&self) -> io::Result<Metadata> {
        let st = sys::fstatx(self.raw_fd())?;
        Ok(metadata_from_statx(&st, st.stx_size))
    }

    /// Whether this is the root directory of the volume.
    pub fn is_root(&self) -> bool {
        self.ctx.is_root
    }

    /// Set access and/or modification time. `None` leaves a time unchanged.
    pub fn set_times(
        &self,
        accessed: Option<SystemTime>,
        modified: Option<SystemTime>,
    ) -> io::Result<()> {
        set_times_fd(&self.inner, self.raw_fd(), accessed, modified)
    }

    /// chmod.
    pub fn set_permissions(&self, mode: u32) -> io::Result<()> {
        set_permissions_fd(&self.inner, self.raw_fd(), mode)
    }

    /// Read the extended attribute `attr` of the entry `name` of this
    /// directory, without following a symlink there.
    pub fn get_child_xattr(
        &self,
        name: impl AsRef<OsStr>,
        attr: impl AsRef<OsStr>,
    ) -> io::Result<Vec<u8>> {
        let cname = self.child_cname(name.as_ref())?;
        self.inner
            .xattr_get(&child_loc(self.raw_fd(), &cname), attr.as_ref())
    }

    /// Names of the extended attributes of the entry `name`.
    pub fn list_child_xattr(&self, name: impl AsRef<OsStr>) -> io::Result<Vec<OsString>> {
        let cname = self.child_cname(name.as_ref())?;
        self.inner.xattr_list(&child_loc(self.raw_fd(), &cname))
    }

    fn child_cname(&self, name: &OsStr) -> io::Result<Vec<u8>> {
        let name = name.as_bytes();
        if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') {
            return Err(sys::err(rustix::io::Errno::INVAL));
        }
        self.inner.enc_child(&self.ctx, name)
    }
}

impl std::fmt::Debug for Dir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let key = sys::fstatx(self.raw_fd()).ok().map(|st| qino(&st));
        f.debug_struct("Dir")
            .field("inode", &key)
            .field("is_root", &self.ctx.is_root)
            .finish()
    }
}

pub(crate) fn set_times_fd(
    inner: &Inner,
    fd: BorrowedFd<'_>,
    accessed: Option<SystemTime>,
    modified: Option<SystemTime>,
) -> io::Result<()> {
    inner.check_writable()?;
    let times = rustix::fs::Timestamps {
        last_access: to_timespec(accessed),
        last_modification: to_timespec(modified),
    };
    sys::retry(|| rustix::fs::futimens(fd, &times))
}

pub(crate) fn set_permissions_fd(inner: &Inner, fd: BorrowedFd<'_>, mode: u32) -> io::Result<()> {
    inner.check_writable()?;
    sys::retry(|| rustix::fs::fchmod(fd, Mode::from_raw_mode(mode & 0o7777)))
}
