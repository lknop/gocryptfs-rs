//! Extended attributes. Names are encrypted like file names (with a fixed IV)
//! and stored as `user.gocryptfs.<name>`; values are encrypted like a content
//! block. POSIX ACLs are passed through unencrypted. Follows
//! `internal/fusefrontend/node_xattr.go` and `root_node.go`.
//!
//! The same operations exist on a path ([`Volume`]), an open file
//! ([`File`]) and an open directory ([`Dir`]).

use std::ffi::{CString, OsStr, OsString};
use std::io;
use std::os::fd::BorrowedFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

use rustix::io::Errno;

use crate::sys::{self, err, is};
use crate::volume::Target;
use crate::{Dir, File, Inner, Volume};

const STORE_PREFIX: &str = "user.gocryptfs.";
const CAPABILITY: &[u8] = b"security.capability";

fn is_acl(name: &[u8]) -> bool {
    name == b"system.posix_acl_access" || name == b"system.posix_acl_default"
}

/// Flags for `set_xattr`.
#[derive(Clone, Copy, Debug, Default)]
pub struct XattrFlags {
    /// Fail with `EEXIST` if the attribute exists (`XATTR_CREATE`).
    pub create: bool,
    /// Fail with `ENODATA` if the attribute does not exist (`XATTR_REPLACE`).
    pub replace: bool,
}

/// Where the ciphertext attributes live.
pub(crate) enum Loc<'a> {
    /// A `/proc/self/fd/<dirfd>/<cname>` path, used with the l*xattr calls so
    /// that a symlink itself is meant, never its target.
    Path(CString),
    /// An open (not `O_PATH`) file or directory, used with the f*xattr calls.
    Fd(BorrowedFd<'a>),
}

/// `/proc/self/fd/<dirfd>/<cname>`, or `.../.` for the root.
fn target_loc(t: &Target) -> Loc<'static> {
    let (dirfd, cname) = t.at();
    Loc::Path(sys::proc_path(
        dirfd,
        if cname.is_empty() { b"." } else { cname },
    ))
}

pub(crate) fn child_loc(dirfd: BorrowedFd<'_>, cname: &[u8]) -> Loc<'static> {
    Loc::Path(sys::proc_path(dirfd, cname))
}

fn cstr(name: &[u8]) -> io::Result<CString> {
    CString::new(name).map_err(|_| err(Errno::INVAL))
}

impl Loc<'_> {
    fn get(&self, name: &[u8]) -> io::Result<Vec<u8>> {
        let name = cstr(name)?;
        loop {
            let size = sys::retry(|| match self {
                Loc::Path(p) => rustix::fs::lgetxattr_query(p.as_c_str(), name.as_c_str()),
                Loc::Fd(fd) => rustix::fs::fgetxattr_query(fd, name.as_c_str()),
            })?;
            let mut buf = vec![0u8; size];
            let r = sys::retry(|| match self {
                Loc::Path(p) => rustix::fs::lgetxattr(p.as_c_str(), name.as_c_str(), &mut buf[..]),
                Loc::Fd(fd) => rustix::fs::fgetxattr(fd, name.as_c_str(), &mut buf[..]),
            });
            match r {
                Ok(n) => {
                    buf.truncate(n);
                    return Ok(buf);
                }
                // Grew in between.
                Err(e) if is(&e, Errno::RANGE) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn set(&self, name: &[u8], value: &[u8], flags: rustix::fs::XattrFlags) -> io::Result<()> {
        let name = cstr(name)?;
        sys::retry(|| match self {
            Loc::Path(p) => rustix::fs::lsetxattr(p.as_c_str(), name.as_c_str(), value, flags),
            Loc::Fd(fd) => rustix::fs::fsetxattr(fd, name.as_c_str(), value, flags),
        })
    }

    fn remove(&self, name: &[u8]) -> io::Result<()> {
        let name = cstr(name)?;
        sys::retry(|| match self {
            Loc::Path(p) => rustix::fs::lremovexattr(p.as_c_str(), name.as_c_str()),
            Loc::Fd(fd) => rustix::fs::fremovexattr(fd, name.as_c_str()),
        })
    }

    fn list(&self) -> io::Result<Vec<u8>> {
        loop {
            let size = sys::retry(|| match self {
                Loc::Path(p) => rustix::fs::llistxattr_query(p.as_c_str()),
                Loc::Fd(fd) => rustix::fs::flistxattr_query(fd),
            })?;
            let mut buf = vec![0u8; size];
            let r = sys::retry(|| match self {
                Loc::Path(p) => rustix::fs::llistxattr(p.as_c_str(), &mut buf[..]),
                Loc::Fd(fd) => rustix::fs::flistxattr(fd, &mut buf[..]),
            });
            match r {
                Ok(n) => {
                    buf.truncate(n);
                    return Ok(buf);
                }
                Err(e) if is(&e, Errno::RANGE) => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

impl Inner {
    fn encrypt_xattr_name(&self, name: &[u8]) -> io::Result<Vec<u8>> {
        let c = self.names.encrypt_xattr_name(name)?;
        Ok(format!("{STORE_PREFIX}{c}").into_bytes())
    }

    fn decrypt_xattr_value(&self, cdata: &[u8]) -> io::Result<Vec<u8>> {
        if cdata.is_empty() {
            return Ok(Vec::new());
        }
        if let Ok(v) = self.content.decrypt_block(cdata, 0, None) {
            return Ok(v);
        }
        // Old filesystems stored xattr values base64-encoded.
        if let Some(raw) = self.names.b64_decode(cdata)
            && let Ok(v) = self.content.decrypt_block(&raw, 0, None)
        {
            return Ok(v);
        }
        log::warn!("GetXAttr: could not decrypt value");
        Err(err(Errno::IO))
    }

    pub(crate) fn xattr_get(&self, loc: &Loc<'_>, name: &OsStr) -> io::Result<Vec<u8>> {
        let name = name.as_bytes();
        // Like a gocryptfs mount without -suid.
        if name == CAPABILITY {
            return Err(err(Errno::OPNOTSUPP));
        }
        if is_acl(name) {
            return loc.get(name);
        }
        let cname = self.encrypt_xattr_name(name).map_err(|_| err(Errno::IO))?;
        let cdata = loc.get(&cname)?;
        self.decrypt_xattr_value(&cdata)
    }

    pub(crate) fn xattr_set(
        &self,
        loc: &Loc<'_>,
        name: &OsStr,
        value: &[u8],
        flags: XattrFlags,
    ) -> io::Result<()> {
        self.check_writable()?;
        let name = name.as_bytes();
        let mut f = rustix::fs::XattrFlags::empty();
        if flags.create {
            f |= rustix::fs::XattrFlags::CREATE;
        }
        if flags.replace {
            f |= rustix::fs::XattrFlags::REPLACE;
        }
        if is_acl(name) {
            return loc.set(name, value, f);
        }
        let cdata = if value.is_empty() {
            Vec::new()
        } else {
            self.content.encrypt_block(value, 0, None)
        };
        let cname = self
            .encrypt_xattr_name(name)
            .map_err(|_| err(Errno::INVAL))?;
        loc.set(&cname, &cdata, f)
    }

    pub(crate) fn xattr_remove(&self, loc: &Loc<'_>, name: &OsStr) -> io::Result<()> {
        self.check_writable()?;
        let name = name.as_bytes();
        let cname = if is_acl(name) {
            name.to_vec()
        } else {
            self.encrypt_xattr_name(name)
                .map_err(|_| err(Errno::INVAL))?
        };
        loc.remove(&cname)
    }

    pub(crate) fn xattr_list(&self, loc: &Loc<'_>) -> io::Result<Vec<OsString>> {
        let raw = loc.list()?;
        let mut out = Vec::new();
        for cname in raw.split(|&b| b == 0).filter(|n| !n.is_empty()) {
            if is_acl(cname) {
                out.push(OsString::from_vec(cname.to_vec()));
                continue;
            }
            let Some(enc) = cname.strip_prefix(STORE_PREFIX.as_bytes()) else {
                continue;
            };
            match self.names.decrypt_xattr_name(enc) {
                Ok(name) if is_acl(&name) => {
                    log::warn!(
                        "ListXAttr: ignoring deprecated encrypted ACL {:?}",
                        String::from_utf8_lossy(cname)
                    );
                }
                Ok(name) => out.push(OsString::from_vec(name)),
                Err(e) => log::warn!(
                    "ListXAttr: invalid xattr name {:?}: {e}",
                    String::from_utf8_lossy(cname)
                ),
            }
        }
        Ok(out)
    }
}

impl Volume {
    /// Read the extended attribute `name`. `ENODATA` if it does not exist.
    pub fn get_xattr(
        &self,
        path: impl AsRef<Path>,
        name: impl AsRef<OsStr>,
    ) -> io::Result<Vec<u8>> {
        // Keep the target alive: its fd is part of the /proc path.
        let t = self.inner.target(path.as_ref())?;
        let loc = target_loc(&t);
        self.inner.xattr_get(&loc, name.as_ref())
    }

    /// Set the extended attribute `name` to `value`.
    pub fn set_xattr(
        &self,
        path: impl AsRef<Path>,
        name: impl AsRef<OsStr>,
        value: &[u8],
        flags: XattrFlags,
    ) -> io::Result<()> {
        self.inner.check_writable()?;
        // Keep the target alive: its fd is part of the /proc path.
        let t = self.inner.target(path.as_ref())?;
        let loc = target_loc(&t);
        self.inner.xattr_set(&loc, name.as_ref(), value, flags)
    }

    /// Remove the extended attribute `name`.
    pub fn remove_xattr(&self, path: impl AsRef<Path>, name: impl AsRef<OsStr>) -> io::Result<()> {
        self.inner.check_writable()?;
        // Keep the target alive: its fd is part of the /proc path.
        let t = self.inner.target(path.as_ref())?;
        let loc = target_loc(&t);
        self.inner.xattr_remove(&loc, name.as_ref())
    }

    /// Names of the extended attributes of `path`. Attributes that do not
    /// decrypt are skipped with a warning.
    pub fn list_xattr(&self, path: impl AsRef<Path>) -> io::Result<Vec<OsString>> {
        // Keep the target alive: its fd is part of the /proc path.
        let t = self.inner.target(path.as_ref())?;
        let loc = target_loc(&t);
        self.inner.xattr_list(&loc)
    }
}

/// Extended attributes of the open file or directory itself; they follow it
/// through renames.
macro_rules! fd_xattrs {
    ($t:ty) => {
        impl $t {
            /// Read the extended attribute `name`. `ENODATA` if it does not exist.
            pub fn get_xattr(&self, name: impl AsRef<OsStr>) -> io::Result<Vec<u8>> {
                self.inner.xattr_get(&Loc::Fd(self.raw_fd()), name.as_ref())
            }

            /// Set the extended attribute `name` to `value`.
            pub fn set_xattr(
                &self,
                name: impl AsRef<OsStr>,
                value: &[u8],
                flags: XattrFlags,
            ) -> io::Result<()> {
                self.inner
                    .xattr_set(&Loc::Fd(self.raw_fd()), name.as_ref(), value, flags)
            }

            /// Remove the extended attribute `name`.
            pub fn remove_xattr(&self, name: impl AsRef<OsStr>) -> io::Result<()> {
                self.inner
                    .xattr_remove(&Loc::Fd(self.raw_fd()), name.as_ref())
            }

            /// Names of the extended attributes.
            pub fn list_xattr(&self) -> io::Result<Vec<OsString>> {
                self.inner.xattr_list(&Loc::Fd(self.raw_fd()))
            }
        }
    };
}

fd_xattrs!(File);
fd_xattrs!(Dir);
