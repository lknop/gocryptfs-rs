//! Extended attributes. Names are encrypted like file names (with a fixed IV)
//! and stored as `user.gocryptfs.<name>`; values are encrypted like a content
//! block. POSIX ACLs are passed through unencrypted. Follows
//! `internal/fusefrontend/node_xattr.go` and `root_node.go`.

use std::ffi::{CString, OsStr, OsString};
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

use rustix::io::Errno;

use crate::Volume;
use crate::sys::{self, err, is};
use crate::volume::Target;

const STORE_PREFIX: &str = "user.gocryptfs.";
const CAPABILITY: &[u8] = b"security.capability";

fn is_acl(name: &[u8]) -> bool {
    name == b"system.posix_acl_access" || name == b"system.posix_acl_default"
}

/// Flags for [`Volume::set_xattr`].
#[derive(Clone, Copy, Debug, Default)]
pub struct XattrFlags {
    /// Fail with `EEXIST` if the attribute exists (`XATTR_CREATE`).
    pub create: bool,
    /// Fail with `ENODATA` if the attribute does not exist (`XATTR_REPLACE`).
    pub replace: bool,
}

/// `/proc/self/fd/<dirfd>/<cname>`, or `.../.` for the root, so the final
/// component is the file itself and l*xattr() does not follow symlinks.
fn xattr_path(t: &Target) -> CString {
    let (dirfd, cname) = t.at();
    sys::proc_path(dirfd, if cname.is_empty() { b"." } else { cname })
}

fn get_raw(path: &CString, name: &[u8]) -> io::Result<Vec<u8>> {
    let name = CString::new(name).map_err(|_| err(Errno::INVAL))?;
    loop {
        let size = sys::retry(|| rustix::fs::lgetxattr_query(path.as_c_str(), name.as_c_str()))?;
        let mut buf = vec![0u8; size];
        match sys::retry(|| rustix::fs::lgetxattr(path.as_c_str(), name.as_c_str(), &mut buf[..])) {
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

impl Volume {
    fn encrypt_xattr_name(&self, name: &[u8]) -> io::Result<Vec<u8>> {
        let c = self.inner.names.encrypt_xattr_name(name)?;
        Ok(format!("{STORE_PREFIX}{c}").into_bytes())
    }

    fn decrypt_xattr_value(&self, cdata: &[u8]) -> io::Result<Vec<u8>> {
        if cdata.is_empty() {
            return Ok(Vec::new());
        }
        let content = &self.inner.content;
        if let Ok(v) = content.decrypt_block(cdata, 0, None) {
            return Ok(v);
        }
        // Old filesystems stored xattr values base64-encoded.
        if let Some(raw) = self.inner.names.b64_decode(cdata)
            && let Ok(v) = content.decrypt_block(&raw, 0, None)
        {
            return Ok(v);
        }
        log::warn!("GetXAttr: could not decrypt value");
        Err(err(Errno::IO))
    }

    /// Read the extended attribute `name`. `ENODATA` if it does not exist.
    pub fn get_xattr(
        &self,
        path: impl AsRef<Path>,
        name: impl AsRef<OsStr>,
    ) -> io::Result<Vec<u8>> {
        let name = name.as_ref().as_bytes();
        // Like a gocryptfs mount without -suid.
        if name == CAPABILITY {
            return Err(err(Errno::OPNOTSUPP));
        }
        let t = self.inner.target(path.as_ref())?;
        let p = xattr_path(&t);
        if is_acl(name) {
            return get_raw(&p, name);
        }
        let cname = self.encrypt_xattr_name(name).map_err(|_| err(Errno::IO))?;
        let cdata = get_raw(&p, &cname)?;
        self.decrypt_xattr_value(&cdata)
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
        let name = name.as_ref().as_bytes();
        let t = self.inner.target(path.as_ref())?;
        let p = xattr_path(&t);
        let mut f = rustix::fs::XattrFlags::empty();
        if flags.create {
            f |= rustix::fs::XattrFlags::CREATE;
        }
        if flags.replace {
            f |= rustix::fs::XattrFlags::REPLACE;
        }
        let (cname, cdata) = if is_acl(name) {
            (name.to_vec(), value.to_vec())
        } else {
            let cdata = if value.is_empty() {
                Vec::new()
            } else {
                self.inner.content.encrypt_block(value, 0, None)
            };
            (
                self.encrypt_xattr_name(name)
                    .map_err(|_| err(Errno::INVAL))?,
                cdata,
            )
        };
        let cname = CString::new(cname).map_err(|_| err(Errno::INVAL))?;
        sys::retry(|| rustix::fs::lsetxattr(p.as_c_str(), cname.as_c_str(), &cdata, f))
    }

    /// Remove the extended attribute `name`.
    pub fn remove_xattr(&self, path: impl AsRef<Path>, name: impl AsRef<OsStr>) -> io::Result<()> {
        self.inner.check_writable()?;
        let name = name.as_ref().as_bytes();
        let t = self.inner.target(path.as_ref())?;
        let p = xattr_path(&t);
        let cname = if is_acl(name) {
            name.to_vec()
        } else {
            self.encrypt_xattr_name(name)
                .map_err(|_| err(Errno::INVAL))?
        };
        let cname = CString::new(cname).map_err(|_| err(Errno::INVAL))?;
        sys::retry(|| rustix::fs::lremovexattr(p.as_c_str(), cname.as_c_str()))
    }

    /// Names of the extended attributes of `path`. Attributes that do not
    /// decrypt are skipped with a warning.
    pub fn list_xattr(&self, path: impl AsRef<Path>) -> io::Result<Vec<OsString>> {
        let t = self.inner.target(path.as_ref())?;
        let p = xattr_path(&t);
        let raw = loop {
            let size = sys::retry(|| rustix::fs::llistxattr_query(p.as_c_str()))?;
            let mut buf = vec![0u8; size];
            match sys::retry(|| rustix::fs::llistxattr(p.as_c_str(), &mut buf[..])) {
                Ok(n) => {
                    buf.truncate(n);
                    break buf;
                }
                Err(e) if is(&e, Errno::RANGE) => continue,
                Err(e) => return Err(e),
            }
        };
        let mut out = Vec::new();
        for cname in raw.split(|&b| b == 0).filter(|n| !n.is_empty()) {
            if is_acl(cname) {
                out.push(OsString::from_vec(cname.to_vec()));
                continue;
            }
            let Some(enc) = cname.strip_prefix(STORE_PREFIX.as_bytes()) else {
                continue;
            };
            match self.inner.names.decrypt_xattr_name(enc) {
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
