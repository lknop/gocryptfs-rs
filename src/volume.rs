//! Path resolution and directory operations, following
//! `internal/fusefrontend` (node.go, node_dir_ops.go, node_open_create.go,
//! node_prepare_syscall.go, root_node.go).

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustix::fs::{
    AtFlags, CWD, FileType as RFileType, Mode, OFlags, RenameFlags, Statx, StatxTimestamp,
};
use rustix::io::Errno;
use zeroize::Zeroizing;

use crate::config::{self, ConfFile, FLAG_HKDF, FLAG_PLAINTEXT_NAMES, FLAG_RAW64, InitOptions};
use crate::content::ContentEnc;
use crate::crypto::{ContentCipher, CryptoCore, rand_bytes};
use crate::names::{
    self, CONF_FILENAME, DIRIV_FILENAME, DIRIV_LEN, LONGNAME_SUFFIX, NAME_MAX, NameTransform,
    NameType,
};
use crate::sys::{self, err, is};
use crate::{DirEntry, Error, FileType, Inner, Metadata, StatFs, Unlock, Volume, VolumeOptions};

const BTRFS_SUPER_MAGIC: i64 = 0x9123683E;
/// 256 (=255 padded to 16) bytes base64-encoded take 344 bytes.
const LONGNAME_FILE_MAX: usize = 344;
const DIRIV_CACHE_MAX: usize = 10_000;

/// A directory in the ciphertext tree: an `O_PATH` handle plus its IV.
pub(crate) struct DirCtx {
    pub fd: OwnedFd,
    pub iv: [u8; DIRIV_LEN],
    pub is_root: bool,
}

/// What a plaintext path refers to.
pub(crate) enum Target {
    Root(DirCtx),
    Child {
        dir: DirCtx,
        cname: Vec<u8>,
        name: Vec<u8>,
    },
}

impl Target {
    /// The directory handle and name to pass to `*at()` calls. For the root
    /// the name is empty, which callers must handle (`AT_EMPTY_PATH`).
    pub fn at(&self) -> (BorrowedFd<'_>, &[u8]) {
        match self {
            Target::Root(d) => (d.fd.as_fd(), b""),
            Target::Child { dir, cname, .. } => (dir.fd.as_fd(), cname),
        }
    }
}

/// How a path ends, beyond its last name. `Path::components` drops a
/// trailing `/` and `.`, but they mean something to the kernel.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Trailing {
    None,
    /// `name/`: must be a directory.
    Slash,
    /// `name/.`: must be a directory, and can't be removed or renamed.
    Dot,
}

pub(crate) fn trailing(path: &Path) -> Trailing {
    let b = path.as_os_str().as_bytes();
    let mut end = b.len();
    while end > 0 && b[end - 1] == b'/' {
        end -= 1;
    }
    let last = b[..end].rsplit(|&c| c == b'/').next().unwrap_or(b"");
    if last == b"." && end > 1 {
        Trailing::Dot
    } else if end < b.len() && end > 0 {
        Trailing::Slash
    } else {
        Trailing::None
    }
}

pub(crate) fn components(path: &Path) -> io::Result<Vec<&[u8]>> {
    let mut v = Vec::new();
    for c in path.components() {
        match c {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(s) => v.push(s.as_bytes()),
            // Plaintext paths are resolved below the volume root only.
            Component::ParentDir | Component::Prefix(_) => return Err(err(Errno::INVAL)),
        }
    }
    Ok(v)
}

fn ts(t: StatxTimestamp) -> SystemTime {
    if t.tv_sec >= 0 {
        UNIX_EPOCH + Duration::new(t.tv_sec as u64, t.tv_nsec)
    } else {
        UNIX_EPOCH - Duration::new(t.tv_sec.unsigned_abs(), 0) + Duration::new(0, t.tv_nsec)
    }
}

pub(crate) fn file_type(mode: u32) -> FileType {
    match RFileType::from_raw_mode(mode) {
        RFileType::RegularFile => FileType::File,
        RFileType::Directory => FileType::Dir,
        RFileType::Symlink => FileType::Symlink,
        RFileType::Fifo => FileType::Fifo,
        RFileType::Socket => FileType::Socket,
        RFileType::CharacterDevice => FileType::CharDevice,
        RFileType::BlockDevice => FileType::BlockDevice,
        RFileType::Unknown => FileType::File,
    }
}

pub(crate) fn qino(st: &Statx) -> (u64, u64) {
    (
        rustix::fs::makedev(st.stx_dev_major, st.stx_dev_minor),
        st.stx_ino,
    )
}

pub(crate) fn metadata_from_statx(st: &Statx, size: u64) -> Metadata {
    let mode = st.stx_mode as u32;
    Metadata {
        file_type: file_type(mode),
        mode: mode & 0o7777,
        size,
        nlink: st.stx_nlink as u64,
        uid: st.stx_uid,
        gid: st.stx_gid,
        dev: rustix::fs::makedev(st.stx_dev_major, st.stx_dev_minor),
        ino: st.stx_ino,
        rdev: rustix::fs::makedev(st.stx_rdev_major, st.stx_rdev_minor),
        blocks: st.stx_blocks,
        blksize: st.stx_blksize,
        accessed: ts(st.stx_atime),
        modified: ts(st.stx_mtime),
        changed: ts(st.stx_ctime),
        created: if st.stx_mask & rustix::fs::StatxFlags::BTIME.bits() != 0 {
            Some(ts(st.stx_btime))
        } else {
            None
        },
    }
}

fn longname_file(cname: &[u8]) -> Vec<u8> {
    let mut n = cname.to_vec();
    n.extend_from_slice(LONGNAME_SUFFIX.as_bytes());
    n
}

impl Inner {
    pub fn check_writable(&self) -> io::Result<()> {
        if self.read_only {
            Err(err(Errno::ROFS))
        } else {
            Ok(())
        }
    }

    /// Read (or get from the cache) the IV of the directory `fd`.
    fn dir_iv(&self, fd: BorrowedFd<'_>) -> io::Result<[u8; DIRIV_LEN]> {
        if self.plaintext_names || self.deterministic_names {
            return Ok([0u8; DIRIV_LEN]);
        }
        let key = qino(&sys::fstatx(fd)?);
        if let Some(iv) = self.diriv_cache.lock().unwrap().get(&key) {
            return Ok(*iv);
        }
        // Read and cache under the lock: rmdir and mkdir take it exclusively,
        // so an IV read here can't be cached after its directory is gone and
        // its inode number reused.
        let _g = self.diriv_lock.read().unwrap();
        let data = sys::read_small_file(fd, DIRIV_FILENAME.as_bytes(), DIRIV_LEN);
        let data = data.map_err(|e| {
            log::warn!("could not read {DIRIV_FILENAME}: {e}");
            err(Errno::IO)
        })?;
        if data.len() != DIRIV_LEN || data.iter().all(|&b| b == 0) {
            log::warn!("{DIRIV_FILENAME} is corrupt ({} bytes)", data.len());
            return Err(err(Errno::IO));
        }
        let iv: [u8; DIRIV_LEN] = data[..].try_into().unwrap();
        self.cache_dir_iv(key, iv);
        Ok(iv)
    }

    fn cache_dir_iv(&self, key: (u64, u64), iv: [u8; DIRIV_LEN]) {
        let mut cache = self.diriv_cache.lock().unwrap();
        if cache.len() >= DIRIV_CACHE_MAX {
            cache.clear();
        }
        cache.insert(key, iv);
    }

    pub fn forget_dir_iv(&self, key: (u64, u64)) {
        self.diriv_cache.lock().unwrap().remove(&key);
    }

    /// Ciphertext name of child `name` in `dir`.
    pub(crate) fn enc_child(&self, dir: &DirCtx, name: &[u8]) -> io::Result<Vec<u8>> {
        // The kernel never passes these on; refuse them as it would.
        if name.contains(&0) || name.contains(&b'/') {
            return Err(err(Errno::INVAL));
        }
        if self.plaintext_names {
            if name.len() > NAME_MAX {
                return Err(err(Errno::NAMETOOLONG));
            }
            // gocryptfs.conf in the root directory is reserved.
            if dir.is_root && name == CONF_FILENAME.as_bytes() {
                log::info!("The name /{CONF_FILENAME} is reserved when -plaintextnames is used");
                return Err(err(Errno::PERM));
            }
            return Ok(name.to_vec());
        }
        Ok(self
            .names
            .encrypt_and_hash_name(name, &dir.iv)?
            .into_bytes())
    }

    fn root_ctx(&self) -> io::Result<DirCtx> {
        let fd = self.root.try_clone()?;
        let iv = self.dir_iv(fd.as_fd())?;
        Ok(DirCtx {
            fd,
            iv,
            is_root: true,
        })
    }

    /// Open the directory at the plaintext path `comps`.
    pub fn walk(&self, comps: &[&[u8]]) -> io::Result<DirCtx> {
        let mut ctx = self.root_ctx()?;
        for c in comps {
            let cname = self.enc_child(&ctx, c)?;
            let fd = sys::open_dir_path(ctx.fd.as_fd(), &cname)?;
            let iv = self.dir_iv(fd.as_fd())?;
            ctx = DirCtx {
                fd,
                iv,
                is_root: false,
            };
        }
        Ok(ctx)
    }

    pub fn target(&self, path: &Path) -> io::Result<Target> {
        let comps = components(path)?;
        match comps.split_last() {
            None => Ok(Target::Root(self.root_ctx()?)),
            Some((last, parents)) => {
                let dir = self.walk(parents)?;
                let cname = self.enc_child(&dir, last)?;
                if trailing(path) != Trailing::None {
                    // "name/" must be a directory if it exists.
                    match sys::statx_at(dir.fd.as_fd(), &cname) {
                        Ok(st) if file_type(st.stx_mode as u32) != FileType::Dir => {
                            return Err(err(Errno::NOTDIR));
                        }
                        Err(e) if !is(&e, Errno::NOENT) => return Err(e),
                        _ => {}
                    }
                }
                Ok(Target::Child {
                    dir,
                    cname,
                    name: last.to_vec(),
                })
            }
        }
    }

    /// Like `target`, but the root is an error (`root_errno`).
    pub fn child(&self, path: &Path, root_errno: Errno) -> io::Result<(DirCtx, Vec<u8>, Vec<u8>)> {
        match self.target(path)? {
            Target::Root(_) => Err(err(root_errno)),
            Target::Child { dir, cname, name } => Ok((dir, cname, name)),
        }
    }

    pub fn is_long(&self, cname: &[u8]) -> bool {
        !self.plaintext_names && names::is_long_content(cname)
    }

    /// Create `hash.name` holding the full encrypted name (WriteLongNameAt).
    pub fn write_long_name(&self, dir: &DirCtx, hash: &[u8], name: &[u8]) -> io::Result<()> {
        let cname = self.names.encrypt_name(name, &dir.iv)?;
        sys::write_new_file(
            dir.fd.as_fd(),
            &longname_file(hash),
            cname.as_bytes(),
            0o444,
            false,
        )
    }

    /// Write `hash.name` for an entry about to be created under the hashed
    /// name `hash`. Returns true if the entry already exists (its `.name` is
    /// then already right: hashes are unique). A `.name` file without its
    /// entry, left by a crash, is replaced. Caller holds `ns_lock`.
    pub fn prepare_long_name(&self, dir: &DirCtx, hash: &[u8], name: &[u8]) -> io::Result<bool> {
        match self.write_long_name(dir, hash, name) {
            Err(e) if is(&e, Errno::EXIST) => match sys::statx_at(dir.fd.as_fd(), hash) {
                Ok(_) => Ok(true),
                Err(e) if is(&e, Errno::NOENT) => {
                    log::warn!(
                        "replacing a leftover {:?}",
                        String::from_utf8_lossy(&longname_file(hash))
                    );
                    sys::unlinkat(dir.fd.as_fd(), &longname_file(hash), AtFlags::empty())?;
                    self.write_long_name(dir, hash, name)?;
                    Ok(false)
                }
                Err(e) => Err(e),
            },
            r => r.map(|()| false),
        }
    }

    pub fn delete_long_name(&self, dirfd: BorrowedFd<'_>, hash: &[u8]) {
        if let Err(e) = sys::unlinkat(dirfd, &longname_file(hash), AtFlags::empty()) {
            log::warn!("could not delete .name file: {e}");
        }
    }

    fn read_long_name(&self, dirfd: BorrowedFd<'_>, hash: &[u8]) -> io::Result<Vec<u8>> {
        let data = sys::read_small_file(dirfd, &longname_file(hash), LONGNAME_FILE_MAX)?;
        if data.is_empty() || data.len() > LONGNAME_FILE_MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bad .name file size {}", data.len()),
            ));
        }
        Ok(data)
    }

    /// Symlink targets are encrypted like a content block and base64-encoded.
    pub fn encrypt_symlink(&self, target: &[u8]) -> Vec<u8> {
        if self.plaintext_names || target.is_empty() {
            return target.to_vec();
        }
        self.names
            .b64_encode(&self.content.encrypt_block(target, 0, None))
            .into_bytes()
    }

    pub fn readlink_at(&self, dirfd: BorrowedFd<'_>, cname: &[u8]) -> io::Result<Vec<u8>> {
        let ctarget = sys::retry(|| rustix::fs::readlinkat(dirfd, cname, Vec::new()))?.into_bytes();
        if self.plaintext_names || ctarget.is_empty() {
            return Ok(ctarget);
        }
        let data = self.names.b64_decode(&ctarget);
        match data.map(|d| self.content.decrypt_block(&d, 0, None)) {
            Some(Ok(t)) => Ok(t),
            _ => {
                log::warn!(
                    "Readlink {:?}: decrypting target failed",
                    String::from_utf8_lossy(cname)
                );
                Err(err(Errno::IO))
            }
        }
    }

    /// Plaintext size for `st` (translateSize).
    pub fn plain_size(&self, dirfd: BorrowedFd<'_>, cname: &[u8], st: &Statx) -> u64 {
        match file_type(st.stx_mode as u32) {
            FileType::File => self.content.cipher_size_to_plain_size(st.stx_size),
            FileType::Symlink => self
                .readlink_at(dirfd, cname)
                .map(|t| t.len() as u64)
                .unwrap_or(0),
            _ => st.stx_size,
        }
    }

    fn stat_target(&self, t: &Target) -> io::Result<Metadata> {
        let (dirfd, cname) = t.at();
        let st = sys::statx_at(dirfd, cname)?;
        Ok(metadata_from_statx(&st, self.plain_size(dirfd, cname, &st)))
    }

    fn mkdir_with_iv(&self, dir: &DirCtx, cname: &[u8], mode: u32) -> io::Result<()> {
        let mkdir =
            || sys::retry(|| rustix::fs::mkdirat(dir.fd.as_fd(), cname, Mode::from_raw_mode(mode)));
        if self.deterministic_names {
            return mkdir();
        }
        // The directory is inconsistent until gocryptfs.diriv exists.
        let _g = self.diriv_lock.write().unwrap();
        mkdir()?;
        let res = sys::open_dir_path(dir.fd.as_fd(), cname).and_then(|fd| {
            let mut iv = [0u8; DIRIV_LEN];
            rand_bytes(&mut iv);
            sys::write_new_file(fd.as_fd(), DIRIV_FILENAME.as_bytes(), &iv, 0o444, true)?;
            // Replaces whatever is cached for a reused inode number.
            self.cache_dir_iv(qino(&sys::fstatx(fd.as_fd())?), iv);
            Ok(())
        });
        if let Err(e) = res {
            if let Err(e2) = sys::unlinkat(dir.fd.as_fd(), cname, AtFlags::REMOVEDIR) {
                log::warn!("mkdirWithIv: rollback failed: {e2}");
            }
            return Err(e);
        }
        Ok(())
    }

    /// chmod without following symlinks (FchmodatNofollow).
    pub fn chmod_nofollow(&self, dirfd: BorrowedFd<'_>, cname: &[u8], mode: u32) -> io::Result<()> {
        let fd = if cname.is_empty() {
            dirfd.try_clone_to_owned()?
        } else {
            sys::openat(dirfd, cname, OFlags::PATH | OFlags::NOFOLLOW, 0)?
        };
        let st = sys::fstatx(fd.as_fd())?;
        if file_type(st.stx_mode as u32) == FileType::Symlink {
            return Err(err(Errno::LOOP));
        }
        let p = sys::proc_path(fd.as_fd(), b"");
        sys::retry(|| {
            rustix::fs::chmodat(
                CWD,
                p.as_c_str(),
                Mode::from_raw_mode(mode),
                AtFlags::empty(),
            )
        })
    }

    pub(crate) fn list_names(dirfd: BorrowedFd<'_>) -> io::Result<Vec<Vec<u8>>> {
        let mut dir = rustix::fs::Dir::new(sys::open_dir_read(dirfd)?)?;
        let mut out = Vec::new();
        while let Some(ent) = dir.read() {
            let ent = ent.map_err(err)?;
            let n = ent.file_name().to_bytes();
            if n != b"." && n != b".." {
                out.push(n.to_vec());
            }
        }
        Ok(out)
    }

    /// The decrypted entries of the directory `ctx`.
    pub(crate) fn read_dir_ctx(&self, ctx: &DirCtx) -> io::Result<Vec<DirEntry>> {
        let inner = self;
        let dirfd = ctx.fd.as_fd();
        let mut out = Vec::new();
        for cname in Inner::list_names(dirfd)? {
            if ctx.is_root && cname == CONF_FILENAME.as_bytes() {
                continue;
            }
            let name = if inner.plaintext_names {
                cname.clone()
            } else {
                if !inner.deterministic_names && cname == DIRIV_FILENAME.as_bytes() {
                    continue;
                }
                let ntype = if inner.long_names {
                    names::name_type(&cname)
                } else {
                    NameType::Normal
                };
                let enc_name = match ntype {
                    NameType::LongName => continue,
                    NameType::LongContent => match inner.read_long_name(dirfd, &cname) {
                        Ok(n) => n,
                        Err(e) => {
                            log::warn!(
                                "Readdir: incomplete entry {:?}: could not read .name: {e}",
                                String::from_utf8_lossy(&cname)
                            );
                            continue;
                        }
                    },
                    NameType::Normal => cname.clone(),
                };
                match inner.names.decrypt_name(&enc_name, &ctx.iv) {
                    Ok(n) => n,
                    Err(e) => {
                        log::warn!(
                            "Readdir: could not decrypt entry {:?}: {e}",
                            String::from_utf8_lossy(&enc_name)
                        );
                        continue;
                    }
                }
            };
            let st = match sys::statx_at(dirfd, &cname) {
                Ok(st) => st,
                Err(e) if is(&e, Errno::NOENT) => continue,
                Err(e) => return Err(e),
            };
            let size = inner.plain_size(dirfd, &cname, &st);
            out.push(DirEntry {
                name: OsString::from_vec(name),
                metadata: metadata_from_statx(&st, size),
            });
        }
        Ok(out)
    }

    /// The gocryptfs.diriv dance from Rmdir: move the diriv out, rmdir, and
    /// delete it, so that the directory is never visible without its IV.
    fn rmdir_with_iv(&self, dir: &DirCtx, cname: &[u8]) -> io::Result<()> {
        let dfd = sys::openat(
            dir.fd.as_fd(),
            cname,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
            0,
        )?;
        let key = qino(&sys::fstatx(dfd.as_fd())?);
        let children = Self::list_names(dfd.as_fd())?;
        if children.is_empty() {
            log::warn!(
                "Rmdir: {:?}: {DIRIV_FILENAME} is missing",
                String::from_utf8_lossy(cname)
            );
            let _g = self.diriv_lock.write().unwrap();
            sys::unlinkat(dir.fd.as_fd(), cname, AtFlags::REMOVEDIR)?;
            self.forget_dir_iv(key);
            return Ok(());
        }
        if children.len() > 1 || children[0] != DIRIV_FILENAME.as_bytes() {
            return Err(err(Errno::NOTEMPTY));
        }
        let mut r = [0u8; 8];
        rand_bytes(&mut r);
        let tmp = format!("{DIRIV_FILENAME}.rmdir.{}", u64::from_be_bytes(r));
        let _g = self.diriv_lock.write().unwrap();
        sys::retry(|| {
            rustix::fs::renameat(dfd.as_fd(), DIRIV_FILENAME, dir.fd.as_fd(), tmp.as_str())
        })?;
        if let Err(e) = sys::unlinkat(dir.fd.as_fd(), cname, AtFlags::REMOVEDIR) {
            // Another file was created in the meantime: undo the rename.
            if let Err(e2) = sys::retry(|| {
                rustix::fs::renameat(dir.fd.as_fd(), tmp.as_str(), dfd.as_fd(), DIRIV_FILENAME)
            }) {
                log::warn!("Rmdir: rename rollback failed: {e2}");
            }
            return Err(e);
        }
        self.forget_dir_iv(key);
        if let Err(e) = sys::unlinkat(dir.fd.as_fd(), tmp.as_bytes(), AtFlags::empty()) {
            log::warn!("Rmdir: could not clean up {tmp}: {e}");
        }
        Ok(())
    }

    /// Caller holds `ns_lock`.
    pub fn remove_dir(&self, path: &Path) -> io::Result<()> {
        self.check_writable()?;
        let (dir, cname, _) = self.child(path, Errno::BUSY)?;
        if trailing(path) == Trailing::Dot {
            return Err(err(Errno::INVAL));
        }
        if self.plaintext_names {
            return sys::unlinkat(dir.fd.as_fd(), &cname, AtFlags::REMOVEDIR);
        }
        if self.deterministic_names {
            sys::unlinkat(dir.fd.as_fd(), &cname, AtFlags::REMOVEDIR)?;
            if self.is_long(&cname) {
                self.delete_long_name(dir.fd.as_fd(), &cname);
            }
            return Ok(());
        }
        let st = sys::statx_at(dir.fd.as_fd(), &cname)?;
        if file_type(st.stx_mode as u32) != FileType::Dir {
            return Err(err(Errno::NOTDIR));
        }
        // We need rwx permissions on the directory to handle gocryptfs.diriv.
        let orig_mode = st.stx_mode as u32 & 0o7777;
        let perm_workaround = orig_mode & 0o700 != 0o700;
        if perm_workaround {
            self.chmod_nofollow(dir.fd.as_fd(), &cname, orig_mode | 0o700)?;
        }
        let res = self.rmdir_with_iv(&dir, &cname);
        if res.is_err()
            && perm_workaround
            && let Err(e) = self.chmod_nofollow(dir.fd.as_fd(), &cname, orig_mode)
        {
            log::warn!("Rmdir: permWorkaround: rollback failed: {e}");
        }
        res?;
        if self.is_long(&cname) {
            self.delete_long_name(dir.fd.as_fd(), &cname);
        }
        Ok(())
    }
}

impl Volume {
    /// Open the volume in `cipherdir` with a password.
    pub fn open(cipherdir: impl AsRef<Path>, password: &[u8]) -> Result<Volume, Error> {
        Volume::open_with(
            cipherdir,
            Unlock::Password(password),
            &VolumeOptions::default(),
        )
    }

    /// Open the volume in `cipherdir` with explicit options.
    pub fn open_with(
        cipherdir: impl AsRef<Path>,
        unlock: Unlock<'_>,
        opts: &VolumeOptions,
    ) -> Result<Volume, Error> {
        let cipherdir = cipherdir.as_ref();
        let conf_path = opts
            .config_path
            .clone()
            .unwrap_or_else(|| cipherdir.join(CONF_FILENAME));
        let cf = ConfFile::load(&conf_path)?;
        let key = match unlock {
            Unlock::Password(p) => cf.decrypt_master_key(p)?,
            Unlock::MasterKey(k) => Zeroizing::new(*k),
        };
        let cipher = cf.content_cipher();
        let iv_bits = if cipher == ContentCipher::XChaCha20Poly1305 {
            192
        } else {
            128
        };
        let core = CryptoCore::new(&key[..], cipher, iv_bits, cf.has_flag(FLAG_HKDF));
        let names = NameTransform::new(
            core.eme,
            opts.long_names,
            cf.long_name_max,
            cf.has_flag(FLAG_RAW64),
        );
        // The cipherdir itself may be a symlink, as in the reference.
        let root = sys::retry(|| {
            rustix::fs::open(
                cipherdir,
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
        })?;
        let mut prealloc = !opts.no_prealloc;
        if prealloc
            && let Ok(sfs) = rustix::fs::fstatfs(&root)
            && sfs.f_type == BTRFS_SUPER_MAGIC
        {
            log::info!("Btrfs detected, forcing -noprealloc");
            prealloc = false;
        }
        let inner = Inner {
            root,
            content: ContentEnc::new(core.aead),
            names,
            plaintext_names: cf.has_flag(FLAG_PLAINTEXT_NAMES),
            deterministic_names: !cf.has_flag(config::FLAG_DIRIV),
            long_names: opts.long_names,
            prealloc,
            read_only: opts.read_only,
            open_files: Mutex::new(HashMap::new()),
            diriv_cache: Mutex::new(HashMap::new()),
            diriv_lock: RwLock::new(()),
            write_only_lock: RwLock::new(()),
            ns_lock: Mutex::new(()),
        };
        // Fail early if the root diriv is missing or corrupt.
        inner.root_ctx()?;
        Ok(Volume {
            inner: Arc::new(inner),
        })
    }

    /// Create a new volume in the existing empty directory `cipherdir`, like
    /// `gocryptfs -init`. Returns the master key so it can be shown to the
    /// user for safekeeping.
    pub fn init(
        cipherdir: impl AsRef<Path>,
        password: &[u8],
        opts: &InitOptions,
    ) -> Result<Zeroizing<[u8; 32]>, Error> {
        let cipherdir = cipherdir.as_ref();
        if std::fs::read_dir(cipherdir)?.next().is_some() {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::DirectoryNotEmpty,
                format!("directory {} not empty", cipherdir.display()),
            )));
        }
        let (cf, key) = config::create(opts, password)?;
        cf.write_file(&cipherdir.join(CONF_FILENAME))?;
        if !opts.plaintext_names && !opts.deterministic_names {
            let root = sys::retry(|| {
                rustix::fs::open(
                    cipherdir,
                    OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )
            })?;
            let mut iv = [0u8; DIRIV_LEN];
            rand_bytes(&mut iv);
            sys::write_new_file(root.as_fd(), DIRIV_FILENAME.as_bytes(), &iv, 0o444, true)?;
        }
        Ok(key)
    }

    /// Metadata of `path`, without following symlinks (lstat).
    pub fn metadata(&self, path: impl AsRef<Path>) -> io::Result<Metadata> {
        let t = self.inner.target(path.as_ref())?;
        self.inner.stat_target(&t)
    }

    /// The entries of the directory `path` with their metadata, sorted by
    /// nothing in particular. Corrupt entries are skipped with a warning, as
    /// a gocryptfs mount does.
    pub fn read_dir(&self, path: impl AsRef<Path>) -> io::Result<Vec<DirEntry>> {
        let comps = components(path.as_ref())?;
        let ctx = self.inner.walk(&comps)?;
        self.inner.read_dir_ctx(&ctx)
    }

    /// Create a directory.
    pub fn create_dir(&self, path: impl AsRef<Path>, mode: u32) -> io::Result<()> {
        let inner = &self.inner;
        inner.check_writable()?;
        let _ns = inner.ns_lock.lock().unwrap();
        let (dir, cname, name) = inner.child(path.as_ref(), Errno::EXIST)?;
        let mode = mode & 0o7777;
        if inner.plaintext_names {
            return sys::retry(|| {
                rustix::fs::mkdirat(dir.fd.as_fd(), cname.as_slice(), Mode::from_raw_mode(mode))
            });
        }
        // We need write and execute permissions to create gocryptfs.diriv.
        let tmp_mode = mode | 0o700;
        let long = inner.is_long(&cname);
        if long && inner.prepare_long_name(&dir, &cname, &name)? {
            return Err(err(Errno::EXIST));
        }
        if let Err(e) = inner.mkdir_with_iv(&dir, &cname, tmp_mode) {
            if long {
                inner.delete_long_name(dir.fd.as_fd(), &cname);
            }
            return Err(e);
        }
        if tmp_mode != mode {
            let fd = sys::openat(
                dir.fd.as_fd(),
                &cname,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
                0,
            )?;
            // Drop the bits we added, but keep what the umask removed off,
            // and a setgid bit inherited from the parent.
            let st = sys::fstatx(fd.as_fd())?;
            let got = st.stx_mode as u32 & 0o7777;
            let new_mode = (got & 0o2000) | (got & mode);
            if let Err(e) = sys::retry(|| rustix::fs::fchmod(&fd, Mode::from_raw_mode(new_mode))) {
                log::warn!("Mkdir: fchmod {tmp_mode:#o} -> {new_mode:#o} failed: {e}");
            }
        }
        Ok(())
    }

    /// Remove an empty directory.
    pub fn remove_dir(&self, path: impl AsRef<Path>) -> io::Result<()> {
        let _ns = self.inner.ns_lock.lock().unwrap();
        self.inner.remove_dir(path.as_ref())
    }

    /// Remove a file, symlink or other non-directory.
    pub fn remove_file(&self, path: impl AsRef<Path>) -> io::Result<()> {
        let inner = &self.inner;
        inner.check_writable()?;
        let _ns = inner.ns_lock.lock().unwrap();
        let (dir, cname, _) = inner.child(path.as_ref(), Errno::BUSY)?;
        sys::unlinkat(dir.fd.as_fd(), &cname, AtFlags::empty())?;
        if inner.is_long(&cname) {
            inner.delete_long_name(dir.fd.as_fd(), &cname);
        }
        Ok(())
    }

    /// Rename `from` to `to`, replacing `to` if it exists (an empty
    /// directory or a non-directory), like rename(2).
    pub fn rename(&self, from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
        self.do_rename(from.as_ref(), to.as_ref(), false)
    }

    /// Rename `from` to `to`, failing with `EEXIST` if `to` exists.
    pub fn rename_noreplace(&self, from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
        self.do_rename(from.as_ref(), to.as_ref(), true)
    }

    fn do_rename(&self, from: &Path, to: &Path, noreplace: bool) -> io::Result<()> {
        let inner = &self.inner;
        inner.check_writable()?;
        let _ns = inner.ns_lock.lock().unwrap();
        let (d1, c1, _) = inner.child(from, Errno::BUSY)?;
        let (d2, c2, n2) = inner.child(to, Errno::BUSY)?;
        if trailing(from) == Trailing::Dot || trailing(to) == Trailing::Dot {
            return Err(err(Errno::BUSY));
        }
        let flags = if noreplace {
            RenameFlags::NOREPLACE
        } else {
            RenameFlags::empty()
        };
        let rename = || {
            sys::retry(|| {
                rustix::fs::renameat_with(
                    d1.fd.as_fd(),
                    c1.as_slice(),
                    d2.fd.as_fd(),
                    c2.as_slice(),
                    flags,
                )
            })
        };

        // rename(2) of a file onto itself or onto another hard link of it does
        // nothing. Catch that here: the longname handling below would
        // otherwise delete the .name file of an entry that still exists.
        let s1 = sys::statx_at(d1.fd.as_fd(), &c1)?;
        if let Ok(s2) = sys::statx_at(d2.fd.as_fd(), &c2)
            && qino(&s1) == qino(&s2)
        {
            return if noreplace {
                Err(err(Errno::EXIST))
            } else {
                Ok(())
            };
        }
        if inner.plaintext_names {
            return rename();
        }
        let long2 = inner.is_long(&c2);
        let mut name_file_existed = long2 && inner.prepare_long_name(&d2, &c2, &n2)?;
        let mut res = rename();
        if let Err(e) = &res {
            // An "empty" target directory still contains gocryptfs.diriv.
            if !noreplace
                && (is(e, Errno::NOTEMPTY) || is(e, Errno::EXIST))
                && inner.remove_dir(to).is_ok()
            {
                // remove_dir() also deleted the target's .name file, which we
                // planned to reuse. Recreate it, or the renamed entry would be
                // invisible in listings. (The Go reference has this bug: a
                // directory renamed onto an empty long-named directory
                // vanishes from readdir and -fsck reports it.)
                if long2 {
                    inner.prepare_long_name(&d2, &c2, &n2)?;
                    name_file_existed = false;
                }
                res = rename();
            }
        }
        if let Err(e) = res {
            if long2 && !name_file_existed {
                inner.delete_long_name(d2.fd.as_fd(), &c2);
            }
            return Err(e);
        }
        if inner.is_long(&c1) {
            inner.delete_long_name(d1.fd.as_fd(), &c1);
        }
        Ok(())
    }

    /// Create a symlink at `link` pointing to `target`.
    pub fn symlink(&self, target: impl AsRef<OsStr>, link: impl AsRef<Path>) -> io::Result<()> {
        let inner = &self.inner;
        inner.check_writable()?;
        if target.as_ref().as_bytes().contains(&0) {
            return Err(err(Errno::INVAL));
        }
        let _ns = inner.ns_lock.lock().unwrap();
        let (dir, cname, name) = inner.child(link.as_ref(), Errno::EXIST)?;
        let ctarget = inner.encrypt_symlink(target.as_ref().as_bytes());
        let long = inner.is_long(&cname);
        if long && inner.prepare_long_name(&dir, &cname, &name)? {
            return Err(err(Errno::EXIST));
        }
        let res = sys::retry(|| {
            rustix::fs::symlinkat(ctarget.as_slice(), dir.fd.as_fd(), cname.as_slice())
        });
        if res.is_err() && long {
            inner.delete_long_name(dir.fd.as_fd(), &cname);
        }
        res
    }

    /// The decrypted target of the symlink `path`.
    pub fn read_link(&self, path: impl AsRef<Path>) -> io::Result<PathBuf> {
        let (dir, cname, _) = self.inner.child(path.as_ref(), Errno::INVAL)?;
        Ok(PathBuf::from(OsString::from_vec(
            self.inner.readlink_at(dir.fd.as_fd(), &cname)?,
        )))
    }

    /// Create a hard link `link` to the file `original`.
    pub fn hard_link(&self, original: impl AsRef<Path>, link: impl AsRef<Path>) -> io::Result<()> {
        let inner = &self.inner;
        inner.check_writable()?;
        let _ns = inner.ns_lock.lock().unwrap();
        let (d1, c1, _) = inner.child(original.as_ref(), Errno::PERM)?;
        let (d2, c2, n2) = inner.child(link.as_ref(), Errno::EXIST)?;
        // Report a missing source before an existing target, as the kernel
        // does by looking up the source first.
        sys::statx_at(d1.fd.as_fd(), &c1)?;
        let long = inner.is_long(&c2);
        if long && inner.prepare_long_name(&d2, &c2, &n2)? {
            return Err(err(Errno::EXIST));
        }
        let res = sys::retry(|| {
            rustix::fs::linkat(
                d1.fd.as_fd(),
                c1.as_slice(),
                d2.fd.as_fd(),
                c2.as_slice(),
                AtFlags::empty(),
            )
        });
        if res.is_err() && long {
            inner.delete_long_name(d2.fd.as_fd(), &c2);
        }
        res
    }

    /// chmod. Fails with `ELOOP` on symlinks.
    pub fn set_permissions(&self, path: impl AsRef<Path>, mode: u32) -> io::Result<()> {
        self.inner.check_writable()?;
        let t = self.inner.target(path.as_ref())?;
        let (dirfd, cname) = t.at();
        self.inner.chmod_nofollow(dirfd, cname, mode & 0o7777)
    }

    /// chown without following symlinks. `None` leaves the id unchanged.
    pub fn set_owner(
        &self,
        path: impl AsRef<Path>,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> io::Result<()> {
        self.inner.check_writable()?;
        let t = self.inner.target(path.as_ref())?;
        let (dirfd, cname) = t.at();
        let flags = if cname.is_empty() {
            AtFlags::EMPTY_PATH
        } else {
            AtFlags::SYMLINK_NOFOLLOW
        };
        let uid = uid.map(rustix::fs::Uid::from_raw);
        let gid = gid.map(rustix::fs::Gid::from_raw);
        sys::retry(|| rustix::fs::chownat(dirfd, cname, uid, gid, flags))
    }

    /// Set access and/or modification time without following symlinks.
    /// `None` leaves the time unchanged.
    pub fn set_times(
        &self,
        path: impl AsRef<Path>,
        accessed: Option<SystemTime>,
        modified: Option<SystemTime>,
    ) -> io::Result<()> {
        self.inner.check_writable()?;
        let t = self.inner.target(path.as_ref())?;
        let times = rustix::fs::Timestamps {
            last_access: to_timespec(accessed),
            last_modification: to_timespec(modified),
        };
        match &t {
            Target::Root(d) => {
                let p = sys::proc_path(d.fd.as_fd(), b"");
                sys::retry(|| rustix::fs::utimensat(CWD, p.as_c_str(), &times, AtFlags::empty()))
            }
            Target::Child { dir, cname, .. } => sys::retry(|| {
                rustix::fs::utimensat(
                    dir.fd.as_fd(),
                    cname.as_slice(),
                    &times,
                    AtFlags::SYMLINK_NOFOLLOW,
                )
            }),
        }
    }

    /// Truncate or extend the file `path` to `size` bytes.
    pub fn set_len(&self, path: impl AsRef<Path>, size: u64) -> io::Result<()> {
        self.open_file(path, crate::OpenOptions::new().read(true).write(true))?
            .set_len(size)
    }

    /// Statistics of the filesystem holding the ciphertext directory.
    pub fn statfs(&self) -> io::Result<StatFs> {
        let s = sys::retry(|| rustix::fs::fstatvfs(&self.inner.root))?;
        let name_max = if self.inner.plaintext_names {
            s.f_namemax
        } else {
            NAME_MAX as u64
        };
        Ok(StatFs {
            block_size: s.f_frsize,
            blocks: s.f_blocks,
            blocks_free: s.f_bfree,
            blocks_available: s.f_bavail,
            files: s.f_files,
            files_free: s.f_ffree,
            name_max,
        })
    }

    /// Whether file names are stored unencrypted (`-plaintextnames`).
    pub fn plaintext_names(&self) -> bool {
        self.inner.plaintext_names
    }

    /// Whether the volume was opened read-only.
    pub fn is_read_only(&self) -> bool {
        self.inner.read_only
    }
}

pub(crate) fn to_timespec(t: Option<SystemTime>) -> rustix::fs::Timespec {
    match t {
        None => rustix::fs::Timespec {
            tv_sec: 0,
            tv_nsec: rustix::fs::UTIME_OMIT,
        },
        Some(t) => match t.duration_since(UNIX_EPOCH) {
            Ok(d) => rustix::fs::Timespec {
                tv_sec: d.as_secs() as i64,
                tv_nsec: d.subsec_nanos() as _,
            },
            Err(e) => {
                let d = e.duration();
                let mut sec = -(d.as_secs() as i64);
                let mut nsec = d.subsec_nanos() as i64;
                if nsec > 0 {
                    sec -= 1;
                    nsec = 1_000_000_000 - nsec;
                }
                rustix::fs::Timespec {
                    tv_sec: sec,
                    tv_nsec: nsec as _,
                }
            }
        },
    }
}
