//! In-process access to [gocryptfs](https://github.com/rfjakob/gocryptfs)
//! encrypted directories, without FUSE.
//!
//! A [`Volume`] is opened from the ciphertext directory and a password (or the
//! master key). All operations take *plaintext* paths relative to the volume
//! root and read or write the ciphertext directory exactly like a gocryptfs
//! mount would, so the same directory can later be mounted with gocryptfs.
//!
//! ```no_run
//! use gocryptfs::{OpenOptions, Volume};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let vol = Volume::open("/srv/cipher", b"password")?;
//! for e in vol.read_dir("docs")? {
//!     println!("{:?} {} bytes", e.name, e.metadata.size);
//! }
//! let f = vol.open_file("docs/hello.txt", OpenOptions::new().write(true).create(true))?;
//! f.write_at(b"hello world\n", 0)?;
//! # Ok(()) }
//! ```
//!
//! The on-disk format follows the Go implementation (`internal/configfile`,
//! `internal/contentenc`, `internal/nametransform`, `internal/fusefrontend`).
//! Supported are all volumes the current gocryptfs mounts in forward mode:
//! AES-GCM, AES-SIV and XChaCha20-Poly1305 content encryption, EME name
//! encryption with or without per-directory IVs (`-deterministic-names`),
//! long names, `-longnamemax` and `-plaintextnames`. Not supported: reverse
//! mode, FIDO2 unlocking (use the master key instead) and `-sharedstorage`
//! semantics: the library assumes it is the only writer of the directory.
//!
//! Linux only: it relies on `O_PATH`, `statx` and `/proc/self/fd`.

#![cfg(target_os = "linux")]

mod config;
mod content;
mod crypto;
mod dir;
mod file;
mod names;
mod sys;
mod volume;
mod xattr;

use std::collections::HashMap;
use std::ffi::OsString;
use std::fmt;
use std::io;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::SystemTime;

pub use config::{ConfFile, InitOptions, format_master_key, parse_master_key};
pub use crypto::{ContentCipher, KEY_LEN};
pub use dir::Dir;
pub use file::File;
pub use xattr::XattrFlags;

/// Errors when opening or creating a volume. Filesystem operations on an
/// open volume return [`std::io::Error`] with the errno a gocryptfs mount
/// would return (`raw_os_error()` is set).
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// The password does not decrypt the master key.
    WrongPassword,
    /// `gocryptfs.conf` is malformed or describes an unsupported volume.
    InvalidConfig(String),
    /// A feature of the volume that this library does not implement.
    Unsupported(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "{e}"),
            Error::WrongPassword => write!(f, "password incorrect"),
            Error::InvalidConfig(m) => write!(f, "invalid config: {m}"),
            Error::Unsupported(m) => write!(f, "unsupported: {m}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        match e {
            Error::Io(e) => e,
            Error::WrongPassword => {
                io::Error::new(io::ErrorKind::PermissionDenied, "password incorrect")
            }
            other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
        }
    }
}

/// How to unlock a volume.
pub enum Unlock<'a> {
    Password(&'a [u8]),
    /// The 32-byte master key (see [`parse_master_key`]). The feature flags
    /// are still read from the config file.
    MasterKey(&'a [u8; KEY_LEN]),
}

/// Options for [`Volume::open_with`].
#[derive(Clone, Debug)]
pub struct VolumeOptions {
    /// Path of the config file. Default: `gocryptfs.conf` in the cipherdir.
    pub config_path: Option<PathBuf>,
    /// Refuse all modifications with `EROFS`.
    pub read_only: bool,
    /// Hash names that are too long (`-longnames`, on by default).
    pub long_names: bool,
    /// Do not preallocate space before writes (`-noprealloc`). Always off on
    /// btrfs, as in the reference.
    pub no_prealloc: bool,
}

impl Default for VolumeOptions {
    fn default() -> Self {
        VolumeOptions {
            config_path: None,
            read_only: false,
            long_names: true,
            no_prealloc: false,
        }
    }
}

/// File type of a directory entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileType {
    File,
    Dir,
    Symlink,
    Fifo,
    Socket,
    CharDevice,
    BlockDevice,
}

/// File metadata with plaintext sizes, as a gocryptfs mount reports it.
#[derive(Clone, Debug)]
pub struct Metadata {
    pub file_type: FileType,
    /// Permission bits including setuid, setgid and sticky (`st_mode & 0o7777`).
    pub mode: u32,
    /// Plaintext size. For symlinks, the length of the decrypted target.
    pub size: u64,
    pub nlink: u64,
    pub uid: u32,
    pub gid: u32,
    /// Device and inode number of the backing ciphertext file.
    pub dev: u64,
    pub ino: u64,
    pub rdev: u64,
    /// 512-byte blocks used by the ciphertext.
    pub blocks: u64,
    pub blksize: u32,
    pub accessed: SystemTime,
    pub modified: SystemTime,
    pub changed: SystemTime,
    /// Birth time, if the backing filesystem records it.
    pub created: Option<SystemTime>,
}

impl Metadata {
    pub fn is_dir(&self) -> bool {
        self.file_type == FileType::Dir
    }
    pub fn is_file(&self) -> bool {
        self.file_type == FileType::File
    }
    pub fn is_symlink(&self) -> bool {
        self.file_type == FileType::Symlink
    }
}

/// An entry returned by [`Volume::read_dir`]. `.` and `..` are not included.
#[derive(Clone, Debug)]
pub struct DirEntry {
    pub name: OsString,
    pub metadata: Metadata,
}

/// Filesystem statistics of the backing filesystem.
#[derive(Clone, Debug)]
pub struct StatFs {
    pub block_size: u64,
    pub blocks: u64,
    pub blocks_free: u64,
    pub blocks_available: u64,
    pub files: u64,
    pub files_free: u64,
    /// Maximum plaintext name length.
    pub name_max: u64,
}

/// Options for [`Volume::open_file`], like [`std::fs::OpenOptions`].
#[derive(Clone, Debug)]
pub struct OpenOptions {
    pub(crate) read: bool,
    pub(crate) write: bool,
    pub(crate) create: bool,
    pub(crate) create_new: bool,
    pub(crate) truncate: bool,
    pub(crate) mode: u32,
}

impl Default for OpenOptions {
    fn default() -> Self {
        OpenOptions::new()
    }
}

impl OpenOptions {
    /// Read-only, no creation, mode 0o644 for new files (before the umask).
    pub fn new() -> OpenOptions {
        OpenOptions {
            read: true,
            write: false,
            create: false,
            create_new: false,
            truncate: false,
            mode: 0o644,
        }
    }
    pub fn read(&mut self, v: bool) -> &mut Self {
        self.read = v;
        self
    }
    pub fn write(&mut self, v: bool) -> &mut Self {
        self.write = v;
        self
    }
    /// Create the file if it does not exist. Implies `write`; turning
    /// `write` off again makes `open_file` fail with `EINVAL`, as in std.
    pub fn create(&mut self, v: bool) -> &mut Self {
        self.create = v;
        if v {
            self.write = true;
        }
        self
    }
    /// Create the file, failing with `EEXIST` if it exists. Implies `write`.
    pub fn create_new(&mut self, v: bool) -> &mut Self {
        self.create_new = v;
        if v {
            self.write = true;
        }
        self
    }
    /// Truncate to zero length. Implies `write`.
    pub fn truncate(&mut self, v: bool) -> &mut Self {
        self.truncate = v;
        if v {
            self.write = true;
        }
        self
    }
    /// Permission bits for a newly created file (subject to the process umask).
    pub fn mode(&mut self, mode: u32) -> &mut Self {
        self.mode = mode;
        self
    }
}

/// Shared per-inode state of open files: serializes writes against reads and
/// caches the file ID, as `openfiletable.Entry`.
#[derive(Default)]
pub(crate) struct FileEntry {
    pub content: RwLock<()>,
    pub id: Mutex<Option<content::FileId>>,
}

pub(crate) type QIno = (u64, u64);

pub(crate) struct Inner {
    /// `O_PATH` handle to the ciphertext directory.
    pub root: OwnedFd,
    pub content: content::ContentEnc,
    /// Also used in plaintext-names mode, for xattr names.
    pub names: names::NameTransform,
    pub plaintext_names: bool,
    pub deterministic_names: bool,
    pub long_names: bool,
    pub prealloc: bool,
    pub read_only: bool,
    pub open_files: Mutex<HashMap<QIno, (Arc<FileEntry>, usize)>>,
    pub diriv_cache: Mutex<HashMap<QIno, [u8; 16]>>,
    /// Taken exclusively while a directory is between mkdir and writing its
    /// `gocryptfs.diriv` (or between moving it away and rmdir).
    pub diriv_lock: RwLock<()>,
    /// Taken exclusively while the permissions of a write-only file are
    /// temporarily relaxed.
    pub write_only_lock: RwLock<()>,
    /// Serializes operations that add, remove or rename directory entries.
    /// A mount gets this from the kernel's directory locks; without it,
    /// concurrent changes of one long name can lose its `.name` file.
    /// Taken before `diriv_lock`.
    pub ns_lock: Mutex<()>,
}

/// An unlocked gocryptfs volume. Cheap to clone and safe to share between
/// threads.
#[derive(Clone)]
pub struct Volume {
    pub(crate) inner: Arc<Inner>,
}

impl fmt::Debug for Volume {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Volume")
            .field("plaintext_names", &self.inner.plaintext_names)
            .field("deterministic_names", &self.inner.deterministic_names)
            .field("read_only", &self.inner.read_only)
            .finish_non_exhaustive()
    }
}
