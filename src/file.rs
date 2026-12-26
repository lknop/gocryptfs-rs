//! Open files: reading, writing with read-modify-write, holes and truncate.
//! Follows `internal/fusefrontend/file.go`, `file_holes.go`,
//! `file_allocate_truncate.go` and `node_open_create.go`.

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::Arc;

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;

use crate::content::{ContentEnc, FileId, HEADER_LEN, PLAIN_BS, parse_header, random_header};
use crate::sys::{self, err, is};
use crate::volume::{DirCtx, Trailing, file_type, metadata_from_statx, qino, trailing};
use crate::{FileEntry, FileType, Inner, Metadata, OpenOptions, QIno, Volume};

/// Largest chunk handled at once; bounds the temporary buffers.
const MAX_IO: usize = 256 * PLAIN_BS as usize;

/// An open file of a [`Volume`]. Reads and writes are positional and may be
/// issued concurrently from several threads; they are serialized per inode
/// like a gocryptfs mount does.
pub struct File {
    pub(crate) inner: Arc<Inner>,
    fd: OwnedFd,
    key: QIno,
    entry: Arc<FileEntry>,
    readable: bool,
    writable: bool,
}

impl Volume {
    /// Open (and optionally create) the regular file `path`.
    pub fn open_file(&self, path: impl AsRef<Path>, opts: &OpenOptions) -> io::Result<File> {
        let inner = &self.inner;
        // As in std: creating and truncating need write access.
        if (opts.create || opts.create_new || opts.truncate) && !opts.write {
            return Err(err(Errno::INVAL));
        }
        if opts.write {
            inner.check_writable()?;
        }
        let creating = opts.create || opts.create_new;
        let _ns = creating.then(|| inner.ns_lock.lock().unwrap());
        let path = path.as_ref();
        let (dir, cname, name) = inner.child(path, Errno::ISDIR)?;
        if trailing(path) != Trailing::None {
            // Not a non-directory (child() checked that), so a directory or
            // nothing. open(2) can't create "name/" either.
            return match sys::statx_at(dir.fd.as_fd(), &cname) {
                Err(e) if !creating => Err(e),
                _ => Err(err(Errno::ISDIR)),
            };
        }
        // We always need read access for read-modify-write. O_NONBLOCK keeps
        // us from blocking on a FIFO; it does nothing for regular files.
        let access = if opts.write {
            OFlags::RDWR
        } else {
            OFlags::RDONLY
        };
        let flags = access | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let write_only = opts.write && !opts.read;

        let fd = if opts.create_new {
            self.create(&dir, &cname, &name, flags, opts.mode)?
        } else if opts.create {
            match self.open_existing(&dir, &cname, flags, write_only) {
                Err(e) if is(&e, Errno::NOENT) => {
                    match self.create(&dir, &cname, &name, flags, opts.mode) {
                        Err(e) if is(&e, Errno::EXIST) => {
                            self.open_existing(&dir, &cname, flags, write_only)?
                        }
                        r => r?,
                    }
                }
                r => r?,
            }
        } else {
            self.open_existing(&dir, &cname, flags, write_only)?
        };

        drop(_ns);
        let f = File::new(inner.clone(), fd, opts.read, opts.write)?;
        if opts.truncate {
            let _c = f.entry.content.write().unwrap();
            f.truncate(0)?;
        }
        Ok(f)
    }

    fn open_existing(
        &self,
        dir: &DirCtx,
        cname: &[u8],
        flags: OFlags,
        write_only: bool,
    ) -> io::Result<OwnedFd> {
        // Don't open device nodes or FIFOs found in the ciphertext directory:
        // a mount would not open them through gocryptfs either.
        if let Ok(st) = sys::statx_at(dir.fd.as_fd(), cname)
            && !matches!(
                file_type(st.stx_mode as u32),
                FileType::File | FileType::Dir | FileType::Symlink
            )
        {
            return Err(err(Errno::INVAL));
        }
        // The shared lock keeps us from racing open_write_only(), which
        // temporarily relaxes a file's permissions.
        let r = {
            let _g = self.inner.write_only_lock.read().unwrap();
            sys::openat(dir.fd.as_fd(), cname, flags, 0)
        };
        match r {
            Err(e) if is(&e, Errno::ACCESS) && write_only => {
                let _g = self.inner.write_only_lock.write().unwrap();
                self.open_write_only(dir, cname, flags)
            }
            r => r,
        }
    }

    fn create(
        &self,
        dir: &DirCtx,
        cname: &[u8],
        name: &[u8],
        flags: OFlags,
        mode: u32,
    ) -> io::Result<OwnedFd> {
        let inner = &self.inner;
        let flags = flags | OFlags::CREATE | OFlags::EXCL;
        if inner.is_long(cname) {
            if inner.prepare_long_name(dir, cname, name)? {
                return Err(err(Errno::EXIST));
            }
            let r = sys::openat(dir.fd.as_fd(), cname, flags, mode & 0o7777);
            if r.is_err() {
                inner.delete_long_name(dir.fd.as_fd(), cname);
            }
            r
        } else {
            sys::openat(dir.fd.as_fd(), cname, flags, mode & 0o7777)
        }
    }

    /// Because of read-modify-write we always need read permission, which a
    /// file with mode 0200 does not grant. Temporarily add it, reopen, and
    /// restore the mode (openWriteOnlyFile).
    fn open_write_only(&self, dir: &DirCtx, cname: &[u8], flags: OFlags) -> io::Result<OwnedFd> {
        let wo = sys::openat(
            dir.fd.as_fd(),
            cname,
            OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            0,
        )?;
        let st = sys::fstatx(wo.as_fd())?;
        let perms = st.stx_mode as u32 & 0o7777;
        if perms & 0o400 != 0 {
            log::warn!("openWriteOnlyFile: unexpected permissions {perms:#o}, returning EPERM");
            return Err(err(Errno::PERM));
        }
        sys::retry(|| rustix::fs::fchmod(&wo, Mode::from_raw_mode(perms | 0o400)))?;
        let p = sys::proc_path(wo.as_fd(), b"");
        let res = sys::retry(|| {
            rustix::fs::open(
                p.as_c_str(),
                (flags & !OFlags::NOFOLLOW) | OFlags::CLOEXEC,
                Mode::empty(),
            )
        });
        if let Err(e) = sys::retry(|| rustix::fs::fchmod(&wo, Mode::from_raw_mode(perms))) {
            log::warn!("openWriteOnlyFile: reverting permissions failed: {e}");
        }
        res
    }
}

impl File {
    fn new(inner: Arc<Inner>, fd: OwnedFd, readable: bool, writable: bool) -> io::Result<File> {
        let st = sys::fstatx(fd.as_fd())?;
        match file_type(st.stx_mode as u32) {
            FileType::File => {}
            FileType::Dir => return Err(err(Errno::ISDIR)),
            _ => return Err(err(Errno::INVAL)),
        }
        let key = qino(&st);
        let entry = {
            let mut table = inner.open_files.lock().unwrap();
            let slot = table
                .entry(key)
                .or_insert_with(|| (Arc::new(FileEntry::default()), 0));
            slot.1 += 1;
            slot.0.clone()
        };
        Ok(File {
            inner,
            fd,
            key,
            entry,
            readable,
            writable,
        })
    }

    fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    pub(crate) fn raw_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    fn ce(&self) -> &ContentEnc {
        &self.inner.content
    }

    /// Read the file ID from the header. `None` for an empty file. A file with
    /// only a header is also treated as empty, which makes file ID poisoning
    /// harder (readFileID).
    fn read_file_id(&self) -> io::Result<Option<FileId>> {
        let mut buf = [0u8; HEADER_LEN as usize + 1];
        let n = sys::pread_full(self.fd(), &mut buf, 0)?;
        if n < buf.len() {
            if n != 0 {
                log::warn!(
                    "ino{}: readFileID: incomplete file, got {n} instead of {} bytes",
                    self.key.1,
                    buf.len()
                );
            }
            return Ok(None);
        }
        match parse_header(&buf[..HEADER_LEN as usize]) {
            Ok(id) => Ok(Some(id)),
            Err(e) => {
                log::warn!("ino{}: corrupt header: {e}", self.key.1);
                Err(err(Errno::IO))
            }
        }
    }

    fn file_id(&self) -> io::Result<Option<FileId>> {
        let mut id = self.entry.id.lock().unwrap();
        if id.is_none() {
            *id = self.read_file_id()?;
        }
        Ok(*id)
    }

    /// Make sure the file ID is known, creating a header for an empty file.
    /// Returns true if a header was created. Caller holds the content lock.
    fn load_or_create_file_id(&self) -> io::Result<(FileId, bool)> {
        let mut id = self.entry.id.lock().unwrap();
        if let Some(i) = *id {
            return Ok((i, false));
        }
        if let Some(i) = self.read_file_id()? {
            *id = Some(i);
            return Ok((i, false));
        }
        let new_id = self.write_header()?;
        *id = Some(new_id);
        Ok((new_id, true))
    }

    /// Write a fresh header to an empty file (createHeader).
    fn write_header(&self) -> io::Result<FileId> {
        let (new_id, buf) = random_header();
        if self.inner.prealloc {
            sys::prealloc(self.fd(), 0, HEADER_LEN)?;
        }
        sys::pwrite_all(self.fd(), &buf, 0)?;
        Ok(new_id)
    }

    /// Remove the header written to a file that was empty, after the write
    /// that needed it failed.
    fn kill_header(&self) {
        *self.entry.id.lock().unwrap() = None;
        if let Err(e) = sys::retry(|| rustix::fs::ftruncate(&self.fd, 0)) {
            log::warn!("ino{}: rollback of the file header failed: {e}", self.key.1);
        }
    }

    /// Fail with `EFBIG`, before changing anything, if the file would grow
    /// past `end` bytes of plaintext that can't be addressed: the
    /// ciphertext offset must fit in an `i64` (`off_t`).
    fn check_end(&self, end: Option<u64>) -> io::Result<u64> {
        match end {
            Some(e) if e <= self.ce().max_plain_size() => Ok(e),
            _ => Err(err(Errno::FBIG)),
        }
    }

    /// Decrypt `length` bytes at plaintext offset `off` (doRead). Short at EOF.
    fn do_read(&self, off: u64, length: u64) -> io::Result<Vec<u8>> {
        let Some(id) = self.file_id()? else {
            return Ok(Vec::new());
        };
        let blocks = ContentEnc::explode_plain_range(off, length);
        if blocks.is_empty() {
            return Ok(Vec::new());
        }
        let (c_off, c_len) = self.ce().joint_ciphertext_range(&blocks);
        if c_off > i64::MAX as u64 {
            return Err(err(Errno::FBIG));
        }
        let mut ct = vec![0u8; c_len as usize];
        let n = sys::pread_full(self.fd(), &mut ct, c_off)?;
        ct.truncate(n);
        if ct.is_empty() {
            return Ok(Vec::new());
        }
        let first = blocks[0].block_no;
        let plain = self.ce().decrypt_blocks(&ct, first, &id).map_err(|e| {
            log::warn!(
                "ino{}: corrupt block #{}: {}",
                self.key.1,
                e.block_no,
                e.reason
            );
            err(Errno::IO)
        })?;
        let skip = blocks[0].skip as usize;
        let want = skip + length as usize;
        Ok(if plain.len() > skip {
            plain[skip..plain.len().min(want)].to_vec()
        } else {
            Vec::new()
        })
    }

    /// Encrypt `data` and write it at plaintext offset `off` (doWrite).
    /// Caller holds the content lock exclusively.
    fn do_write(&self, data: &[u8], off: u64) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.check_end(off.checked_add(data.len() as u64))?;
        let (id, was_empty) = self.load_or_create_file_id()?;
        let res = self.do_write_blocks(data, off, &id);
        if res.is_err() && was_empty {
            self.kill_header();
        }
        res
    }

    fn do_write_blocks(&self, data: &[u8], off: u64, id: &FileId) -> io::Result<()> {
        let blocks = ContentEnc::explode_plain_range(off, data.len() as u64);
        let (c_off, _) = self.ce().joint_ciphertext_range(&blocks);
        let mut pos = 0usize;
        let mut to_encrypt = Vec::with_capacity(blocks.len());
        for b in &blocks {
            let chunk = &data[pos..pos + b.length as usize];
            pos += b.length as usize;
            if b.is_partial() {
                let old = self.do_read(b.block_no * PLAIN_BS, PLAIN_BS).map_err(|e| {
                    log::warn!("ino{}: RMW read failed: {e}", self.key.1);
                    e
                })?;
                to_encrypt.push(ContentEnc::merge_blocks(&old, chunk, b.skip as usize));
            } else {
                to_encrypt.push(chunk.to_vec());
            }
        }
        let ct = self
            .ce()
            .encrypt_blocks(&to_encrypt, blocks[0].block_no, id);
        if self.inner.prealloc {
            sys::prealloc(self.fd(), c_off, ct.len() as u64)?;
        }
        sys::pwrite_all(self.fd(), &ct, c_off)
    }

    fn stat_plain_size(&self) -> io::Result<u64> {
        let st = sys::fstatx(self.fd())?;
        Ok(self.ce().cipher_size_to_plain_size(st.stx_size))
    }

    /// Zero-pad the last block to the block boundary (zeroPad).
    fn zero_pad(&self, plain_size: u64) -> io::Result<()> {
        let last = plain_size % PLAIN_BS;
        if last == 0 {
            return Ok(());
        }
        self.do_write(&vec![0u8; (PLAIN_BS - last) as usize], plain_size)
    }

    /// If a write at `off` creates a hole, the old last block must be padded
    /// to full size first (writePadHole).
    fn write_pad_hole(&self, off: u64) -> io::Result<()> {
        let plain_size = self.stat_plain_size()?;
        let next_block = ContentEnc::plain_off_to_block_no(plain_size);
        let target_block = ContentEnc::plain_off_to_block_no(off);
        if target_block <= next_block {
            return Ok(());
        }
        self.zero_pad(plain_size)
    }

    /// Caller holds the content lock exclusively.
    fn truncate(&self, new_size: u64) -> io::Result<()> {
        self.check_end(Some(new_size))?;
        if new_size == 0 {
            sys::retry(|| rustix::fs::ftruncate(&self.fd, 0))?;
            // Truncate to zero kills the file header.
            *self.entry.id.lock().unwrap() = None;
            return Ok(());
        }
        let old_size = self.stat_plain_size()?;
        if new_size == old_size {
            return Ok(());
        }
        if new_size > old_size {
            let res = self.truncate_grow(old_size, new_size);
            if res.is_err() {
                self.undo_growth(old_size);
            }
            return res;
        }
        // Shrink: rewrite the new last block if it is partial.
        let block_no = ContentEnc::plain_off_to_block_no(new_size);
        let cipher_off = self.ce().block_no_to_cipher_off(block_no);
        let plain_off = block_no * PLAIN_BS;
        let last_len = new_size - plain_off;
        let data = if last_len > 0 {
            self.do_read(plain_off, last_len)?
        } else {
            Vec::new()
        };
        // Overwrite the block in place before cutting the file: that needs no
        // new disk space, so a full disk can't lose the block. If the block
        // is a hole it does, so reserve it first, or a short write would
        // leave it neither a hole nor valid.
        let mut end = cipher_off;
        if !data.is_empty() {
            let (id, _) = self.load_or_create_file_id()?;
            let ct = self.ce().encrypt_blocks(&[data], block_no, &id);
            if self.inner.prealloc {
                sys::prealloc(self.fd(), cipher_off, ct.len() as u64)?;
            }
            sys::pwrite_all(self.fd(), &ct, cipher_off)?;
            end += ct.len() as u64;
        }
        sys::retry(|| rustix::fs::ftruncate(&self.fd, end))
    }

    /// Grow the file; new blocks in the middle become holes (truncateGrowFile).
    fn truncate_grow(&self, old: u64, new: u64) -> io::Result<()> {
        let new_eof = new - 1;
        if old > 0
            && ContentEnc::plain_off_to_block_no(old - 1)
                == ContentEnc::plain_off_to_block_no(new_eof)
        {
            // Grows within one block: write a single zero at the end.
            return self.do_write(&[0u8], new_eof);
        }
        self.zero_pad(old)?;
        if new.is_multiple_of(PLAIN_BS) {
            if old == 0 {
                // The file was empty and had no header. Create one.
                let id = self.write_header()?;
                *self.entry.id.lock().unwrap() = Some(id);
            }
            let c_size = self.ce().plain_size_to_cipher_size(new);
            return sys::retry(|| rustix::fs::ftruncate(&self.fd, c_size));
        }
        self.do_write(&[0u8], new_eof)
    }

    /// After a failed write or grow: shrink the file back to `old` bytes, so
    /// that the padding of its last block doesn't remain. Best effort.
    fn undo_growth(&self, old: u64) {
        match self.stat_plain_size() {
            Ok(now) if now > old => {
                if let Err(e) = self.truncate(old) {
                    log::warn!("ino{}: undoing a failed grow failed: {e}", self.key.1);
                }
            }
            _ => {}
        }
    }

    /// Read up to `buf.len()` bytes at offset `off`. Returns the number of
    /// bytes read, which is short only at the end of the file.
    pub fn read_at(&self, buf: &mut [u8], off: u64) -> io::Result<usize> {
        if !self.readable {
            return Err(err(Errno::BADF));
        }
        // No file extends past max_plain_size(), so reading there finds EOF.
        let max = self.ce().max_plain_size();
        if off >= max {
            return Ok(0);
        }
        let buf_len = buf.len().min(usize::try_from(max - off).unwrap_or(usize::MAX));
        let buf = &mut buf[..buf_len];
        let _c = self.entry.content.read().unwrap();
        let mut done = 0;
        while done < buf.len() {
            let want = (buf.len() - done).min(MAX_IO);
            let data = self.do_read(off + done as u64, want as u64)?;
            buf[done..done + data.len()].copy_from_slice(&data);
            done += data.len();
            if data.len() < want {
                break;
            }
        }
        Ok(done)
    }

    /// Write all of `data` at offset `off`, extending the file as needed.
    pub fn write_at(&self, data: &[u8], off: u64) -> io::Result<usize> {
        if !self.writable {
            return Err(err(Errno::BADF));
        }
        // Like pwrite(2), an empty write does not extend the file.
        if data.is_empty() {
            return Ok(0);
        }
        self.check_end(off.checked_add(data.len() as u64))?;
        let _c = self.entry.content.write().unwrap();
        let old_size = self.stat_plain_size()?;
        let res = self.write_pad_hole(off).and_then(|()| {
            let mut done = 0;
            while done < data.len() {
                let n = (data.len() - done).min(MAX_IO);
                self.do_write(&data[done..done + n], off + done as u64)?;
                done += n;
            }
            Ok(())
        });
        if let Err(e) = res {
            // Like pwrite(2), a failed write leaves the size as it was.
            // (A partly written chunk keeps what was written, as there.)
            if off > old_size {
                self.undo_growth(old_size);
            }
            return Err(e);
        }
        Ok(data.len())
    }

    /// Truncate or extend the file to `size` bytes (ftruncate).
    pub fn set_len(&self, size: u64) -> io::Result<()> {
        if !self.writable {
            return Err(err(Errno::BADF));
        }
        let _c = self.entry.content.write().unwrap();
        self.truncate(size)
    }

    /// Metadata of the open file (fstat), with the plaintext size.
    pub fn metadata(&self) -> io::Result<Metadata> {
        let st = sys::fstatx(self.fd())?;
        Ok(metadata_from_statx(
            &st,
            self.ce().cipher_size_to_plain_size(st.stx_size),
        ))
    }

    /// Plaintext size of the file.
    pub fn len(&self) -> io::Result<u64> {
        self.stat_plain_size()
    }

    pub fn is_empty(&self) -> io::Result<bool> {
        Ok(self.len()? == 0)
    }

    /// Set access and/or modification time. `None` leaves a time unchanged.
    /// Works on a file opened read-only.
    pub fn set_times(
        &self,
        accessed: Option<std::time::SystemTime>,
        modified: Option<std::time::SystemTime>,
    ) -> io::Result<()> {
        crate::dir::set_times_fd(&self.inner, self.fd(), accessed, modified)
    }

    /// chmod. Works on a file opened read-only.
    pub fn set_permissions(&self, mode: u32) -> io::Result<()> {
        crate::dir::set_permissions_fd(&self.inner, self.fd(), mode)
    }

    /// Whether the file was opened for writing.
    pub fn is_writable(&self) -> bool {
        self.writable
    }

    /// fsync the backing file.
    pub fn sync_all(&self) -> io::Result<()> {
        sys::retry(|| rustix::fs::fsync(&self.fd))
    }

    /// fdatasync the backing file.
    pub fn sync_data(&self) -> io::Result<()> {
        sys::retry(|| rustix::fs::fdatasync(&self.fd))
    }
}

impl std::fmt::Debug for File {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("File")
            .field("dev", &self.key.0)
            .field("ino", &self.key.1)
            .field("readable", &self.readable)
            .field("writable", &self.writable)
            .finish()
    }
}

impl Drop for File {
    fn drop(&mut self) {
        let mut table = self.inner.open_files.lock().unwrap();
        if let Some(slot) = table.get_mut(&self.key) {
            slot.1 -= 1;
            if slot.1 == 0 {
                table.remove(&self.key);
            }
        }
    }
}
