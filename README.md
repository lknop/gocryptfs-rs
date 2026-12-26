# gocryptfs-rs

A Rust library that reads and writes [gocryptfs](https://github.com/rfjakob/gocryptfs)
encrypted directories in-process: no FUSE, no separate gocryptfs process, no
privileges. It is meant to sit behind an in-process file server (for example
an SMB server library) that serves the decrypted view.

The on-disk format and behaviour are ported from the Go implementation
(`internal/configfile`, `contentenc`, `nametransform`, `fusefrontend`), which
is the reference. A volume written by this library can be mounted by
gocryptfs and vice versa.

**Status:** young and not independently audited. It is tested against the
real gocryptfs as described under [Testing](#testing); use copies of
important data until you trust it.

```rust
use gocryptfs::{OpenOptions, Volume};

let vol = Volume::open("/srv/cipher", b"password")?;
for e in vol.read_dir("docs")? {
    println!("{:?} {} bytes, modified {:?}", e.name, e.metadata.size, e.metadata.modified);
}
let f = vol.open_file("docs/new.txt", OpenOptions::new().create(true))?;
f.write_at(b"hello\n", 0)?;
vol.rename("docs/new.txt", "docs/renamed.txt")?;
```

## API

Paths are plaintext paths relative to the volume root (`""` is the root);
`..` is rejected. A trailing `/` means the entry must be a directory, as in
the kernel. Errors are `std::io::Error` with the errno a gocryptfs mount
would return (`raw_os_error()`), so they map directly to protocol status
codes. The library also does the checks the kernel does in front of a mount:
NUL bytes in names, xattr name length, offsets past what `off_t` can hold,
open modes.

- `Volume::open`, `open_with` (password or master key, read-only, `-noprealloc`,
  custom config path), `Volume::init` (like `gocryptfs -init`),
  `parse_master_key`, `format_master_key`
- `metadata`, `read_dir` (entries with metadata), `statfs`
- `open_file` → `File::{read_at, write_at, set_len, len, metadata, sync_all,
  sync_data, set_times, set_permissions}` and the xattr calls
- `open_dir` → `Dir::{read_dir, metadata, set_times, set_permissions}`, the
  xattr calls, and `get_child_xattr`/`list_child_xattr` for its entries
- `create_dir`, `remove_dir`, `remove_file`, `rename`, `rename_noreplace`
- `symlink`, `read_link`, `hard_link`
- `set_permissions`, `set_owner`, `set_times`, `set_len`
- `get_xattr`, `set_xattr`, `remove_xattr`, `list_xattr` (for example Samba's
  `user.DOSATTRIB`; stored encrypted as `user.gocryptfs.*`, ACLs pass through)

`Volume` is `Clone + Send + Sync`; share it between threads. Reads and writes
on the same inode are serialized like in gocryptfs (also across hard links),
so concurrent clients cannot tear blocks. Operations that add, remove or
rename entries are serialized per volume, which a mount gets from the
kernel's directory locks; they are fast, so this costs little.

`File` and `Dir` hold an open descriptor, so they keep working on their file or
directory after it is renamed, which handle-based protocols such as SMB need.

## Supported volumes

Everything the current gocryptfs mounts in forward mode: AES-256-GCM,
AES-SIV and XChaCha20-Poly1305 content, EME names with per-directory IVs or
`-deterministic-names`, long names and `-longnamemax`, `-plaintextnames`, and
the older formats back to v0.7 (no HKDF, padded base64). Formats gocryptfs
rejects (v0.4 to v0.6) are rejected too.

Not supported: reverse mode, FIDO2 unlocking (unlock with the master key
instead), `-sharedstorage`, `-badname`, macOS Unicode normalization.

## Things to know

- **Linux only.** Path resolution uses `openat(O_PATH | O_NOFOLLOW)` one
  component at a time, like the reference, so a symlink inside the ciphertext
  directory (or a client-created one with `-plaintextnames`) can never lead an
  operation outside the volume. xattrs and chmod need `/proc/self/fd`.
- **Exclusive access is assumed.** Directory IVs are cached; don't let another
  writer (a gocryptfs mount, a sync tool) modify the directory while a
  `Volume` is open.
- **Modes are subject to the process umask** when files and directories are
  created, as with any `open(2)`/`mkdir(2)`. Set the umask to 0 if the server
  computes final modes itself.
- **Holes:** writes past the end of the file create holes like the
  reference; zero-length writes do nothing.
- **Full disks:** space is reserved with `fallocate` before each write, as in
  gocryptfs, so running out of space fails the write and leaves stored data
  intact. Not on btrfs (as in gocryptfs) or filesystems without `fallocate`.
- **Keys** are overwritten in memory when a `Volume` is dropped.

## Testing

- `cargo test`: unit tests (EME known-answer vectors, size math), the example
  volumes from the gocryptfs repo (`tests/fixtures`) opened by password and by
  master key, and model-based tests on fresh volumes of every flavour.
- `tests/interop.rs` (part of `cargo test`; needs `gocryptfs` in `PATH` or
  `$GOCRYPTFS`, but no FUSE mount; tested with gocryptfs 2.7.1-dev, and
  older releases may want `fusermount` installed even for `-fsck`): writes with this library, then has
  `gocryptfs -fsck` check the result: resizes at every block boundary, long
  names, the 255-byte name limit, every volume flavour, damaged files,
  renames over existing files, concurrent writers through hard links. With
  `$SMALL_FS` pointing at a small filesystem it also fills the disk and checks
  that nothing stored is lost.
- `tests/full_disk.rs`, also only with `$SMALL_FS`: a write that fails while
  another program takes the freed space keeps the stored data.
- `examples/gcfs.rs` with `scripts/crosscheck.sh`: on a machine with FUSE and
  the reference gocryptfs, Rust and gocryptfs create, fill and fuzz volumes of
  every flavour and check each other's work: through real mounts, with
  `gocryptfs -fsck`, and with random operations compared errno by errno
  against a plain directory.

## Differences from the reference

These came out of the cross-checks. Both are bugs in gocryptfs (master,
ecedf7a); this library behaves the way gocryptfs intends:

1. Renaming a directory onto an existing *empty* directory whose name is long
   (hashed) loses the target's `gocryptfs.longname.*.name` file. The renamed
   directory then disappears from listings and `-fsck` reports it as corrupt.
   gocryptfs-rs recreates the `.name` file.
2. `gocryptfs -fsck` reports false "error looking up … no such file or
   directory" errors in a directory with more than about 20 subdirectories,
   even on volumes that only gocryptfs touched and that mount fine. (The
   number matches the size of its `dirCache`; the exact mechanism is not
   traced.) `scripts/crosscheck.sh` ignores exactly these lines.

Also, `hard_link` checks for a missing source (`ENOENT`) before an existing
target, as the kernel does in front of a gocryptfs mount, and a `.name` file
left without its entry by a crash is replaced instead of blocking the name
with `EEXIST`.

Shrinking a file to a size within a block overwrites that block before
truncating, where gocryptfs truncates first and can lose the block's kept part
when the disk is full. A crash in between can still leave the block unreadable.

Kept as in gocryptfs: an all-zero ciphertext block reads as zeros (a hole),
also in xattr values.

## License

MIT, like gocryptfs, which this is a port of. The test fixtures are copied
from the gocryptfs repository.
