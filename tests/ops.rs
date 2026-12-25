//! Operations on fresh volumes of every flavour, checked against a model.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use gocryptfs::{FileType, InitOptions, OpenOptions, Unlock, Volume, VolumeOptions, XattrFlags};

const PW: &[u8] = b"test";

fn variants() -> Vec<(&'static str, InitOptions)> {
    let base = InitOptions {
        scrypt_log_n: 10,
        ..Default::default()
    };
    vec![
        ("default", base.clone()),
        (
            "plaintextnames",
            InitOptions {
                plaintext_names: true,
                ..base.clone()
            },
        ),
        (
            "deterministic",
            InitOptions {
                deterministic_names: true,
                ..base.clone()
            },
        ),
        (
            "xchacha",
            InitOptions {
                xchacha: true,
                ..base.clone()
            },
        ),
        (
            "aessiv",
            InitOptions {
                aessiv: true,
                ..base.clone()
            },
        ),
        (
            "longnamemax62",
            InitOptions {
                long_name_max: 62,
                ..base.clone()
            },
        ),
    ]
}

fn new_volume(opts: &InitOptions) -> (tempfile::TempDir, Volume) {
    let tmp = tempfile::tempdir().unwrap();
    Volume::init(tmp.path(), PW, opts).unwrap();
    let vol = Volume::open(tmp.path(), PW).unwrap();
    (tmp, vol)
}

fn errno(e: io::Error) -> i32 {
    e.raw_os_error()
        .unwrap_or_else(|| panic!("no errno in {e:?}"))
}

/// Tiny deterministic PRNG (xorshift64*), so failures are reproducible.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn read_all(vol: &Volume, path: &str) -> Vec<u8> {
    let f = vol.open_file(path, &OpenOptions::new()).unwrap();
    let len = f.len().unwrap() as usize;
    let mut buf = vec![0u8; len + 100];
    let n = f.read_at(&mut buf, 0).unwrap();
    buf.truncate(n);
    buf
}

#[test]
fn random_content_ops_match_model() {
    for (name, opts) in variants() {
        let (_t, vol) = new_volume(&opts);
        let mut rng = Rng(0x9E3779B97F4A7C15 ^ name.len() as u64);
        let files = ["a", "b", "c"];
        let mut model: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
        for f in files {
            vol.open_file(f, OpenOptions::new().create_new(true))
                .unwrap();
            model.insert(f, Vec::new());
        }
        for step in 0..600 {
            let f = files[rng.below(3) as usize];
            let m = model.get_mut(f).unwrap();
            let h = vol
                .open_file(f, OpenOptions::new().read(true).write(true))
                .unwrap();
            match rng.below(10) {
                0..=4 => {
                    // Write, sometimes far past EOF to create holes.
                    let max_off = if rng.below(5) == 0 {
                        300_000
                    } else {
                        m.len() as u64 + 5000
                    };
                    let off = rng.below(max_off + 1) as usize;
                    let len = match rng.below(4) {
                        0 => rng.below(10),
                        1 => rng.below(5000),
                        2 => 4096,
                        _ => rng.below(70_000),
                    } as usize;
                    let data: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
                    h.write_at(&data, off as u64).unwrap();
                    if len > 0 {
                        if m.len() < off + len {
                            m.resize(off + len, 0);
                        }
                        m[off..off + len].copy_from_slice(&data);
                    }
                }
                5 | 6 => {
                    let size = match rng.below(3) {
                        0 => 0,
                        1 => rng.below(m.len() as u64 + 1),
                        _ => rng.below(m.len() as u64 + 20_000),
                    } as usize;
                    h.set_len(size as u64).unwrap();
                    m.resize(size, 0);
                }
                _ => {
                    let off = rng.below(m.len() as u64 + 100) as usize;
                    let len = rng.below(20_000) as usize;
                    let mut buf = vec![0u8; len];
                    let n = h.read_at(&mut buf, off as u64).unwrap();
                    let want: &[u8] = if off >= m.len() {
                        &[]
                    } else {
                        &m[off..m.len().min(off + len)]
                    };
                    assert_eq!(
                        &buf[..n],
                        want,
                        "{name} step {step}: read {f} off={off} len={len}"
                    );
                }
            }
            assert_eq!(
                h.len().unwrap(),
                m.len() as u64,
                "{name} step {step}: size of {f}"
            );
        }
        for (f, m) in &model {
            assert_eq!(&read_all(&vol, f), m, "{name}: final content of {f}");
            assert_eq!(vol.metadata(f).unwrap().size, m.len() as u64);
        }
    }
}

#[test]
fn directories_names_and_links() {
    for (name, opts) in variants() {
        let (tmp, vol) = new_volume(&opts);
        let long = "L".repeat(255);
        vol.create_dir("d1", 0o755).unwrap();
        vol.create_dir(format!("d1/{long}"), 0o700).unwrap();
        let deep = format!("d1/{long}/{long}");
        let f = vol
            .open_file(&deep, OpenOptions::new().create_new(true).mode(0o600))
            .unwrap();
        f.write_at(b"deep", 0).unwrap();
        drop(f);
        assert_eq!(read_all(&vol, &deep), b"deep", "{name}");
        assert_eq!(
            errno(vol.create_dir("d1", 0o755).unwrap_err()),
            17,
            "{name}: EEXIST"
        );
        assert_eq!(
            errno(
                vol.open_file("x".repeat(256), OpenOptions::new().create(true))
                    .unwrap_err()
            ),
            36
        );

        // Rename a directory with a long name to another parent: contents
        // stay readable because they are encrypted under the dir's own IV.
        vol.create_dir("d2", 0o755).unwrap();
        vol.rename(format!("d1/{long}"), format!("d2/{long}"))
            .unwrap();
        assert_eq!(
            read_all(&vol, &format!("d2/{long}/{long}")),
            b"deep",
            "{name}"
        );
        assert!(vol.metadata(format!("d1/{long}")).is_err());

        // Rename over an existing empty directory, then over a file.
        vol.create_dir("empty", 0o755).unwrap();
        vol.rename("d1", "empty").unwrap();
        assert!(vol.metadata("d1").is_err());
        assert!(vol.metadata("empty").unwrap().is_dir());
        vol.open_file("f1", OpenOptions::new().create(true))
            .unwrap()
            .write_at(b"one", 0)
            .unwrap();
        vol.open_file("f2", OpenOptions::new().create(true))
            .unwrap()
            .write_at(b"two", 0)
            .unwrap();
        vol.rename("f1", "f2").unwrap();
        assert_eq!(read_all(&vol, "f2"), b"one");
        assert_eq!(errno(vol.rename_noreplace("f2", "empty").unwrap_err()), 17);

        // Non-empty rmdir fails, empty succeeds; the d2 tree goes away.
        assert_eq!(
            errno(vol.remove_dir("d2").unwrap_err()),
            39,
            "{name}: ENOTEMPTY"
        );
        vol.remove_file(format!("d2/{long}/{long}")).unwrap();
        vol.remove_dir(format!("d2/{long}")).unwrap();
        vol.remove_dir("d2").unwrap();

        // Symlinks, including a long name and a long target.
        let target = format!("/{}", "t".repeat(3000));
        vol.symlink(&target, &long).unwrap();
        assert_eq!(vol.read_link(&long).unwrap(), Path::new(&target));
        let md = vol.metadata(&long).unwrap();
        assert_eq!(md.file_type, FileType::Symlink);
        assert_eq!(md.size, target.len() as u64);
        // Never followed when resolving paths.
        vol.symlink("empty", "link-to-dir").unwrap();
        assert_eq!(
            errno(vol.metadata("link-to-dir/x").unwrap_err()),
            20,
            "{name}: ENOTDIR"
        );

        // Hard links share content and the open file state.
        vol.hard_link("f2", format!("hl-{}", &long[3..])).unwrap();
        let a = vol.open_file("f2", OpenOptions::new().write(true)).unwrap();
        let b = vol
            .open_file(format!("hl-{}", &long[3..]), &OpenOptions::new())
            .unwrap();
        a.set_len(0).unwrap();
        a.write_at(b"shared", 0).unwrap();
        let mut buf = [0u8; 16];
        let n = b.read_at(&mut buf, 0).unwrap();
        assert_eq!(&buf[..n], b"shared");
        assert_eq!(vol.metadata("f2").unwrap().nlink, 2);
        // Renaming one hard link onto the other is a no-op that keeps both.
        vol.rename(format!("hl-{}", &long[3..]), "f2").unwrap();
        assert!(vol.metadata(format!("hl-{}", &long[3..])).is_ok());

        // Listing shows exactly the plaintext names.
        let mut names: Vec<String> = vol
            .read_dir("")
            .unwrap()
            .into_iter()
            .map(|e| e.name.into_string().unwrap())
            .collect();
        names.sort();
        let mut want = vec![
            "empty".to_string(),
            "f2".into(),
            format!("hl-{}", &long[3..]),
            "link-to-dir".into(),
            long.clone(),
        ];
        want.sort();
        assert_eq!(names, want, "{name}");

        // Paths never escape the root.
        assert_eq!(errno(vol.metadata("../etc").unwrap_err()), 22);
        if opts.plaintext_names {
            assert_eq!(
                errno(vol.metadata("gocryptfs.conf").unwrap_err()),
                1,
                "EPERM"
            );
        } else {
            assert!(vol.metadata("gocryptfs.conf").is_err());
        }

        // Permissions, times and statfs.
        vol.set_permissions("f2", 0o640).unwrap();
        assert_eq!(vol.metadata("f2").unwrap().mode, 0o640);
        let t = std::time::UNIX_EPOCH + std::time::Duration::new(1_000_000_000, 123);
        vol.set_times("f2", None, Some(t)).unwrap();
        assert_eq!(vol.metadata("f2").unwrap().modified, t);
        assert!(vol.statfs().unwrap().blocks > 0);

        // Read-only volumes refuse modifications.
        let ro = Volume::open_with(
            tmp.path(),
            Unlock::Password(PW),
            &VolumeOptions {
                read_only: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(read_all(&ro, "f2"), b"shared");
        assert_eq!(
            errno(ro.create_dir("nope", 0o755).unwrap_err()),
            30,
            "EROFS"
        );
        assert_eq!(
            errno(
                ro.open_file("f2", OpenOptions::new().write(true))
                    .unwrap_err()
            ),
            30
        );
    }
}

#[test]
fn xattrs() {
    for (name, opts) in variants() {
        let (_t, vol) = new_volume(&opts);
        vol.open_file("f", OpenOptions::new().create(true)).unwrap();
        for p in ["f", ""] {
            vol.set_xattr(p, "user.DOSATTRIB", b"\x01\x02value", XattrFlags::default())
                .unwrap();
            vol.set_xattr(p, "user.empty", b"", XattrFlags::default())
                .unwrap();
            assert_eq!(
                vol.get_xattr(p, "user.DOSATTRIB").unwrap(),
                b"\x01\x02value",
                "{name}"
            );
            assert_eq!(vol.get_xattr(p, "user.empty").unwrap(), b"");
            let mut l = vol.list_xattr(p).unwrap();
            l.sort();
            assert_eq!(l, vec!["user.DOSATTRIB", "user.empty"], "{name}");
            let e = vol
                .set_xattr(
                    p,
                    "user.empty",
                    b"x",
                    XattrFlags {
                        create: true,
                        replace: false,
                    },
                )
                .unwrap_err();
            assert_eq!(errno(e), 17);
            vol.remove_xattr(p, "user.empty").unwrap();
            assert_eq!(
                errno(vol.get_xattr(p, "user.empty").unwrap_err()),
                61,
                "ENODATA"
            );
        }
    }
}

#[test]
fn write_only_file_and_modes() {
    let (_t, vol) = new_volume(&variants()[0].1);
    let f = vol
        .open_file("wo", OpenOptions::new().create(true))
        .unwrap();
    f.write_at(b"abc", 0).unwrap();
    drop(f);
    vol.set_permissions("wo", 0o200).unwrap();
    // Writing needs read-modify-write, so the library briefly relaxes the mode.
    let f = vol
        .open_file("wo", OpenOptions::new().read(false).write(true))
        .unwrap();
    f.write_at(b"X", 1).unwrap();
    drop(f);
    assert_eq!(vol.metadata("wo").unwrap().mode, 0o200);
    vol.set_permissions("wo", 0o600).unwrap();
    assert_eq!(read_all(&vol, "wo"), b"aXc");

    // A directory without write permission can still be removed.
    vol.create_dir("ro-dir", 0o500).unwrap();
    assert_eq!(vol.metadata("ro-dir").unwrap().mode, 0o500);
    vol.remove_dir("ro-dir").unwrap();
}

/// Renaming a directory onto an existing empty directory with a long name
/// must keep the target's .name file (the reference loses it).
#[test]
fn rename_dir_onto_empty_long_dir() {
    for (name, opts) in variants() {
        let (_t, vol) = new_volume(&opts);
        let long = "x".repeat(240);
        vol.create_dir(&long, 0o755).unwrap();
        vol.create_dir("src", 0o755).unwrap();
        vol.open_file("src/f", OpenOptions::new().create(true))
            .unwrap()
            .write_at(b"payload", 0)
            .unwrap();
        vol.rename("src", &long).unwrap();
        let names: Vec<_> = vol
            .read_dir("")
            .unwrap()
            .into_iter()
            .map(|e| e.name.into_string().unwrap())
            .collect();
        assert_eq!(names, vec![long.clone()], "{name}");
        assert_eq!(read_all(&vol, &format!("{long}/f")), b"payload");
    }
}

/// Threads writing neighbouring, unaligned ranges of one file through their
/// own handles share ciphertext blocks; per-inode locking must keep every
/// read-modify-write intact.
#[test]
fn concurrent_writers_do_not_tear_blocks() {
    let (_t, vol) = new_volume(&variants()[0].1);
    vol.open_file("shared", OpenOptions::new().create(true))
        .unwrap();
    const THREADS: usize = 8;
    const REGION: usize = 3001; // deliberately not block aligned
    std::thread::scope(|s| {
        for t in 0..THREADS {
            let vol = vol.clone();
            s.spawn(move || {
                let f = vol
                    .open_file("shared", OpenOptions::new().write(true))
                    .unwrap();
                for round in 0..40u8 {
                    let data = vec![(t as u8) << 4 | (round & 0xf); REGION];
                    f.write_at(&data, (t * REGION) as u64).unwrap();
                    let mut back = vec![0u8; REGION];
                    assert_eq!(f.read_at(&mut back, (t * REGION) as u64).unwrap(), REGION);
                    assert_eq!(back, data);
                }
            });
        }
    });
    let all = read_all(&vol, "shared");
    assert_eq!(all.len(), THREADS * REGION);
    for t in 0..THREADS {
        assert!(
            all[t * REGION..(t + 1) * REGION]
                .iter()
                .all(|&b| b == (t as u8) << 4 | (39 & 0xf))
        );
    }
}

/// Directory and file handles keep working on their object after a rename,
/// for listing, metadata, times, permissions and xattrs.
#[test]
fn handles_follow_renames() {
    for (name, opts) in variants() {
        let (_t, vol) = new_volume(&opts);
        vol.create_dir("d", 0o755).unwrap();
        vol.open_file("d/f", OpenOptions::new().create(true))
            .unwrap()
            .write_at(b"x", 0)
            .unwrap();
        let d = vol.open_dir("d").unwrap();
        let f = vol.open_file("d/f", &OpenOptions::new()).unwrap();
        let long = "L".repeat(200);
        vol.rename("d", &long).unwrap();
        vol.rename(format!("{long}/f"), format!("{long}/g"))
            .unwrap();
        let names: Vec<_> = d
            .read_dir()
            .unwrap()
            .into_iter()
            .map(|e| e.name.into_string().unwrap())
            .collect();
        assert_eq!(names, vec!["g"], "{name}");
        let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
        d.set_times(None, Some(t)).unwrap();
        d.set_permissions(0o750).unwrap();
        d.set_xattr("user.d", b"dir", XattrFlags::default())
            .unwrap();
        f.set_times(None, Some(t)).unwrap(); // read-only handle
        f.set_xattr("user.f", b"file", XattrFlags::default())
            .unwrap();
        // user.* xattrs need write permission, so set it before chmod 0444.
        f.set_permissions(0o444).unwrap();
        let dm = vol.metadata(&long).unwrap();
        assert_eq!((dm.mode, dm.modified), (0o750, t), "{name}");
        let fm = vol.metadata(format!("{long}/g")).unwrap();
        assert_eq!((fm.mode, fm.modified), (0o444, t), "{name}");
        assert_eq!(vol.get_xattr(&long, "user.d").unwrap(), b"dir");
        assert_eq!(
            vol.get_xattr(format!("{long}/g"), "user.f").unwrap(),
            b"file"
        );
        assert_eq!(d.get_child_xattr("g", "user.f").unwrap(), b"file");
        assert_eq!(d.list_child_xattr("g").unwrap(), vec!["user.f"]);
        assert_eq!(f.list_xattr().unwrap(), vec!["user.f"]);
        f.set_permissions(0o644).unwrap();
        f.remove_xattr("user.f").unwrap();
        assert!(vol.list_xattr(format!("{long}/g")).unwrap().is_empty());
        let root = vol.open_dir("").unwrap();
        assert!(root.is_root());
        assert_eq!(root.read_dir().unwrap().len(), 1);
        assert_eq!(
            vol.open_dir(format!("{long}/g"))
                .unwrap_err()
                .raw_os_error(),
            Some(20)
        );
    }
}
