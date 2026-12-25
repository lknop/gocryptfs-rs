//! Regression tests for defects found in code review: races between
//! directory operations, huge offsets, leftover long-name files, and inputs a
//! kernel would have rejected before they reached gocryptfs.

use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, Ordering};

use gocryptfs::{InitOptions, OpenOptions, Volume, VolumeOptions, XattrFlags};

const PW: &[u8] = b"test";

fn opts() -> InitOptions {
    InitOptions {
        scrypt_log_n: 10,
        ..Default::default()
    }
}

/// On ext4 under target/, not tmpfs: tmpfs never reuses inode numbers.
fn new_volume_with(o: &InitOptions) -> (tempfile::TempDir, Volume) {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    Volume::init(tmp.path(), PW, o).unwrap();
    let vol = Volume::open(tmp.path(), PW).unwrap();
    (tmp, vol)
}

fn new_volume() -> (tempfile::TempDir, Volume) {
    new_volume_with(&opts())
}

fn errno<T: std::fmt::Debug>(r: io::Result<T>) -> i32 {
    r.expect_err("expected an error").raw_os_error().unwrap()
}

fn names(vol: &Volume, dir: &str) -> Vec<String> {
    let mut v: Vec<String> = vol
        .read_dir(dir)
        .unwrap()
        .into_iter()
        .map(|e| e.name.to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

fn write_file(vol: &Volume, path: &str, data: &[u8]) {
    let f = vol
        .open_file(path, OpenOptions::new().write(true).create(true))
        .unwrap();
    f.write_at(data, 0).unwrap();
}

fn read_file(vol: &Volume, path: &str) -> Vec<u8> {
    let f = vol.open_file(path, &OpenOptions::new()).unwrap();
    let mut buf = vec![0u8; f.len().unwrap() as usize + 10];
    let n = f.read_at(&mut buf, 0).unwrap();
    buf.truncate(n);
    buf
}

#[test]
fn a_removed_directory_iv_is_not_reused() {
    let (tmp, vol) = new_volume();
    vol.create_dir("d", 0o755).unwrap();
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        for _ in 0..64 {
            s.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    let _ = vol.metadata("d/x");
                }
            });
        }
        for round in 0..300 {
            vol.remove_dir("d").unwrap();
            vol.create_dir("d", 0o755).unwrap();
            write_file(&vol, "d/f", b"x");
            // A fresh volume reads the IV from disk.
            let fresh = Volume::open(tmp.path(), PW).unwrap();
            if names(&fresh, "d") != ["f"] {
                stop.store(true, Ordering::Relaxed);
                panic!("round {round}: d/f was encrypted with a stale directory IV");
            }
            vol.remove_file("d/f").unwrap();
        }
        stop.store(true, Ordering::Relaxed);
    });
}

#[test]
fn long_names_survive_concurrent_changes() {
    let (_tmp, vol) = new_volume();
    let long = "L".repeat(200);
    let long2 = "M".repeat(200);
    let barrier = Barrier::new(3);
    for round in 0..1500 {
        write_file(&vol, &long, b"old");
        write_file(&vol, "s", b"new");
        write_file(&vol, "t", b"t");
        std::thread::scope(|s| {
            s.spawn(|| {
                barrier.wait();
                let _ = vol.remove_file(&long);
            });
            s.spawn(|| {
                barrier.wait();
                let _ = vol.rename("s", &long);
            });
            s.spawn(|| {
                barrier.wait();
                // Create racing a rename onto the same long name.
                let _ = vol.open_file(&long2, OpenOptions::new().create_new(true));
                let _ = vol.rename("t", &long2);
            });
        });
        let listed = names(&vol, "");
        for n in [&long, &long2] {
            let exists = vol.metadata(n).is_ok();
            assert_eq!(
                exists,
                listed.contains(n),
                "round {round}: an existing long name is not listed (or the reverse)"
            );
        }
        for p in [&long, &long2, &"s".to_string(), &"t".to_string()] {
            let _ = vol.remove_file(p);
        }
    }
}

#[test]
fn a_leftover_name_file_does_not_block_its_name() {
    let (tmp, vol) = new_volume();
    let long = "L".repeat(200);
    write_file(&vol, &long, b"x");
    // A crash between writing .name and creating the file leaves .name alone.
    let cipher: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("gocryptfs.longname.") && !n.ends_with(".name"))
        .collect();
    assert_eq!(cipher.len(), 1);
    std::fs::remove_file(tmp.path().join(&cipher[0])).unwrap();
    assert!(vol.metadata(&long).is_err());

    write_file(&vol, &long, b"again");
    assert_eq!(read_file(&vol, &long), b"again");
    vol.remove_file(&long).unwrap();
    vol.create_dir(&long, 0o755).unwrap();
    assert_eq!(names(&vol, ""), std::slice::from_ref(&long));
}

#[test]
fn huge_offsets_are_refused_without_changing_the_file() {
    for o in [
        opts(),
        InitOptions {
            xchacha: true,
            ..opts()
        },
    ] {
        let (tmp, vol) = new_volume_with(&o);
        write_file(&vol, "f", &[7u8; 20_000]);
        let cipher_len = || {
            std::fs::read_dir(tmp.path())
                .unwrap()
                .map(|e| e.unwrap())
                .filter(|e| !e.file_name().as_bytes().starts_with(b"gocryptfs."))
                .map(|e| e.metadata().unwrap().len())
                .sum::<u64>()
        };
        let before = cipher_len();
        let f = vol
            .open_file("f", OpenOptions::new().write(true))
            .unwrap();
        // These wrap around u64 in the ciphertext offset math.
        for off in [
            0xfe03_f80f_e03f_9000u64,
            18_303_746_057_634_287_616,
            18_268_342_293_499_596_800,
            i64::MAX as u64,
            u64::MAX - 8,
        ] {
            assert_eq!(errno(f.write_at(b"X", off)), libc_efbig(), "write at {off}");
            assert_eq!(errno(f.set_len(off)), libc_efbig(), "set_len {off}");
            let mut buf = [0u8; 16];
            assert_eq!(f.read_at(&mut buf, off).unwrap(), 0, "read at {off}");
            assert_eq!(f.len().unwrap(), 20_000);
            assert_eq!(cipher_len(), before, "the backing file changed");
        }
        assert_eq!(read_file(&vol, "f"), vec![7u8; 20_000]);

        // An empty file gets no header from a refused write.
        let e = vol
            .open_file("e", OpenOptions::new().create(true))
            .unwrap();
        assert_eq!(errno(e.write_at(b"x", i64::MAX as u64)), libc_efbig());
        assert_eq!(errno(e.set_len(i64::MAX as u64)), libc_efbig());
        assert_eq!(e.len().unwrap(), 0);
        assert_eq!(cipher_len(), before);
    }
}

fn libc_efbig() -> i32 {
    27
}

#[test]
fn names_and_values_a_kernel_would_reject() {
    for o in [
        opts(),
        InitOptions {
            plaintext_names: true,
            ..opts()
        },
    ] {
        let (_tmp, vol) = new_volume_with(&o);
        write_file(&vol, "f", b"x");
        let nul = OsStr::from_bytes(b"a\0b");
        // NUL in a name: EINVAL, not a panic.
        assert_eq!(errno(vol.metadata(nul)), 22);
        assert_eq!(errno(vol.get_xattr(nul, "user.x")), 22);
        assert_eq!(errno(vol.list_xattr(nul)), 22);
        let dir = vol.open_dir("").unwrap();
        assert_eq!(errno(dir.get_child_xattr(nul, "user.x")), 22);
        // NUL in a symlink target.
        assert_eq!(errno(vol.symlink(nul, "l")), 22);
        assert!(vol.metadata("l").is_err());
        // xattr names longer than XATTR_NAME_MAX: ERANGE, not a panic.
        let long = format!("user.{}", "a".repeat(2048));
        assert_eq!(errno(vol.get_xattr("f", &long)), 34);
        assert_eq!(
            errno(vol.set_xattr("f", &long, b"v", XattrFlags::default())),
            34
        );
        assert_eq!(errno(vol.remove_xattr("f", &long)), 34);
        let f = vol.open_file("f", &OpenOptions::new()).unwrap();
        assert_eq!(errno(f.get_xattr(&long)), 34);
    }
}

#[test]
fn paths_with_a_trailing_slash_must_be_directories() {
    let (_tmp, vol) = new_volume();
    write_file(&vol, "f", b"x");
    vol.create_dir("d", 0o755).unwrap();
    assert_eq!(errno(vol.remove_file("f/")), 20);
    assert_eq!(errno(vol.metadata("f/")), 20);
    assert_eq!(errno(vol.open_file("f/", &OpenOptions::new())), 20);
    assert_eq!(errno(vol.rename("f/", "g")), 20);
    assert_eq!(errno(vol.remove_file("f/.")), 20);
    assert_eq!(errno(vol.remove_dir("d/.")), 22);
    assert_eq!(errno(vol.rename("d/.", "e")), 16);
    assert_eq!(errno(vol.open_file("new/", OpenOptions::new().create(true))), 21);
    assert_eq!(names(&vol, ""), ["d", "f"]);
    assert!(vol.metadata("d/").unwrap().file_type == gocryptfs::FileType::Dir);
    vol.create_dir("e/", 0o755).unwrap();
    vol.rename("e/", "e2").unwrap();
    vol.remove_dir("e2/").unwrap();
    assert_eq!(names(&vol, ""), ["d", "f"]);
}

#[test]
fn open_options_are_enforced() {
    let (tmp, vol) = new_volume();
    write_file(&vol, "f", b"secret");
    // A handle opened without read access can't read.
    let wo = vol
        .open_file("f", OpenOptions::new().read(false).write(true))
        .unwrap();
    assert_eq!(errno(wo.read_at(&mut [0u8; 6], 0)), 9);
    wo.write_at(b"S", 0).unwrap();
    drop(wo);
    assert_eq!(read_file(&vol, "f"), b"Secret");

    // Create and truncate need write access, as in std.
    for o in [
        OpenOptions::new().create(true).write(false).clone(),
        OpenOptions::new().create_new(true).write(false).clone(),
        OpenOptions::new().truncate(true).write(false).clone(),
    ] {
        assert_eq!(errno(vol.open_file("g", &o)), 22);
        assert_eq!(errno(vol.open_file("f", &o)), 22);
    }
    assert_eq!(read_file(&vol, "f"), b"Secret");

    let ro = Volume::open_with(
        tmp.path(),
        gocryptfs::Unlock::Password(PW),
        &VolumeOptions {
            read_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(errno(ro.open_file("g", OpenOptions::new().create(true))), 30);
    assert_eq!(names(&vol, ""), ["f"]);
}

fn umask() -> u32 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    let l = s.lines().find(|l| l.starts_with("Umask:")).unwrap();
    u32::from_str_radix(l.split_whitespace().nth(1).unwrap(), 8).unwrap()
}

#[test]
fn directory_modes_respect_the_umask() {
    for o in [
        opts(),
        InitOptions {
            deterministic_names: true,
            ..opts()
        },
        InitOptions {
            plaintext_names: true,
            ..opts()
        },
    ] {
        let (_tmp, vol) = new_volume_with(&o);
        for mode in [0o577u32, 0o777, 0o500, 0o070] {
            let p = format!("d{mode:o}");
            vol.create_dir(&p, mode).unwrap();
            assert_eq!(
                vol.metadata(&p).unwrap().mode & 0o7777,
                mode & !umask(),
                "{p}"
            );
            vol.set_permissions(&p, 0o700).unwrap();
            vol.remove_dir(&p).unwrap();
        }
    }
}

#[test]
fn bad_init_options_are_errors() {
    let tmp = tempfile::tempdir().unwrap();
    for log_n in [9u8, 29, 64, 74, 255] {
        let o = InitOptions {
            scrypt_log_n: log_n,
            ..opts()
        };
        assert!(Volume::init(tmp.path(), PW, &o).is_err(), "log_n {log_n}");
    }
    assert!(!tmp.path().join("gocryptfs.conf").exists());
    let o = InitOptions {
        master_key: Some([0xab; 32]),
        ..opts()
    };
    let dbg = format!("{o:?}");
    assert!(!dbg.contains("171") && !dbg.contains("ab"), "{dbg}");
    // 0 means the default, as in gocryptfs.
    let o = InitOptions {
        scrypt_log_n: 0,
        ..opts()
    };
    Volume::init(tmp.path(), PW, &o).unwrap();
    assert!(Path::new(&tmp.path().join("gocryptfs.conf")).exists());
}
