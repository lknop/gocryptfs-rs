//! Checks what this library writes against the real gocryptfs, without FUSE:
//! `gocryptfs -init` and `gocryptfs -fsck` work on the directory directly.
//!
//! Needs `gocryptfs` in `PATH` (or in `$GOCRYPTFS`). The cases come from a
//! list of defects found in another Rust implementation of the format; each
//! test states the defect it guards against.

use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use gocryptfs::{InitOptions, OpenOptions, Volume};
use tempfile::{TempDir, tempdir};

const PASSWORD: &[u8] = b"pw";

fn gocryptfs() -> Command {
    Command::new(std::env::var("GOCRYPTFS").unwrap_or_else(|_| "gocryptfs".into()))
}

fn new_volume() -> (TempDir, Volume) {
    let dir = tempdir().unwrap();
    let opts = InitOptions {
        scrypt_log_n: 10,
        ..Default::default()
    };
    Volume::init(dir.path(), PASSWORD, &opts).unwrap();
    let vol = Volume::open(dir.path(), PASSWORD).unwrap();
    (dir, vol)
}

/// The verdict of the real gocryptfs on the whole directory.
fn fsck(dir: &Path) -> Result<(), String> {
    let out = gocryptfs()
        .args(["-fsck", "-q", "-extpass", "echo pw"])
        .arg(dir)
        .output()
        .expect("gocryptfs is not installed (set $GOCRYPTFS)");
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ))
    }
}

fn write(vol: &Volume, name: &str, data: &[u8], off: u64) {
    vol.open_file(name, OpenOptions::new().create(true))
        .unwrap()
        .write_at(data, off)
        .unwrap();
}

fn read(vol: &Volume, name: &str) -> std::io::Result<Vec<u8>> {
    let f = vol.open_file(name, &OpenOptions::new())?;
    let mut buf = vec![0; f.len()? as usize];
    let n = f.read_at(&mut buf, 0)?;
    buf.truncate(n);
    Ok(buf)
}

fn resize(old: usize, new: usize) {
    let (dir, vol) = new_volume();
    if old > 0 {
        write(&vol, "f", &vec![7; old], 0);
    } else {
        vol.open_file("f", OpenOptions::new().create(true)).unwrap();
    }
    vol.open_file("f", OpenOptions::new().write(true))
        .unwrap()
        .set_len(new as u64)
        .unwrap();
    let mut want = vec![7; old];
    want.resize(new, 0);
    assert_eq!(read(&vol, "f").unwrap(), want, "{old} -> {new}");
    fsck(dir.path()).unwrap_or_else(|e| panic!("{old} -> {new}: gocryptfs: {e}"));
}

/// Defects 1 and 2: growing within the last block, or to a size that is not a
/// multiple of the block size, must keep the data and must not leave a short
/// all-zero block (gocryptfs only accepts a full zero block as a hole).
#[test]
fn resize_at_block_boundaries() {
    let sizes = [
        0,
        1,
        100,
        200,
        4095,
        4096,
        4097,
        5000,
        8192,
        8193,
        3 * 4096 + 7,
    ];
    for &old in &sizes {
        for &new in &sizes {
            resize(old, new);
        }
    }
    resize(100, 10 << 20);
}

/// Writes past the end leave holes that both sides read as zeros.
#[test]
fn writes_past_the_end() {
    let (dir, vol) = new_volume();
    write(&vol, "f", b"head", 0);
    write(&vol, "f", b"tail", 3 * 4096 + 100);
    let mut want = b"head".to_vec();
    want.resize(3 * 4096 + 100, 0);
    want.extend_from_slice(b"tail");
    assert_eq!(read(&vol, "f").unwrap(), want);
    fsck(dir.path()).unwrap();
}

/// Defect 3: a file created by opening it must get the .name file of its long
/// name, whichever way it is created.
#[test]
fn create_with_open_stores_long_names() {
    let (dir, vol) = new_volume();
    let a = "a".repeat(220);
    let b = "b".repeat(220);
    vol.open_file(&a, OpenOptions::new().create_new(true))
        .unwrap()
        .write_at(b"x", 0)
        .unwrap();
    vol.open_file(&b, OpenOptions::new().create(true).truncate(true))
        .unwrap()
        .write_at(b"y", 0)
        .unwrap();
    let mut names: Vec<_> = vol
        .read_dir("")
        .unwrap()
        .into_iter()
        .map(|e| e.name.into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, vec![a, b]);
    fsck(dir.path()).unwrap();
}

/// Defect 4: names gocryptfs cannot read (over 255 bytes) are refused.
#[test]
fn names_gocryptfs_cannot_read_are_refused() {
    let (dir, vol) = new_volume();
    let name = "漢".repeat(86); // 258 bytes; the limit is 255
    let e = vol
        .open_file(&name, OpenOptions::new().create(true))
        .unwrap_err();
    assert_eq!(e.raw_os_error(), Some(36), "{e}"); // ENAMETOOLONG
    assert_eq!(
        vol.create_dir(&name, 0o755).unwrap_err().raw_os_error(),
        Some(36)
    );
    let ok = "漢".repeat(85); // 255 bytes
    write(&vol, &ok, b"x", 0);
    assert!(vol.read_dir("").unwrap().len() == 1);
    fsck(dir.path()).unwrap();
}

/// Defect 5 turned around: volumes made with every gocryptfs option open, and
/// what is written into them passes gocryptfs -fsck.
#[test]
fn volumes_of_every_flavour_are_written_correctly() {
    for flag in [
        "",
        "-aessiv",
        "-xchacha",
        "-plaintextnames",
        "-deterministic-names",
        "-longnamemax=100",
        "-raw64=false",
    ] {
        let dir = tempdir().unwrap();
        let mut cmd = gocryptfs();
        cmd.args(["-init", "-q", "-scryptn", "10", "-extpass", "echo pw"]);
        if !flag.is_empty() {
            cmd.arg(flag);
        }
        let out = cmd.arg(dir.path()).output().unwrap();
        assert!(
            out.status.success(),
            "{flag}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let vol = Volume::open(dir.path(), PASSWORD).unwrap();
        let long = "n".repeat(120);
        vol.create_dir("sub", 0o755).unwrap();
        write(&vol, &long, b"data", 0);
        write(&vol, &format!("sub/{long}"), &vec![1; 10_000], 5);
        vol.symlink("sub", "link").unwrap();
        vol.set_xattr("sub", "user.x", b"v", Default::default())
            .unwrap();
        vol.rename(&long, "sub/moved").unwrap();
        fsck(dir.path()).unwrap_or_else(|e| panic!("{flag}: gocryptfs: {e}"));
        drop(vol);
        let vol = Volume::open(dir.path(), PASSWORD).unwrap();
        assert_eq!(read(&vol, "sub/moved").unwrap(), b"data", "{flag}");
    }
}

/// Defect 6: a file whose ciphertext has an impossible size (a header and a
/// few bytes, as after an interrupted write) is still listed and removable.
#[test]
fn a_file_with_an_invalid_size_is_listed_and_removable() {
    let (dir, vol) = new_volume();
    vol.create_dir("d", 0o755).unwrap();
    write(&vol, "d/f", b"some data", 0);
    let cdir = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.is_dir())
        .unwrap();
    let cipher = std::fs::read_dir(&cdir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            !p.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("gocryptfs.")
        })
        .unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(cipher)
        .unwrap()
        .set_len(18 + 10)
        .unwrap();
    let listed = vol.read_dir("d").unwrap();
    assert_eq!(listed.len(), 1);
    assert!(read(&vol, "d/f").is_err(), "a damaged block must not read");
    vol.remove_file("d/f").unwrap();
    vol.remove_dir("d").unwrap();
    fsck(dir.path()).unwrap();
}

/// Defect 8: renames replace the target in one step, also for long names,
/// and never leave the replaced file's data behind under either name.
#[test]
fn rename_over_existing_files() {
    let (dir, vol) = new_volume();
    let long1 = "x".repeat(200);
    let long2 = "y".repeat(200);
    for (from, to) in [
        ("a", "b"),
        ("a", long1.as_str()),
        (long1.as_str(), long2.as_str()),
        (long2.as_str(), "b"),
    ] {
        write(&vol, from, from.as_bytes(), 0);
        write(&vol, to, b"old", 0);
        vol.rename(from, to).unwrap();
        assert_eq!(read(&vol, to).unwrap(), from.as_bytes());
        assert!(vol.metadata(from).is_err());
        assert_eq!(vol.read_dir("").unwrap().len(), 1);
        vol.remove_file(to).unwrap();
    }
    fsck(dir.path()).unwrap();
}

/// Defect 9: opens through two hard links of one file share its lock and file
/// ID, so concurrent writes through them do not corrupt each other's blocks.
#[test]
fn writers_through_hard_links_share_locks() {
    let (dir, vol) = new_volume();
    write(&vol, "a", b"", 0);
    vol.hard_link("a", "b").unwrap();
    const REGION: usize = 3001;
    std::thread::scope(|s| {
        for t in 0..8usize {
            let vol = vol.clone();
            s.spawn(move || {
                let name = if t % 2 == 0 { "a" } else { "b" };
                let f = Arc::new(vol.open_file(name, OpenOptions::new().write(true)).unwrap());
                for round in 0..30u8 {
                    f.write_at(
                        &vec![((t as u8) << 4) | (round % 16); REGION],
                        (t * REGION) as u64,
                    )
                    .unwrap();
                }
            });
        }
    });
    let all = read(&vol, "b").unwrap();
    assert_eq!(all.len(), 8 * REGION);
    for t in 0..8 {
        let want = ((t as u8) << 4) | (29 % 16);
        assert!(
            all[t * REGION..(t + 1) * REGION].iter().all(|&b| b == want),
            "region {t}"
        );
    }
    fsck(dir.path()).unwrap();
}

/// The oracle works: gocryptfs -fsck rejects a short all-zero last block (what
/// defect 2 wrote) and a flipped bit.
#[test]
fn fsck_detects_damage() {
    for damage in ["short zero block", "bit flip"] {
        let (dir, vol) = new_volume();
        write(&vol, "f", &[7; 100], 0);
        fsck(dir.path()).unwrap();
        let cipher = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| {
                !p.file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .starts_with("gocryptfs.")
            })
            .unwrap();
        let mut data = std::fs::read(&cipher).unwrap();
        match damage {
            "short zero block" => data.extend_from_slice(&[0; 200]),
            _ => data[40] ^= 1,
        }
        std::fs::write(&cipher, data).unwrap();
        assert!(fsck(dir.path()).is_err(), "{damage} not detected");
    }
}

/// Defect 7: when the disk fills up, writes fail with ENOSPC and everything
/// stored before stays readable. Runs only with `$SMALL_FS` set to an empty
/// directory on a small filesystem (a tmpfs of a few MiB, say).
#[test]
fn full_disk_keeps_stored_data() {
    let Ok(small) = std::env::var("SMALL_FS") else {
        eprintln!("SMALL_FS not set, skipping");
        return;
    };
    let dir = tempfile::tempdir_in(small).unwrap();
    let opts = InitOptions {
        scrypt_log_n: 10,
        ..Default::default()
    };
    Volume::init(dir.path(), PASSWORD, &opts).unwrap();
    let vol = Volume::open(dir.path(), PASSWORD).unwrap();
    let keep: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 251) as u8).collect();
    write(&vol, "keep", &keep, 0);
    // Fill the disk, with smaller and smaller writes until none fits.
    let filler = vol
        .open_file("filler", OpenOptions::new().create(true))
        .unwrap();
    let mut off = 0u64;
    for size in [1 << 20, 1 << 16, 4096, 512, 1] {
        let chunk = vec![0x55; size];
        loop {
            match filler.write_at(&chunk, off) {
                Ok(n) => off += n as u64,
                Err(e) => {
                    assert_eq!(e.raw_os_error(), Some(28), "{e}"); // ENOSPC
                    break;
                }
            }
        }
    }
    assert!(off > 0);
    // Writes into and past existing data, unaligned, until they fail.
    let f = vol
        .open_file("keep", OpenOptions::new().write(true))
        .unwrap();
    let mut model = keep.clone();
    let mut refused = 0;
    for (i, off) in [1000u64, 290_000, 299_999, 300_000, 600_001]
        .into_iter()
        .enumerate()
    {
        let data = vec![i as u8 + 1; 50_000];
        match f.write_at(&data, off) {
            Ok(_) => {
                let end = off as usize + data.len();
                if model.len() < end {
                    model.resize(end, 0);
                }
                model[off as usize..end].copy_from_slice(&data);
            }
            Err(e) => {
                assert_eq!(e.raw_os_error(), Some(28), "{e}");
                refused += 1;
            }
        }
        // A failed write may have extended the file only with zeros it read
        // back as holes; the bytes stored before must be unchanged.
        let now = read(&vol, "keep").unwrap();
        assert_eq!(
            &now[..model.len().min(now.len())],
            &model[..model.len().min(now.len())]
        );
        assert!(now.len() >= keep.len());
    }
    assert!(refused > 0, "the disk never filled up during the writes");
    drop(filler);
    vol.remove_file("filler").unwrap();
    fsck(dir.path()).unwrap();
}
