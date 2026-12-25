//! Read (and modify) the example volumes from the gocryptfs repository
//! (tests/example_filesystems), created by the reference implementation over
//! many versions. Mirrors tests/example_filesystems/example_filesystems_test.go.

use std::path::{Path, PathBuf};
use std::process::Command;

use gocryptfs::{Error, OpenOptions, Unlock, Volume, VolumeOptions, parse_master_key};

const STATUS_TXT: &[u8] = b"It works!\n";

fn longname() -> String {
    format!("longname_255_{}", "x".repeat(255 - 13))
}

/// A private copy of a fixture, so write tests do not touch the originals.
fn fixture(name: &str) -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    let st = Command::new("cp")
        .arg("-a")
        .arg(&src)
        .arg(tmp.path())
        .status()
        .unwrap();
    assert!(st.success());
    let dir = tmp.path().join(name);
    (tmp, dir)
}

fn read_all(vol: &Volume, path: &str) -> Vec<u8> {
    let f = vol.open_file(path, &OpenOptions::new()).unwrap();
    let mut buf = vec![0u8; f.len().unwrap() as usize + 10];
    let n = f.read_at(&mut buf, 0).unwrap();
    buf.truncate(n);
    buf
}

fn write_all(vol: &Volume, path: &str, data: &[u8]) {
    let f = vol
        .open_file(path, OpenOptions::new().create(true).truncate(true))
        .unwrap();
    f.write_at(data, 0).unwrap();
}

/// checkExampleFS
fn check(vol: &Volume, longnames: bool, rw: bool) {
    assert_eq!(read_all(vol, "status.txt"), STATUS_TXT);
    assert_eq!(
        vol.metadata("status.txt").unwrap().size,
        STATUS_TXT.len() as u64
    );
    assert_eq!(vol.read_link("rel").unwrap(), Path::new("status.txt"));
    assert_eq!(vol.read_link("abs").unwrap(), Path::new("/a/b/c/d"));
    assert_eq!(vol.metadata("abs").unwrap().size, 8);
    let mut names: Vec<String> = vol
        .read_dir("")
        .unwrap()
        .into_iter()
        .map(|e| e.name.into_string().unwrap())
        .collect();
    names.sort();
    let mut want = vec![
        "abs".to_string(),
        "rel".to_string(),
        "status.txt".to_string(),
    ];
    if longnames {
        assert_eq!(read_all(vol, &longname()), STATUS_TXT);
        want.push(longname());
    }
    want.sort();
    for w in &want {
        assert!(names.contains(w), "missing {w} in {names:?}");
    }
    if rw {
        // TestMkdirRmdir and TestRename
        vol.create_dir("dir1", 0o755).unwrap();
        write_all(vol, "dir1/file", b"content");
        assert!(vol.remove_dir("dir1").is_err());
        vol.remove_file("dir1/file").unwrap();
        vol.remove_dir("dir1").unwrap();
        assert!(vol.metadata("dir1").is_err());
        write_all(vol, "rename1", b"x");
        vol.rename("rename1", "rename2").unwrap();
        assert_eq!(read_all(vol, "rename2"), b"x");
        let ln = format!("{}_renamed", &longname()[..240]);
        vol.rename("rename2", &ln).unwrap();
        assert_eq!(read_all(vol, &ln), b"x");
        vol.remove_file(&ln).unwrap();
    }
}

fn open_pw(dir: &Path) -> Volume {
    Volume::open(dir, b"test").unwrap()
}

fn open_mk(dir: &Path, key: &str) -> Volume {
    let key = parse_master_key(key).unwrap();
    Volume::open_with(dir, Unlock::MasterKey(&key), &VolumeOptions::default()).unwrap()
}

#[test]
fn too_old_filesystems_are_rejected() {
    for name in ["v0.4", "v0.5", "v0.6", "v0.6-plaintextnames"] {
        let (_t, dir) = fixture(name);
        match Volume::open(&dir, b"test") {
            Err(Error::InvalidConfig(_)) | Err(Error::Io(_)) => {}
            Err(e) => panic!("{name}: unexpected error {e}"),
            Ok(_) => panic!("{name}: opening a too old filesystem should fail"),
        }
    }
}

#[test]
fn wrong_password() {
    let (_t, dir) = fixture("v1.3");
    assert!(matches!(
        Volume::open(&dir, b"wrong"),
        Err(Error::WrongPassword)
    ));
}

#[test]
fn v0_7() {
    let (_t, dir) = fixture("v0.7");
    check(&open_pw(&dir), false, true);
    check(
        &open_mk(
            &dir,
            "ed7f6d83-40cce86c-0e7d79c2-a9438710-575221bf-30a0eb60-2821fa8f-7f3123bf",
        ),
        false,
        false,
    );
}

#[test]
fn v0_7_plaintextnames() {
    let (_t, dir) = fixture("v0.7-plaintextnames");
    check(&open_pw(&dir), false, true);
    check(
        &open_mk(
            &dir,
            "6d96397b-585631e1-c7cba69d-61e738b6-4d5ad2c2-e21f0fb3-52f60d3a-b08526f7",
        ),
        false,
        false,
    );
}

#[test]
fn v0_9() {
    let (_t, dir) = fixture("v0.9");
    check(&open_pw(&dir), true, true);
    check(
        &open_mk(
            &dir,
            "1cafe3f4-bc316466-2214c47c-ecd89bf3-4e078fe4-f5faeea7-8b7cab02-884f5e1c",
        ),
        true,
        false,
    );
}

#[test]
fn v1_1_aessiv() {
    let (_t, dir) = fixture("v1.1-aessiv");
    check(&open_pw(&dir), true, true);
    check(
        &open_mk(
            &dir,
            "eaf371c3-f9a55336-8819f22b-7bccd7c2-a738cf61-7261c658-14c28a03-9428992b",
        ),
        true,
        false,
    );
}

#[test]
fn v1_3() {
    let (_t, dir) = fixture("v1.3");
    check(&open_pw(&dir), true, true);
    check(
        &open_mk(
            &dir,
            "fd890dab-86bf61cf-ec5ad460-ad3ed01f-9c52d546-2a31783d-a56b088d-3d05232e",
        ),
        true,
        false,
    );
}

#[test]
fn v2_2_deterministic_names() {
    let (_t, dir) = fixture("v2.2-deterministic-names");
    check(&open_pw(&dir), true, true);
    check(
        &open_mk(
            &dir,
            "722733f5-b0f399f5-5465ad7a-f0bed125-e82de7b4-045e7608-a5e5c78e-04a1a61e",
        ),
        true,
        false,
    );
}

#[test]
fn v2_2_xchacha() {
    let (_t, dir) = fixture("v2.2-xchacha");
    check(&open_pw(&dir), true, true);
    check(
        &open_mk(
            &dir,
            "44670e7e-32475bfc-bdfb8a8c-be17a767-0679cac0-be705d8c-af41c411-28c40f26",
        ),
        true,
        false,
    );
}

#[test]
fn v2_2_xchacha_deterministic_names() {
    let (_t, dir) = fixture("v2.2-xchacha-deterministic-names");
    check(&open_pw(&dir), true, true);
    check(
        &open_mk(
            &dir,
            "beba88a9-c6cd1dc0-b69c6f9d-9daea493-9ae87082-4ffc40bf-b44e52db-3933af39",
        ),
        true,
        false,
    );
}

#[test]
fn master_key_format_round_trips() {
    let key: [u8; 32] = std::array::from_fn(|i| (i * 37 + 5) as u8);
    let s = gocryptfs::format_master_key(&key);
    assert_eq!(s.len(), 64 + 7);
    assert_eq!(s.split('-').count(), 8);
    assert_eq!(*gocryptfs::parse_master_key(&s).unwrap(), key);
    assert!(s.starts_with("052a4f74-"), "{}", &*s);
}
