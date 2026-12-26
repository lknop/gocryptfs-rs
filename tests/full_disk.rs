//! A write that fails on a full disk must not lose data stored before, even
//! if other programs take every block it frees. Runs only with `$SMALL_FS`
//! set to an empty directory on a small filesystem (a tmpfs of 24 MiB, say).

use std::fs::File as RawFile;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

use gocryptfs::{InitOptions, OpenOptions, Volume};

#[test]
fn a_failed_write_past_the_end_keeps_the_last_block() {
    let Ok(small) = std::env::var("SMALL_FS") else {
        eprintln!("SMALL_FS not set, skipping");
        return;
    };
    let tmp = tempfile::tempdir_in(small).unwrap();
    let cipher = tmp.path().join("cipher");
    std::fs::create_dir(&cipher).unwrap();
    let opts = InitOptions {
        scrypt_log_n: 10,
        ..Default::default()
    };
    Volume::init(&cipher, b"test", &opts).unwrap();
    let vol = Volume::open(&cipher, b"test").unwrap();
    // The last ciphertext block crosses a 4 KiB page, so cutting it off frees
    // a page that rewriting it needs again.
    let data: Vec<u8> = (0..20_384u32).map(|i| (i % 251) as u8).collect();
    let (fill, hog) = (tmp.path().join("fill"), tmp.path().join("hog"));
    let stop = AtomicBool::new(false);
    let mut failed = 0;
    let mut lost = Vec::new();
    std::thread::scope(|s| {
        // Another program that takes whatever space there is.
        s.spawn(|| {
            let mut f = RawFile::create(&hog).unwrap();
            while !stop.load(Ordering::Relaxed) {
                let _ = f.write(&[1; 4096]);
                if f.metadata().unwrap().len() > 400 * 4096 {
                    f = RawFile::create(&hog).unwrap();
                }
            }
        });
        for round in 0..300u64 {
            let _ = std::fs::remove_file(&fill);
            let f = vol
                .open_file("f", OpenOptions::new().create(true).truncate(true))
                .unwrap();
            while f.write_at(&data, 0).is_err() {}
            // Fill the disk but for a few pages.
            let mut w = RawFile::create(&fill).unwrap();
            while w.write(&[2; 65536]).is_ok_and(|n| n > 0) {}
            let len = w.metadata().unwrap().len();
            let _ = w.set_len(len.saturating_sub(4096 * (1 + round % 12)));
            if f.write_at(&vec![3; 200_000], 100_000).is_err() {
                failed += 1;
                let mut buf = vec![0; data.len() + 1];
                match f.read_at(&mut buf, 0) {
                    Ok(n) if buf[..n] == data[..] => {}
                    r => lost.push((round, r.map_err(|e| e.to_string()))),
                }
            }
        }
        stop.store(true, Ordering::Relaxed);
    });
    assert!(failed > 0, "the disk never filled up");
    assert!(lost.is_empty(), "{} of {failed}: {:?}", lost.len(), lost[0]);
}

/// Shrinking to a size inside a hole has to write that block, which takes
/// space. On a full disk that may fail, but must leave the file readable.
#[test]
fn shrinking_into_a_hole_on_a_full_disk_keeps_the_file_readable() {
    let Ok(small) = std::env::var("SMALL_FS") else {
        eprintln!("SMALL_FS not set, skipping");
        return;
    };
    let tmp = tempfile::tempdir_in(small).unwrap();
    let cipher = tmp.path().join("cipher");
    std::fs::create_dir(&cipher).unwrap();
    let opts = InitOptions {
        scrypt_log_n: 10,
        ..Default::default()
    };
    Volume::init(&cipher, b"test", &opts).unwrap();
    let vol = Volume::open(&cipher, b"test").unwrap();
    let fill = tmp.path().join("fill");
    for free_pages in 0..4u64 {
        let f = vol
            .open_file("f", OpenOptions::new().create(true).truncate(true))
            .unwrap();
        f.write_at(&[9; 4096], 0).unwrap();
        f.set_len(1 << 20).unwrap(); // blocks 1 to 254 are holes
        let mut w = RawFile::create(&fill).unwrap();
        while w.write(&[2; 65536]).is_ok_and(|n| n > 0) {}
        while w.write(&[2; 1]).is_ok_and(|n| n > 0) {}
        let len = w.metadata().unwrap().len();
        w.set_len(len - 4096 * free_pages).unwrap();
        let res = f.set_len(500_100);
        let size = f.len().unwrap();
        assert!(
            if res.is_ok() { size == 500_100 } else { size == 1 << 20 },
            "{free_pages} free pages: {res:?}, size {size}"
        );
        let mut buf = vec![0; 1 << 20];
        let n = f
            .read_at(&mut buf, 0)
            .unwrap_or_else(|e| panic!("{free_pages} free pages: read: {e}"));
        assert_eq!(n as u64, size);
        assert!(buf[..4096].iter().all(|&b| b == 9) && buf[4096..n].iter().all(|&b| b == 0));
        drop(w);
        std::fs::remove_file(&fill).unwrap();
    }
}
