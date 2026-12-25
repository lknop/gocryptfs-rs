//! Sequential write/read throughput: `bench <empty-dir> [MiB]`.
use std::time::Instant;

use gocryptfs::{InitOptions, OpenOptions, Volume};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = &args[1];
    let mib: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(256);
    Volume::init(
        dir,
        b"bench",
        &InitOptions {
            scrypt_log_n: 10,
            ..Default::default()
        },
    )
    .unwrap();
    let vol = Volume::open(dir, b"bench").unwrap();
    let f = vol
        .open_file("big", OpenOptions::new().create(true))
        .unwrap();
    let chunk = vec![0x5au8; 1 << 20];
    let t = Instant::now();
    for i in 0..mib {
        f.write_at(&chunk, (i << 20) as u64).unwrap();
    }
    f.sync_all().unwrap();
    let w = t.elapsed().as_secs_f64();
    let mut buf = vec![0u8; 1 << 20];
    let t = Instant::now();
    for i in 0..mib {
        f.read_at(&mut buf, (i << 20) as u64).unwrap();
    }
    let r = t.elapsed().as_secs_f64();
    println!(
        "write {:.0} MiB/s, read {:.0} MiB/s ({mib} MiB, 1 MiB requests)",
        mib as f64 / w,
        mib as f64 / r
    );
}
