//! Test and cross-check tool for gocryptfs-rs.
//!
//!   gcfs init   <cipherdir> [--plaintextnames] [--deterministic-names] [--xchacha] [--aessiv] [--longnamemax N]
//!   gcfs import <cipherdir> <srcdir>      copy a plain tree into the volume root
//!   gcfs export <cipherdir> <dstdir>      copy the volume contents out
//!   gcfs fuzz   <cipherdir> <shadowdir> <seed> <ops>
//!               apply the same random operations to the volume and to a
//!               plain shadow directory, compare every result and errno and
//!               finally both trees. The shadow must start with the same
//!               contents as the volume (use `export`).
//!   gcfs compare <cipherdir> <plaindir>   compare the volume with a plain tree
//!
//! The password is taken from $GCFS_PASSWORD (default "test").

use std::collections::{BTreeMap, HashMap};
use std::ffi::{CString, OsString};
use std::fs;
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::exit;

use gocryptfs::{FileType, InitOptions, OpenOptions, Volume, XattrFlags};

const O_NOFOLLOW: i32 = 0o400000;

fn password() -> Vec<u8> {
    std::env::var("GCFS_PASSWORD")
        .unwrap_or_else(|_| "test".into())
        .into_bytes()
}

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("gcfs: {msg}");
    exit(1)
}

fn main() {
    // Exact modes on both sides.
    rustix::process::umask(rustix::fs::Mode::empty());
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a = |i: usize| {
        args.get(i)
            .unwrap_or_else(|| die("missing argument"))
            .clone()
    };
    match args.first().map(String::as_str) {
        Some("init") => {
            let mut o = InitOptions {
                scrypt_log_n: 10,
                ..Default::default()
            };
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--plaintextnames" => o.plaintext_names = true,
                    "--deterministic-names" => o.deterministic_names = true,
                    "--xchacha" => o.xchacha = true,
                    "--aessiv" => o.aessiv = true,
                    "--longnamemax" => {
                        i += 1;
                        o.long_name_max = a(i).parse().unwrap();
                    }
                    f => die(format!("unknown flag {f}")),
                }
                i += 1;
            }
            Volume::init(a(1), &password(), &o).unwrap_or_else(|e| die(e));
        }
        Some("import") => {
            let vol = open(&a(1));
            let mut links = HashMap::new();
            import(&vol, Path::new(&a(2)), Path::new(""), &mut links).unwrap_or_else(|e| die(e));
        }
        Some("export") => {
            let vol = open(&a(1));
            export(&vol, Path::new(""), Path::new(&a(2))).unwrap_or_else(|e| die(e));
        }
        Some("compare") => {
            let vol = open(&a(1));
            let diffs = compare(&vol, Path::new(&a(2)));
            if diffs > 0 {
                die(format!("{diffs} differences"));
            }
            println!("trees are identical");
        }
        Some("fuzz") => {
            let vol = open(&a(1));
            let shadow = PathBuf::from(a(2));
            let seed: u64 = a(3).parse().unwrap();
            let n: usize = a(4).parse().unwrap();
            fuzz(&vol, &shadow, seed, n);
        }
        _ => die("usage: see the comment at the top of examples/gcfs.rs"),
    }
}

fn open(dir: &str) -> Volume {
    Volume::open(dir, &password()).unwrap_or_else(|e| die(format!("open {dir}: {e}")))
}

fn cstr(p: &Path) -> CString {
    CString::new(p.as_os_str().as_bytes()).unwrap()
}

fn plain_xattrs(p: &Path) -> io::Result<BTreeMap<OsString, Vec<u8>>> {
    let c = cstr(p);
    let size = rustix::fs::llistxattr_query(&c)?;
    let mut buf = vec![0u8; size];
    let n = rustix::fs::llistxattr(&c, &mut buf[..])?;
    let mut out = BTreeMap::new();
    for name in buf[..n]
        .split(|&b| b == 0)
        .filter(|n| n.starts_with(b"user."))
    {
        let cn = CString::new(name).unwrap();
        let size = rustix::fs::lgetxattr_query(&c, &cn)?;
        let mut v = vec![0u8; size];
        let m = rustix::fs::lgetxattr(&c, &cn, &mut v[..])?;
        v.truncate(m);
        out.insert(OsString::from_vec(name.to_vec()), v);
    }
    Ok(out)
}

fn vol_xattrs(vol: &Volume, p: &Path) -> io::Result<BTreeMap<OsString, Vec<u8>>> {
    let mut out = BTreeMap::new();
    for name in vol.list_xattr(p)? {
        if name.as_bytes().starts_with(b"user.") {
            let v = vol.get_xattr(p, &name)?;
            out.insert(name, v);
        }
    }
    Ok(out)
}

fn read_vol_file(vol: &Volume, p: &Path) -> io::Result<Vec<u8>> {
    let f = vol.open_file(p, &OpenOptions::new())?;
    let mut buf = vec![0u8; f.len()? as usize + 1];
    let n = f.read_at(&mut buf, 0)?;
    buf.truncate(n);
    Ok(buf)
}

fn import(
    vol: &Volume,
    src: &Path,
    rel: &Path,
    links: &mut HashMap<(u64, u64), PathBuf>,
) -> io::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(src.join(rel))?.collect::<Result<_, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let r = rel.join(e.file_name());
        let p = src.join(&r);
        let md = fs::symlink_metadata(&p)?;
        let ft = md.file_type();
        if ft.is_symlink() {
            vol.symlink(fs::read_link(&p)?, &r)?;
        } else if ft.is_dir() {
            vol.create_dir(&r, 0o700)?;
            import(vol, src, &r, links)?;
        } else if ft.is_file() {
            if md.nlink() > 1 {
                if let Some(first) = links.get(&(md.dev(), md.ino())) {
                    vol.hard_link(first, &r)?;
                    continue;
                }
                links.insert((md.dev(), md.ino()), r.clone());
            }
            let data = fs::read(&p)?;
            let f = vol.open_file(&r, OpenOptions::new().create_new(true).mode(0o600))?;
            // Uneven chunks exercise read-modify-write.
            let mut off = 0;
            let mut chunk = 1000;
            while off < data.len() {
                let end = (off + chunk).min(data.len());
                f.write_at(&data[off..end], off as u64)?;
                off = end;
                chunk = chunk * 3 % 70_001 + 1;
            }
        } else {
            continue;
        }
        if !ft.is_symlink() {
            for (k, v) in plain_xattrs(&p)? {
                vol.set_xattr(&r, &k, &v, XattrFlags::default())?;
            }
            vol.set_permissions(&r, md.permissions().mode() & 0o7777)?;
        }
        vol.set_times(&r, None, Some(md.modified()?))?;
    }
    Ok(())
}

fn export(vol: &Volume, rel: &Path, dst: &Path) -> io::Result<()> {
    let mut entries = vol.read_dir(rel)?;
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    for e in entries {
        let r = rel.join(&e.name);
        let p = dst.join(&r);
        match e.metadata.file_type {
            FileType::Symlink => std::os::unix::fs::symlink(vol.read_link(&r)?, &p)?,
            FileType::Dir => {
                fs::create_dir(&p)?;
                export(vol, &r, dst)?;
            }
            FileType::File => fs::write(&p, read_vol_file(vol, &r)?)?,
            _ => continue,
        }
        if e.metadata.file_type != FileType::Symlink {
            for (k, v) in vol_xattrs(vol, &r)? {
                rustix::fs::lsetxattr(
                    cstr(&p),
                    CString::new(k.as_bytes()).unwrap(),
                    &v,
                    rustix::fs::XattrFlags::empty(),
                )?;
            }
            fs::set_permissions(&p, fs::Permissions::from_mode(e.metadata.mode))?;
        }
    }
    Ok(())
}

/// Compare the volume with a plain tree. Returns the number of differences.
fn compare(vol: &Volume, plain: &Path) -> usize {
    let mut diffs = 0;
    compare_dir(vol, plain, Path::new(""), &mut diffs);
    diffs
}

fn report(diffs: &mut usize, path: &Path, m: String) {
    eprintln!("DIFF {}: {m}", path.display());
    *diffs += 1;
}

fn compare_dir(vol: &Volume, plain: &Path, rel: &Path, diffs: &mut usize) {
    let v: BTreeMap<OsString, gocryptfs::Metadata> = match vol.read_dir(rel) {
        Ok(es) => es.into_iter().map(|e| (e.name, e.metadata)).collect(),
        Err(e) => return report(diffs, rel, format!("volume read_dir: {e}")),
    };
    let p: BTreeMap<OsString, fs::Metadata> = match fs::read_dir(plain.join(rel)) {
        Ok(es) => es
            .map(|e| e.unwrap())
            .map(|e| (e.file_name(), e.path().symlink_metadata().unwrap()))
            .collect(),
        Err(e) => return report(diffs, rel, format!("plain read_dir: {e}")),
    };
    let vk: Vec<_> = v.keys().collect();
    let pk: Vec<_> = p.keys().collect();
    if vk != pk {
        report(
            diffs,
            rel,
            format!("names differ: volume {vk:?} plain {pk:?}"),
        );
    }
    for (name, vm) in &v {
        let Some(pm) = p.get(name) else { continue };
        let r = rel.join(name);
        let pft = pm.file_type();
        let same_type = match vm.file_type {
            FileType::File => pft.is_file(),
            FileType::Dir => pft.is_dir(),
            FileType::Symlink => pft.is_symlink(),
            _ => true,
        };
        if !same_type {
            report(diffs, &r, format!("type {:?} vs {:?}", vm.file_type, pft));
            continue;
        }
        if vm.file_type != FileType::Symlink && vm.mode != pm.permissions().mode() & 0o7777 {
            report(
                diffs,
                &r,
                format!(
                    "mode {:o} vs {:o}",
                    vm.mode,
                    pm.permissions().mode() & 0o7777
                ),
            );
        }
        if vm.file_type == FileType::File && vm.nlink != pm.nlink() {
            report(diffs, &r, format!("nlink {} vs {}", vm.nlink, pm.nlink()));
        }
        match vm.file_type {
            FileType::File => {
                if vm.size != pm.len() {
                    report(diffs, &r, format!("size {} vs {}", vm.size, pm.len()));
                }
                match read_vol_file(vol, &r) {
                    Ok(d) if d == fs::read(plain.join(&r)).unwrap() => {}
                    Ok(_) => report(diffs, &r, "content differs".into()),
                    Err(e) => report(diffs, &r, format!("read: {e}")),
                }
            }
            FileType::Symlink => {
                let pt = fs::read_link(plain.join(&r)).unwrap();
                match vol.read_link(&r) {
                    Ok(t) if t == pt => {}
                    other => report(diffs, &r, format!("symlink {other:?} vs {pt:?}")),
                }
                if vm.size != pt.as_os_str().len() as u64 {
                    report(
                        diffs,
                        &r,
                        format!("symlink size {} vs {}", vm.size, pt.as_os_str().len()),
                    );
                }
            }
            FileType::Dir => compare_dir(vol, plain, &r, diffs),
            _ => {}
        }
        if vm.file_type != FileType::Symlink {
            let a = vol_xattrs(vol, &r).unwrap_or_default();
            let b = plain_xattrs(&plain.join(&r)).unwrap_or_default();
            if a != b {
                report(diffs, &r, format!("xattrs {a:?} vs {b:?}"));
            }
        }
    }
}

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
    fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[self.below(v.len() as u64) as usize]
    }
}

fn code<T>(r: io::Result<T>) -> Result<T, i32> {
    r.map_err(|e| e.raw_os_error().unwrap_or(-1))
}

fn plain_open(p: &Path, create: bool) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .mode(0o644)
        .custom_flags(O_NOFOLLOW)
        .open(p)
}

fn plain_lchmod(p: &Path, mode: u32) -> io::Result<()> {
    if fs::symlink_metadata(p)?.file_type().is_symlink() {
        return Err(io::Error::from_raw_os_error(40)); // ELOOP
    }
    fs::set_permissions(p, fs::Permissions::from_mode(mode))
}

fn fuzz(vol: &Volume, shadow: &Path, seed: u64, n: usize) {
    let mut rng = Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1);
    let long1 = "x".repeat(240);
    let long2 = format!("ü-{}", "y".repeat(100));
    let names: Vec<&str> = vec!["a", "b", "c", "with space", "ünïcödé", &long1, &long2];
    let dirs: Vec<String> = vec![
        "".into(),
        "d1".into(),
        "d1/sub".into(),
        "d2".into(),
        long1.clone(),
    ];
    let path = |rng: &mut Rng| -> PathBuf {
        let d = rng.pick(&dirs).clone();
        let n = *rng.pick(&names);
        Path::new(&d).join(n)
    };
    let mut mismatches = 0;
    for step in 0..n {
        let p = path(&mut rng);
        let sp = shadow.join(&p);
        let op = rng.below(13);
        let desc;
        let (a, b): (Result<Vec<u8>, i32>, Result<Vec<u8>, i32>) = match op {
            0..=2 => {
                let off = if rng.below(4) == 0 {
                    rng.below(200_000)
                } else {
                    rng.below(9000)
                };
                let len = *rng.pick(&[1u64, 7, 4096, 5000, 70_000]);
                let data: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
                desc = format!("write {} off={off} len={len}", p.display());
                let a = code(plain_open(&sp, true).and_then(|f| f.write_all_at(&data, off)))
                    .map(|_| vec![]);
                let b = code(
                    vol.open_file(&p, OpenOptions::new().create(true))
                        .and_then(|f| f.write_at(&data, off)),
                )
                .map(|_| vec![]);
                (a, b)
            }
            3 => {
                let size = rng.below(30_000);
                desc = format!("truncate {} {size}", p.display());
                let a = code(plain_open(&sp, false).and_then(|f| f.set_len(size))).map(|_| vec![]);
                let b = code(vol.set_len(&p, size)).map(|_| vec![]);
                (a, b)
            }
            4 => {
                let off = rng.below(20_000);
                let len = rng.below(20_000) as usize;
                desc = format!("read {} off={off} len={len}", p.display());
                let a = code(plain_open(&sp, false).and_then(|f| {
                    let mut buf = vec![0u8; len];
                    let mut done = 0;
                    loop {
                        let k = f.read_at(&mut buf[done..], off + done as u64)?;
                        if k == 0 || done + k == len {
                            done += k;
                            break;
                        }
                        done += k;
                    }
                    buf.truncate(done);
                    Ok(buf)
                }));
                let b = code(
                    vol.open_file(&p, OpenOptions::new().read(true).write(true))
                        .and_then(|f| {
                            let mut buf = vec![0u8; len];
                            let k = f.read_at(&mut buf, off)?;
                            buf.truncate(k);
                            Ok(buf)
                        }),
                );
                (a, b)
            }
            5 => {
                desc = format!("unlink {}", p.display());
                (
                    code(fs::remove_file(&sp)).map(|_| vec![]),
                    code(vol.remove_file(&p)).map(|_| vec![]),
                )
            }
            6 => {
                let d = PathBuf::from(rng.pick(&dirs));
                if d.as_os_str().is_empty() {
                    continue;
                }
                let mode = *rng.pick(&[0o755u32, 0o700, 0o750]);
                desc = format!("mkdir {} {mode:o}", d.display());
                let a = code(
                    fs::create_dir(shadow.join(&d))
                        .and_then(|_| plain_lchmod(&shadow.join(&d), mode)),
                )
                .map(|_| vec![]);
                (a, code(vol.create_dir(&d, mode)).map(|_| vec![]))
            }
            7 => {
                let d = PathBuf::from(rng.pick(&dirs));
                if d.as_os_str().is_empty() {
                    continue;
                }
                desc = format!("rmdir {}", d.display());
                (
                    code(fs::remove_dir(shadow.join(&d))).map(|_| vec![]),
                    code(vol.remove_dir(&d)).map(|_| vec![]),
                )
            }
            8 | 9 => {
                // Rename files and directories, sometimes onto each other.
                let from = if rng.below(3) == 0 {
                    PathBuf::from(rng.pick(&dirs))
                } else {
                    path(&mut rng)
                };
                let to = if rng.below(3) == 0 {
                    PathBuf::from(rng.pick(&dirs))
                } else {
                    path(&mut rng)
                };
                if from.as_os_str().is_empty() || to.as_os_str().is_empty() {
                    continue;
                }
                desc = format!("rename {} -> {}", from.display(), to.display());
                let a = code(fs::rename(shadow.join(&from), shadow.join(&to))).map(|_| vec![]);
                (a, code(vol.rename(&from, &to)).map(|_| vec![]))
            }
            10 => {
                let target = format!("target-{}", rng.below(1000));
                desc = format!("symlink {} -> {target}", p.display());
                let a = code(std::os::unix::fs::symlink(&target, &sp)).map(|_| vec![]);
                (a, code(vol.symlink(&target, &p)).map(|_| vec![]))
            }
            11 => {
                let q = path(&mut rng);
                desc = format!("link {} -> {}", p.display(), q.display());
                // linkat(2) without AT_SYMLINK_FOLLOW, like the volume.
                let a = code(
                    rustix::fs::linkat(
                        rustix::fs::CWD,
                        cstr(&sp),
                        rustix::fs::CWD,
                        cstr(&shadow.join(&q)),
                        rustix::fs::AtFlags::empty(),
                    )
                    .map_err(io::Error::from),
                )
                .map(|_| vec![]);
                (a, code(vol.hard_link(&p, &q)).map(|_| vec![]))
            }
            _ => {
                let key = format!("user.k{}", rng.below(3));
                if rng.below(3) == 0 {
                    // Keep owner rwx: without it directories are unusable on both sides.
                    let mode = *rng.pick(&[0o700u32, 0o755, 0o750, 0o751]);
                    desc = format!("chmod {} {mode:o}", p.display());
                    (
                        code(plain_lchmod(&sp, mode)).map(|_| vec![]),
                        code(vol.set_permissions(&p, mode)).map(|_| vec![]),
                    )
                } else if rng.below(4) == 0 {
                    desc = format!("removexattr {} {key}", p.display());
                    let a = code(
                        rustix::fs::lremovexattr(cstr(&sp), key.as_str()).map_err(io::Error::from),
                    )
                    .map(|_| vec![]);
                    (a, code(vol.remove_xattr(&p, &key)).map(|_| vec![]))
                } else {
                    let v: Vec<u8> = (0..rng.below(300)).map(|_| rng.next() as u8).collect();
                    desc = format!("setxattr {} {key} len={}", p.display(), v.len());
                    let a = code(
                        rustix::fs::lsetxattr(
                            cstr(&sp),
                            key.as_str(),
                            &v,
                            rustix::fs::XattrFlags::empty(),
                        )
                        .map_err(io::Error::from),
                    )
                    .map(|_| vec![]);
                    (
                        a,
                        code(vol.set_xattr(&p, &key, &v, XattrFlags::default())).map(|_| vec![]),
                    )
                }
            }
        };
        let equivalent = match (&a, &b) {
            (Ok(x), Ok(y)) => x == y,
            (Err(x), Err(y)) => x == y || matches!((x, y), (2, 20) | (20, 2)),
            _ => false,
        };
        if !equivalent {
            mismatches += 1;
            let short = |r: &Result<Vec<u8>, i32>| match r {
                Ok(v) => format!("Ok({} bytes)", v.len()),
                Err(e) => format!("Err({})", io::Error::from_raw_os_error(*e)),
            };
            eprintln!(
                "MISMATCH step {step}: {desc}: plain={} volume={}",
                short(&a),
                short(&b)
            );
            if mismatches > 20 {
                die("too many mismatches");
            }
        }
    }
    let diffs = compare(vol, shadow);
    println!("fuzz seed={seed} ops={n}: {mismatches} result mismatches, {diffs} tree differences");
    if mismatches + diffs > 0 {
        exit(1);
    }
}
