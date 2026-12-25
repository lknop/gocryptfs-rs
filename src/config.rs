//! `gocryptfs.conf`: parsing, validation, master key unwrapping and creation.
//!
//! Mirrors `internal/configfile` of the Go reference implementation.

use std::fmt;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::Error;
use crate::content::{CURRENT_VERSION, ContentEnc};
use crate::crypto::{ContentCipher, CryptoCore, KEY_LEN, rand_bytes};

const SCRYPT_DEFAULT_LOGN: u8 = 16;
const SCRYPT_MIN_LOGN: u32 = 10;
const SCRYPT_MIN_R: u32 = 8;
const SCRYPT_MIN_P: u32 = 1;
const SCRYPT_MIN_SALT_LEN: usize = 32;

/// Feature flags known to the reference implementation.
pub const KNOWN_FLAGS: &[&str] = &[
    FLAG_PLAINTEXT_NAMES,
    FLAG_DIRIV,
    FLAG_EME_NAMES,
    FLAG_GCMIV128,
    FLAG_LONG_NAMES,
    FLAG_LONG_NAME_MAX,
    FLAG_AESSIV,
    FLAG_RAW64,
    FLAG_HKDF,
    FLAG_FIDO2,
    FLAG_XCHACHA,
];
pub const FLAG_PLAINTEXT_NAMES: &str = "PlaintextNames";
pub const FLAG_DIRIV: &str = "DirIV";
pub const FLAG_EME_NAMES: &str = "EMENames";
pub const FLAG_GCMIV128: &str = "GCMIV128";
pub const FLAG_LONG_NAMES: &str = "LongNames";
pub const FLAG_LONG_NAME_MAX: &str = "LongNameMax";
pub const FLAG_AESSIV: &str = "AESSIV";
pub const FLAG_RAW64: &str = "Raw64";
pub const FLAG_HKDF: &str = "HKDF";
pub const FLAG_FIDO2: &str = "FIDO2";
pub const FLAG_XCHACHA: &str = "XChaCha20Poly1305";

/// Go's encoding/json encodes []byte as padded standard base64.
mod b64bytes {
    use super::*;
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s: Option<String> = Option::deserialize(d)?;
        match s {
            None => Ok(Vec::new()),
            Some(s) => STANDARD
                .decode(s.as_bytes())
                .map_err(serde::de::Error::custom),
        }
    }
}

/// scrypt parameters, as `configfile.ScryptKDF`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScryptKdf {
    #[serde(rename = "Salt", with = "b64bytes", default)]
    pub salt: Vec<u8>,
    #[serde(rename = "N", default)]
    pub n: u64,
    #[serde(rename = "R", default)]
    pub r: u32,
    #[serde(rename = "P", default)]
    pub p: u32,
    #[serde(rename = "KeyLen", default)]
    pub key_len: u32,
}

impl ScryptKdf {
    /// `log_n` 0 means the default, as in gocryptfs; otherwise 10 to 28, the
    /// range `gocryptfs -scryptn` accepts.
    fn new(log_n: u8) -> Result<ScryptKdf, Error> {
        let log_n = if log_n == 0 { SCRYPT_DEFAULT_LOGN } else { log_n };
        if !(SCRYPT_MIN_LOGN..=28).contains(&u32::from(log_n)) {
            return Err(Error::InvalidConfig(format!(
                "scrypt logN must be between {SCRYPT_MIN_LOGN} and 28, not {log_n}"
            )));
        }
        let mut salt = vec![0u8; KEY_LEN];
        rand_bytes(&mut salt);
        Ok(ScryptKdf {
            salt,
            n: 1 << log_n,
            r: 8,
            p: 1,
            key_len: KEY_LEN as u32,
        })
    }

    fn validate(&self) -> Result<(), Error> {
        let bad = |m: String| Err(Error::InvalidConfig(m));
        if self.n < 1 << SCRYPT_MIN_LOGN {
            return bad("scryptn below 10 is too low to make sense".into());
        }
        if !self.n.is_power_of_two() {
            return bad(format!(
                "scrypt parameter N={} is not a power of two",
                self.n
            ));
        }
        if self.r < SCRYPT_MIN_R {
            return bad(format!(
                "scrypt parameter R below minimum: value={}, min={SCRYPT_MIN_R}",
                self.r
            ));
        }
        if self.p < SCRYPT_MIN_P {
            return bad(format!(
                "scrypt parameter P below minimum: value={}, min={SCRYPT_MIN_P}",
                self.p
            ));
        }
        if self.salt.len() < SCRYPT_MIN_SALT_LEN {
            return bad(format!(
                "scrypt salt length below minimum: value={}",
                self.salt.len()
            ));
        }
        // The reference accepts KeyLen >= 32 here but then requires exactly 32.
        if self.key_len as usize != KEY_LEN {
            return bad(format!(
                "scrypt parameter KeyLen={} is not {KEY_LEN}",
                self.key_len
            ));
        }
        Ok(())
    }

    fn derive_key(&self, password: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.validate()?;
        let log_n = self.n.trailing_zeros() as u8;
        let params = scrypt::Params::new(log_n, self.r, self.p)
            .map_err(|e| Error::InvalidConfig(format!("scrypt parameters: {e}")))?;
        let mut out = Zeroizing::new(vec![0u8; self.key_len as usize]);
        scrypt::scrypt(password, &self.salt, &params, &mut out)
            .map_err(|e| Error::InvalidConfig(format!("scrypt: {e}")))?;
        Ok(out)
    }
}

/// The parsed contents of `gocryptfs.conf`, as `configfile.ConfFile`.
///
/// Field order matters: it is the order the reference writes them in.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConfFile {
    #[serde(rename = "Creator", default)]
    pub creator: String,
    #[serde(rename = "EncryptedKey", with = "b64bytes", default)]
    pub encrypted_key: Vec<u8>,
    #[serde(rename = "ScryptObject")]
    pub scrypt_object: ScryptKdf,
    #[serde(rename = "Version", default)]
    pub version: u16,
    #[serde(rename = "FeatureFlags", default)]
    pub feature_flags: Vec<String>,
    #[serde(rename = "FIDO2", default, skip_serializing_if = "Option::is_none")]
    pub fido2: Option<serde_json::Value>,
    #[serde(rename = "LongNameMax", default, skip_serializing_if = "is_zero")]
    pub long_name_max: u8,
}

fn is_zero(v: &u8) -> bool {
    *v == 0
}

impl ConfFile {
    /// Read and validate a config file without decrypting the master key.
    pub fn load(path: &Path) -> Result<ConfFile, Error> {
        let js = std::fs::read(path)?;
        if js.is_empty() {
            return Err(Error::InvalidConfig("config file is empty".into()));
        }
        let cf: ConfFile = serde_json::from_slice(&js)
            .map_err(|e| Error::InvalidConfig(format!("parsing config file: {e}")))?;
        cf.validate()?;
        Ok(cf)
    }

    pub fn has_flag(&self, flag: &str) -> bool {
        self.feature_flags.iter().any(|f| f == flag)
    }

    fn set_flag(&mut self, flag: &str) {
        if !self.has_flag(flag) {
            self.feature_flags.push(flag.to_string());
        }
    }

    /// The same checks as `ConfFile.Validate()`.
    pub fn validate(&self) -> Result<(), Error> {
        let bad = |m: &str| Err(Error::InvalidConfig(m.to_string()));
        if self.version != CURRENT_VERSION {
            return Err(Error::InvalidConfig(format!(
                "unsupported on-disk format {}",
                self.version
            )));
        }
        self.scrypt_object.validate()?;
        for f in &self.feature_flags {
            if !KNOWN_FLAGS.contains(&f.as_str()) {
                return Err(Error::InvalidConfig(format!("unknown feature flag {f:?}")));
            }
        }
        let has = |f| self.has_flag(f);
        if has(FLAG_XCHACHA) && has(FLAG_AESSIV) {
            return bad("can't have both XChaCha20Poly1305 and AESSIV feature flags");
        }
        if has(FLAG_AESSIV) && !has(FLAG_GCMIV128) {
            return bad("AESSIV requires GCMIV128 feature flag");
        }
        if has(FLAG_XCHACHA) {
            if has(FLAG_GCMIV128) {
                return bad("XChaCha20Poly1305 conflicts with GCMIV128 feature flag");
            }
            if !has(FLAG_HKDF) {
                return bad("XChaCha20Poly1305 requires HKDF feature flag");
            }
        }
        if !has(FLAG_XCHACHA) && !has(FLAG_AESSIV) && !has(FLAG_GCMIV128) {
            return bad("AES-GCM requires GCMIV128 feature flag");
        }
        if has(FLAG_PLAINTEXT_NAMES) {
            for f in [
                FLAG_EME_NAMES,
                FLAG_DIRIV,
                FLAG_LONG_NAMES,
                FLAG_RAW64,
                FLAG_LONG_NAME_MAX,
            ] {
                if has(f) {
                    return Err(Error::InvalidConfig(format!(
                        "PlaintextNames conflicts with {f} feature flag"
                    )));
                }
            }
        }
        if self.long_name_max != 0 && !has(FLAG_LONG_NAME_MAX) {
            return bad("LongNameMax is set but the LongNameMax feature flag is NOT set");
        }
        if self.long_name_max == 0 && has(FLAG_LONG_NAME_MAX) {
            return bad("LongNameMax=0 but the LongNameMax feature flag IS set");
        }
        Ok(())
    }

    /// The content encryption algorithm.
    pub fn content_cipher(&self) -> ContentCipher {
        if self.has_flag(FLAG_XCHACHA) {
            ContentCipher::XChaCha20Poly1305
        } else if self.has_flag(FLAG_AESSIV) {
            ContentCipher::AesSiv
        } else {
            ContentCipher::AesGcm
        }
    }

    /// The cipher that wraps the master key: AES-256-GCM keyed with the scrypt
    /// hash, with 96-bit IVs before the HKDF flag (gocryptfs v1.2 and older).
    fn key_encrypter(&self, scrypt_hash: &[u8]) -> ContentEnc {
        let use_hkdf = self.has_flag(FLAG_HKDF);
        let iv_bits = if use_hkdf { 128 } else { 96 };
        ContentEnc::new(CryptoCore::new(scrypt_hash, ContentCipher::AesGcm, iv_bits, use_hkdf).aead)
    }

    /// Decrypt the master key with `password`.
    pub fn decrypt_master_key(&self, password: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
        if self.has_flag(FLAG_FIDO2) {
            return Err(Error::Unsupported(
                "FIDO2-protected volume: unlock it with the master key instead".into(),
            ));
        }
        let hash = self.scrypt_object.derive_key(password)?;
        let ce = self.key_encrypter(&hash);
        let key = ce
            .decrypt_block(&self.encrypted_key, 0, None)
            .map_err(|_| Error::WrongPassword)?;
        let key = Zeroizing::new(key);
        if key.len() != KEY_LEN {
            return Err(Error::InvalidConfig(format!(
                "master key has {} bytes, not {KEY_LEN}",
                key.len()
            )));
        }
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        out.copy_from_slice(&key);
        Ok(out)
    }

    /// Encrypt `key` with `password`, using fresh scrypt parameters.
    pub fn encrypt_key(
        &mut self,
        key: &[u8; KEY_LEN],
        password: &[u8],
        log_n: u8,
    ) -> Result<(), Error> {
        self.scrypt_object = ScryptKdf::new(log_n)?;
        let hash = self.scrypt_object.derive_key(password)?;
        let ce = self.key_encrypter(&hash);
        self.encrypted_key = ce.encrypt_block(key, 0, None);
        Ok(())
    }

    /// Serialize as the reference does: tab-indented JSON plus a newline.
    pub fn to_json(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let fmt = serde_json::ser::PrettyFormatter::with_indent(b"\t");
        let mut ser = serde_json::Serializer::with_formatter(&mut out, fmt);
        self.serialize(&mut ser)
            .expect("config serialization cannot fail");
        out.push(b'\n');
        out
    }

    /// Write to `path` atomically (temp file with mode 0400, fsync, rename).
    pub fn write_file(&self, path: &Path) -> Result<(), Error> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        self.validate()?;
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(&tmp)?;
        let res = f.write_all(&self.to_json()).and_then(|()| {
            if let Err(e) = f.sync_all() {
                log::warn!("Warning: fsync failed: {e}");
            }
            drop(f);
            std::fs::rename(&tmp, path)
        });
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        Ok(res?)
    }
}

/// Options for creating a new volume, as the `gocryptfs -init` flags.
#[derive(Clone)]
pub struct InitOptions {
    /// `-plaintextnames`: do not encrypt file names.
    pub plaintext_names: bool,
    /// `-deterministic-names`: no per-directory IVs.
    pub deterministic_names: bool,
    /// `-xchacha`: XChaCha20-Poly1305 content encryption.
    pub xchacha: bool,
    /// `-aessiv`: AES-SIV content encryption.
    pub aessiv: bool,
    /// `-longnamemax`: hash encrypted names longer than this (62..=255).
    /// 0 means the default of 255.
    pub long_name_max: u8,
    /// `-scryptn`: scrypt cost as log2(N), 10 to 28. 0 or the default: 16.
    pub scrypt_log_n: u8,
    /// Use this master key instead of generating a random one. Not shown by
    /// `Debug`. It isn't overwritten when the options are dropped: wipe it
    /// yourself if that matters.
    pub master_key: Option<[u8; KEY_LEN]>,
    /// The `Creator` string stored in the config file.
    pub creator: String,
}

impl fmt::Debug for InitOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitOptions")
            .field("plaintext_names", &self.plaintext_names)
            .field("deterministic_names", &self.deterministic_names)
            .field("xchacha", &self.xchacha)
            .field("aessiv", &self.aessiv)
            .field("long_name_max", &self.long_name_max)
            .field("scrypt_log_n", &self.scrypt_log_n)
            .field("master_key", &self.master_key.map(|_| "<hidden>"))
            .field("creator", &self.creator)
            .finish()
    }
}

impl Default for InitOptions {
    fn default() -> Self {
        InitOptions {
            plaintext_names: false,
            deterministic_names: false,
            xchacha: false,
            aessiv: false,
            long_name_max: 0,
            scrypt_log_n: SCRYPT_DEFAULT_LOGN,
            master_key: None,
            creator: concat!("gocryptfs-rs ", env!("CARGO_PKG_VERSION")).to_string(),
        }
    }
}

/// Build a config like `configfile.Create`. Returns it with the master key.
pub(crate) fn create(
    opts: &InitOptions,
    password: &[u8],
) -> Result<(ConfFile, Zeroizing<[u8; KEY_LEN]>), Error> {
    let mut cf = ConfFile {
        creator: opts.creator.clone(),
        encrypted_key: Vec::new(),
        scrypt_object: ScryptKdf::new(opts.scrypt_log_n)?,
        version: CURRENT_VERSION,
        feature_flags: Vec::new(),
        fido2: None,
        long_name_max: 0,
    };
    if opts.xchacha && opts.aessiv {
        return Err(Error::InvalidConfig(
            "xchacha and aessiv are mutually exclusive".into(),
        ));
    }
    if opts.long_name_max != 0 && opts.long_name_max < 62 {
        return Err(Error::InvalidConfig(
            "long_name_max must be at least 62".into(),
        ));
    }
    cf.set_flag(FLAG_HKDF);
    if opts.xchacha {
        cf.set_flag(FLAG_XCHACHA);
    } else {
        cf.set_flag(FLAG_GCMIV128);
    }
    if opts.plaintext_names {
        cf.set_flag(FLAG_PLAINTEXT_NAMES);
    } else {
        if !opts.deterministic_names {
            cf.set_flag(FLAG_DIRIV);
        }
        if opts.long_name_max != 0 && opts.long_name_max != 255 {
            cf.long_name_max = opts.long_name_max;
            cf.set_flag(FLAG_LONG_NAME_MAX);
        }
        cf.set_flag(FLAG_EME_NAMES);
        cf.set_flag(FLAG_LONG_NAMES);
        cf.set_flag(FLAG_RAW64);
    }
    if opts.aessiv {
        cf.set_flag(FLAG_AESSIV);
    }
    cf.validate()?;
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    match opts.master_key {
        Some(k) => key.copy_from_slice(&k),
        None => rand_bytes(&mut key[..]),
    }
    cf.encrypt_key(&key, password, opts.scrypt_log_n)?;
    Ok((cf, key))
}

/// The master key as gocryptfs prints it after `-init`: hex digits in groups
/// of eight joined by dashes, on one line. [`parse_master_key`] reads it back.
pub fn format_master_key(key: &[u8; KEY_LEN]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(KEY_LEN * 2 + 7));
    for (i, b) in key.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(char::from_digit(u32::from(b >> 4), 16).unwrap());
        out.push(char::from_digit(u32::from(b & 15), 16).unwrap());
    }
    out
}

/// Parse a master key in the format gocryptfs prints it
/// (`ed7f6d83-40cce86c-...`, dashes and whitespace optional).
pub fn parse_master_key(s: &str) -> Result<Zeroizing<[u8; KEY_LEN]>, Error> {
    let hex: Zeroizing<String> = Zeroizing::new(
        s.chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect(),
    );
    if hex.len() != KEY_LEN * 2 || !hex.is_ascii() {
        return Err(Error::InvalidConfig(format!(
            "master key must be {} hex digits",
            KEY_LEN * 2
        )));
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    for i in 0..KEY_LEN {
        key[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)
            .map_err(|_| Error::InvalidConfig("master key is not valid hex".into()))?;
    }
    Ok(key)
}
