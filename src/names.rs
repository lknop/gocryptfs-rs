//! File and xattr name encryption.
//!
//! Mirrors `internal/nametransform` of the Go reference implementation.

use std::io;

use base64::Engine;
use base64::alphabet::URL_SAFE;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use sha2::{Digest, Sha256};

use crate::crypto::Eme;
use rustix::io::Errno;

use crate::sys::err;

/// Maximum plaintext name length, like ext4.
pub const NAME_MAX: usize = 255;
/// Per-directory IV file.
pub const DIRIV_FILENAME: &str = "gocryptfs.diriv";
pub const DIRIV_LEN: usize = 16;
/// Config file name in the volume root.
pub const CONF_FILENAME: &str = "gocryptfs.conf";
const LONGNAME_PREFIX: &str = "gocryptfs.longname.";
pub const LONGNAME_SUFFIX: &str = ".name";
/// xattr names are encrypted like file names, but with this fixed IV.
const XATTR_NAME_IV: &[u8; 16] = b"xattr_name_iv_xx";

/// What a ciphertext directory entry name is.
#[derive(Debug, PartialEq, Eq)]
pub enum NameType {
    /// `gocryptfs.longname.[sha256]`: content of a file with a long name.
    LongContent,
    /// `gocryptfs.longname.[sha256].name`: the full encrypted name.
    LongName,
    /// A normal encrypted name.
    Normal,
}

pub fn name_type(cname: &[u8]) -> NameType {
    if !cname.starts_with(LONGNAME_PREFIX.as_bytes()) {
        NameType::Normal
    } else if cname.ends_with(LONGNAME_SUFFIX.as_bytes()) {
        NameType::LongName
    } else {
        NameType::LongContent
    }
}

pub fn is_long_content(cname: &[u8]) -> bool {
    name_type(cname) == NameType::LongContent
}

/// Rejects names the kernel would never hand us: empty, too long, with NUL or
/// '/', "." and "..".
pub fn is_valid_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= NAME_MAX
        && !name.contains(&0)
        && !name.contains(&b'/')
        && name != b"."
        && name != b".."
}

/// PKCS#7 padding to the AES block size.
fn pad16(orig: &[u8]) -> Vec<u8> {
    assert!(
        !orig.is_empty(),
        "padding zero-length string makes no sense"
    );
    let pad_len = 16 - orig.len() % 16;
    let mut padded = orig.to_vec();
    padded.resize(orig.len() + pad_len, pad_len as u8);
    padded
}

fn unpad16(padded: &[u8]) -> Option<&[u8]> {
    let len = padded.len();
    if len == 0 || len % 16 != 0 {
        return None;
    }
    let pad_byte = padded[len - 1];
    let pad_len = pad_byte as usize;
    if pad_len == 0 || pad_len > 16 || pad_len >= len {
        return None;
    }
    if padded[len - pad_len..].iter().any(|&b| b != pad_byte) {
        return None;
    }
    Some(&padded[..len - pad_len])
}

pub(crate) struct NameTransform {
    eme: Eme,
    /// Encrypted names longer than this are hashed.
    long_name_max: usize,
    b64: GeneralPurpose,
}

impl NameTransform {
    /// `long_name_max == 0` means the default (255). `long_names == false`
    /// disables hashing.
    pub fn new(eme: Eme, long_names: bool, long_name_max: u8, raw64: bool) -> NameTransform {
        let config = if raw64 {
            GeneralPurposeConfig::new()
                .with_encode_padding(false)
                .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        } else {
            GeneralPurposeConfig::new()
                .with_encode_padding(true)
                .with_decode_padding_mode(DecodePaddingMode::RequireCanonical)
        };
        // Strict: reject non-zero padding bits (Go's Encoding.Strict()).
        let config = config.with_decode_allow_trailing_bits(false);
        let long_name_max = if !long_names {
            i32::MAX as usize
        } else if long_name_max == 0 {
            NAME_MAX
        } else {
            long_name_max as usize
        };
        NameTransform {
            eme,
            long_name_max,
            b64: GeneralPurpose::new(&URL_SAFE, config),
        }
    }

    pub fn b64_encode(&self, data: &[u8]) -> String {
        self.b64.encode(data)
    }

    pub fn b64_decode(&self, s: &[u8]) -> Option<Vec<u8>> {
        if s.contains(&b'\r') || s.contains(&b'\n') {
            return None;
        }
        self.b64.decode(s).ok()
    }

    fn encrypt_raw(&self, plain: &[u8], iv: &[u8; 16]) -> String {
        self.b64_encode(&self.eme.encrypt(iv, &pad16(plain)))
    }

    fn decrypt_raw(&self, cname: &[u8], iv: &[u8; 16]) -> Option<Vec<u8>> {
        let bin = self.b64_decode(cname)?;
        if bin.is_empty() || bin.len() % 16 != 0 || bin.len() > 16 * 128 {
            return None;
        }
        let plain = self.eme.decrypt(iv, &bin);
        unpad16(&plain).map(|p| p.to_vec())
    }

    /// Decrypt a (non-hashed) encrypted file name. EBADMSG if it does not
    /// decrypt to a valid name.
    pub fn decrypt_name(&self, cname: &[u8], iv: &[u8; 16]) -> io::Result<Vec<u8>> {
        match self.decrypt_raw(cname, iv) {
            Some(p) if is_valid_name(&p) => Ok(p),
            _ => Err(err(Errno::BADMSG)),
        }
    }

    /// Encrypt a file name, without hashing long names.
    pub fn encrypt_name(&self, name: &[u8], iv: &[u8; 16]) -> io::Result<String> {
        if !is_valid_name(name) {
            return Err(err(Errno::BADMSG));
        }
        Ok(self.encrypt_raw(name, iv))
    }

    /// Encrypt a file name and hash it to a long name if it is too long.
    pub fn encrypt_and_hash_name(&self, name: &[u8], iv: &[u8; 16]) -> io::Result<String> {
        if name.len() > NAME_MAX {
            return Err(err(Errno::NAMETOOLONG));
        }
        let cname = self.encrypt_name(name, iv)?;
        if cname.len() > self.long_name_max {
            return Ok(self.hash_long_name(&cname));
        }
        Ok(cname)
    }

    /// `gocryptfs.longname.[base64(sha256(cname))]`
    pub fn hash_long_name(&self, cname: &str) -> String {
        let hash = Sha256::digest(cname.as_bytes());
        format!("{LONGNAME_PREFIX}{}", self.b64_encode(&hash))
    }

    pub fn encrypt_xattr_name(&self, name: &[u8]) -> io::Result<String> {
        if name.is_empty() || name.contains(&0) {
            return Err(err(Errno::INVAL));
        }
        // XATTR_NAME_MAX; the kernel refuses longer names with ERANGE.
        if name.len() > 255 {
            return Err(err(Errno::RANGE));
        }
        Ok(self.encrypt_raw(name, XATTR_NAME_IV))
    }

    pub fn decrypt_xattr_name(&self, cname: &[u8]) -> io::Result<Vec<u8>> {
        match self.decrypt_raw(cname, XATTR_NAME_IV) {
            Some(p) if !p.is_empty() && !p.contains(&0) => Ok(p),
            _ => Err(err(Errno::BADMSG)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pad_roundtrip() {
        for len in 1..40 {
            let v: Vec<u8> = (0..len as u8).collect();
            let p = pad16(&v);
            assert_eq!(p.len() % 16, 0);
            assert!(p.len() > v.len());
            assert_eq!(unpad16(&p).unwrap(), &v[..]);
        }
        assert!(unpad16(&[16u8; 16]).is_none());
        assert!(unpad16(&[0u8; 16]).is_none());
    }

    #[test]
    fn name_roundtrip_and_longnames() {
        let nt = NameTransform::new(Eme::new(&[5u8; 32]), true, 0, true);
        let iv = [1u8; 16];
        let c = nt.encrypt_and_hash_name(b"hello.txt", &iv).unwrap();
        assert!(!c.contains('='));
        assert_eq!(nt.decrypt_name(c.as_bytes(), &iv).unwrap(), b"hello.txt");
        let long = vec![b'x'; 255];
        let c = nt.encrypt_and_hash_name(&long, &iv).unwrap();
        assert_eq!(name_type(c.as_bytes()), NameType::LongContent);
        assert!(nt.encrypt_and_hash_name(&[b'x'; 256], &iv).is_err());
        assert!(nt.encrypt_name(b"a/b", &iv).is_err());
        assert!(nt.encrypt_name(b"..", &iv).is_err());
    }
}
