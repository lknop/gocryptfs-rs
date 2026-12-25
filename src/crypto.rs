//! Low-level cryptographic primitives: EME wide-block encryption for names,
//! the content AEAD backends and HKDF key derivation.
//!
//! Mirrors `internal/cryptocore`, `internal/siv_aead` and `github.com/rfjakob/eme`
//! of the Go reference implementation.

use aes::Aes256;
use aes::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes_gcm::AesGcm;
use aes_gcm::aead::consts::{U12, U16};
use aes_gcm::aead::{Aead as _, Payload};
use chacha20poly1305::XChaCha20Poly1305;
use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

/// Cipher key length in bytes. All backends use 32-byte keys.
pub const KEY_LEN: usize = 32;
/// Authentication tag length in bytes. All backends use 16 bytes.
pub const AUTH_TAG_LEN: usize = 16;

const HKDF_INFO_EME_NAMES: &[u8] = b"EME filename encryption";
const HKDF_INFO_GCM_CONTENT: &[u8] = b"AES-GCM file content encryption";
const HKDF_INFO_SIV_CONTENT: &[u8] = b"AES-SIV file content encryption";
const HKDF_INFO_XCHACHA_CONTENT: &[u8] = b"XChaCha20-Poly1305 file content encryption";

/// HKDF-SHA256 with an empty salt, as in `cryptocore.hkdfDerive`.
fn hkdf_derive(masterkey: &[u8], info: &[u8], out_len: usize) -> Zeroizing<Vec<u8>> {
    let hk = Hkdf::<Sha256>::new(None, masterkey);
    let mut okm = Zeroizing::new(vec![0u8; out_len]);
    hk.expand(info, &mut okm)
        .expect("HKDF output length is valid");
    okm
}

/// Fill `buf` with secure random bytes.
pub fn rand_bytes(buf: &mut [u8]) {
    getrandom::fill(buf).expect("the OS random number generator failed");
}

/// Content encryption algorithm of a volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentCipher {
    /// AES-256-GCM (the default).
    AesGcm,
    /// AES-SIV-512 (`-aessiv`).
    AesSiv,
    /// XChaCha20-Poly1305 (`-xchacha`).
    XChaCha20Poly1305,
}

/// The AEAD used for file contents, symlink targets, xattr values and the
/// master key in the config file.
pub(crate) enum Aead {
    Gcm128(Box<AesGcm<Aes256, U16>>),
    Gcm96(Box<AesGcm<Aes256, U12>>),
    /// AES-SIV holds a mutable MAC state, so we keep the 64-byte key and build
    /// the cipher per call.
    Siv(Zeroizing<[u8; 64]>),
    XChaCha(Box<XChaCha20Poly1305>),
}

/// Authentication failed or the ciphertext is malformed.
#[derive(Debug)]
pub(crate) struct AuthError;

impl Aead {
    pub fn nonce_len(&self) -> usize {
        match self {
            Aead::Gcm128(_) | Aead::Siv(_) => 16,
            Aead::Gcm96(_) => 12,
            Aead::XChaCha(_) => 24,
        }
    }

    /// Encrypt and authenticate. Returns the ciphertext with the tag (after it
    /// for GCM and XChaCha, before it for SIV), without the nonce.
    pub fn seal(&self, nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        assert_eq!(nonce.len(), self.nonce_len(), "wrong nonce length");
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        match self {
            Aead::Gcm128(c) => c.encrypt(nonce.try_into().expect("nonce length checked"), payload),
            Aead::Gcm96(c) => c.encrypt(nonce.try_into().expect("nonce length checked"), payload),
            Aead::XChaCha(c) => c.encrypt(nonce.try_into().expect("nonce length checked"), payload),
            Aead::Siv(key) => {
                // As in internal/siv_aead: the nonce is passed as the last
                // associated data element (RFC 5297 section 3).
                let mut siv =
                    aes_siv::siv::Aes256Siv::new((&key[..]).try_into().expect("64-byte key"));
                siv.encrypt([aad, nonce], plaintext)
            }
        }
        .expect("AEAD encryption failed")
    }

    /// Verify and decrypt.
    pub fn open(&self, nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, AuthError> {
        if nonce.len() != self.nonce_len() || ciphertext.len() < AUTH_TAG_LEN {
            return Err(AuthError);
        }
        let payload = Payload {
            msg: ciphertext,
            aad,
        };
        match self {
            Aead::Gcm128(c) => c.decrypt(nonce.try_into().expect("nonce length checked"), payload),
            Aead::Gcm96(c) => c.decrypt(nonce.try_into().expect("nonce length checked"), payload),
            Aead::XChaCha(c) => c.decrypt(nonce.try_into().expect("nonce length checked"), payload),
            Aead::Siv(key) => {
                let mut siv =
                    aes_siv::siv::Aes256Siv::new((&key[..]).try_into().expect("64-byte key"));
                siv.decrypt([aad, nonce], ciphertext)
            }
        }
        .map_err(|_| AuthError)
    }
}

/// EME (ECB-Mix-ECB) wide-block cipher over AES-256, following
/// `github.com/rfjakob/eme` exactly. Used for file and xattr names.
pub(crate) struct Eme {
    bc: Aes256,
}

impl Eme {
    pub fn new(key: &[u8]) -> Eme {
        Eme {
            bc: Aes256::new_from_slice(key).expect("EME key must be 32 bytes"),
        }
    }

    pub fn encrypt(&self, tweak: &[u8; 16], data: &[u8]) -> Vec<u8> {
        self.transform(tweak, data, true)
    }

    pub fn decrypt(&self, tweak: &[u8; 16], data: &[u8]) -> Vec<u8> {
        self.transform(tweak, data, false)
    }

    fn aes(&self, block: &mut [u8], encrypt: bool) {
        let b: &mut Array<u8, _> = block.try_into().expect("16-byte block");
        if encrypt {
            self.bc.encrypt_block(b);
        } else {
            self.bc.decrypt_block(b);
        }
    }

    /// GF(2^128) doubling as specified in the EME-32 draft (multByTwo).
    fn mult_by_two(x: &mut [u8; 16]) {
        let input = *x;
        x[0] = input[0].wrapping_mul(2) ^ (135 & 0u8.wrapping_sub(input[15] >> 7));
        for j in 1..16 {
            x[j] = input[j].wrapping_mul(2).wrapping_add(input[j - 1] >> 7);
        }
    }

    fn xor(out: &mut [u8], a: &[u8]) {
        for (o, x) in out.iter_mut().zip(a) {
            *o ^= x;
        }
    }

    fn transform(&self, tweak: &[u8; 16], p: &[u8], encrypt: bool) -> Vec<u8> {
        assert!(
            p.len() % 16 == 0,
            "EME input must be a multiple of 16 bytes"
        );
        let m = p.len() / 16;
        assert!((1..=16 * 8).contains(&m), "EME operates on 1 to 128 blocks");

        // L table: L_0 = 2 * AESenc(K; 0), L_i = 2 * L_{i-1}
        let mut l_table = Vec::with_capacity(m);
        let mut li = [0u8; 16];
        self.aes(&mut li, true);
        for _ in 0..m {
            Self::mult_by_two(&mut li);
            l_table.push(li);
        }

        let mut c = vec![0u8; p.len()];
        for j in 0..m {
            let cj = &mut c[j * 16..(j + 1) * 16];
            cj.copy_from_slice(&p[j * 16..(j + 1) * 16]);
            Self::xor(cj, &l_table[j]);
            self.aes(cj, encrypt);
        }

        // MP = (xorSum PPPj) xor T
        let mut mp = *tweak;
        for j in 0..m {
            Self::xor(&mut mp, &c[j * 16..(j + 1) * 16]);
        }
        // MC = AESenc(K; MP)
        let mut mc = mp;
        self.aes(&mut mc, encrypt);
        // M = MP xor MC
        let mut mm = mp;
        Self::xor(&mut mm, &mc);
        for j in 1..m {
            Self::mult_by_two(&mut mm);
            Self::xor(&mut c[j * 16..(j + 1) * 16], &mm);
        }

        // CCC1 = (xorSum CCCj) xor T xor MC
        let mut ccc1 = mc;
        Self::xor(&mut ccc1, tweak);
        for j in 1..m {
            let (head, tail) = c.split_at(j * 16);
            let _ = head;
            Self::xor(&mut ccc1, &tail[..16]);
        }
        c[0..16].copy_from_slice(&ccc1);

        for j in 0..m {
            let cj = &mut c[j * 16..(j + 1) * 16];
            self.aes(cj, encrypt);
            Self::xor(cj, &l_table[j]);
        }
        c
    }
}

/// The crypto primitives derived from one key, as `cryptocore.CryptoCore`.
pub(crate) struct CryptoCore {
    pub eme: Eme,
    pub aead: Aead,
}

impl CryptoCore {
    /// `key` is either the master key or, when unlocking the config file, the
    /// scrypt hash of the password. `iv_bits` is 96 only for the config file of
    /// pre-HKDF volumes.
    pub fn new(key: &[u8], cipher: ContentCipher, iv_bits: usize, use_hkdf: bool) -> CryptoCore {
        assert_eq!(key.len(), KEY_LEN, "unsupported key length");

        let eme = if use_hkdf {
            Eme::new(&hkdf_derive(key, HKDF_INFO_EME_NAMES, KEY_LEN))
        } else {
            Eme::new(key)
        };

        let aead = match cipher {
            ContentCipher::AesGcm => {
                let gcm_key = if use_hkdf {
                    hkdf_derive(key, HKDF_INFO_GCM_CONTENT, KEY_LEN)
                } else {
                    Zeroizing::new(key.to_vec())
                };
                match iv_bits {
                    128 => Aead::Gcm128(Box::new(AesGcm::new_from_slice(&gcm_key).unwrap())),
                    96 => Aead::Gcm96(Box::new(AesGcm::new_from_slice(&gcm_key).unwrap())),
                    _ => panic!("unsupported AES-GCM IV length of {iv_bits} bits"),
                }
            }
            ContentCipher::AesSiv => {
                assert_eq!(iv_bits, 128, "AES-SIV must use 128-bit IVs");
                let mut key64 = Zeroizing::new([0u8; 64]);
                if use_hkdf {
                    key64.copy_from_slice(&hkdf_derive(key, HKDF_INFO_SIV_CONTENT, 64));
                } else {
                    key64.copy_from_slice(&Sha512::digest(key));
                }
                Aead::Siv(key64)
            }
            ContentCipher::XChaCha20Poly1305 => {
                assert_eq!(iv_bits, 192, "XChaCha20-Poly1305 must use 192-bit IVs");
                assert!(use_hkdf, "XChaCha20-Poly1305 requires HKDF");
                let k = hkdf_derive(key, HKDF_INFO_XCHACHA_CONTENT, KEY_LEN);
                Aead::XChaCha(Box::new(XChaCha20Poly1305::new_from_slice(&k).unwrap()))
            }
        };
        CryptoCore { eme, aead }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eme_roundtrip() {
        let eme = Eme::new(&[7u8; 32]);
        let tweak = [3u8; 16];
        for blocks in [1usize, 2, 5, 16, 128] {
            let data: Vec<u8> = (0..blocks * 16).map(|i| i as u8).collect();
            let c = eme.encrypt(&tweak, &data);
            assert_ne!(c, data);
            assert_eq!(eme.decrypt(&tweak, &c), data);
        }
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Known-answer vectors from github.com/rfjakob/eme eme_test.go.
    #[test]
    fn eme_known_answers() {
        let eme = Eme::new(&[0u8; 32]);
        let c = eme.encrypt(&[0u8; 16], &[0u8; 16]);
        assert_eq!(hex(&c), "f1b9ce8ca15a4ba9fb476905434b9fd3");
        let c = eme.encrypt(&[0u8; 16], &[0u8; 2048]);
        assert!(hex(&c).starts_with(
            "630500884158a8d41216aaa6351e92ea7ca540a949e73f1d6069afef372eae226d426d8f4dbbce5"
        ));
        assert_eq!(eme.decrypt(&[0u8; 16], &c), vec![0u8; 2048]);
    }

    #[test]
    fn mult_by_two_matches_reference() {
        // From eme_test.go TestMultByTwo
        let mut x = [0u8; 16];
        x[0] = 1;
        Eme::mult_by_two(&mut x);
        let mut want = [0u8; 16];
        want[0] = 2;
        assert_eq!(x, want);
        let mut x = [0u8; 16];
        x[15] = 0x80;
        Eme::mult_by_two(&mut x);
        let mut want = [0u8; 16];
        want[0] = 135;
        assert_eq!(x, want);
    }
}
