//! File content encryption: the per-file header, block encryption and the
//! translation between plaintext and ciphertext offsets.
//!
//! Mirrors `internal/contentenc` of the Go reference implementation.

use crate::crypto::{AUTH_TAG_LEN, Aead, rand_bytes};

/// Plaintext block size.
pub const PLAIN_BS: u64 = 4096;
/// On-disk format version stored in the file header and in gocryptfs.conf.
pub const CURRENT_VERSION: u16 = 2;
/// Length of the random file ID in the header.
pub const FILE_ID_LEN: usize = 16;
/// Header length: 2 bytes version + 16 bytes file ID.
pub const HEADER_LEN: u64 = 2 + FILE_ID_LEN as u64;

pub type FileId = [u8; FILE_ID_LEN];

/// Parse an 18-byte file header and return the file ID.
pub fn parse_header(buf: &[u8]) -> Result<FileId, String> {
    if buf.len() != HEADER_LEN as usize {
        return Err(format!("invalid header length {}", buf.len()));
    }
    if buf.iter().all(|&b| b == 0) {
        return Err("header is all-zero".into());
    }
    let version = u16::from_be_bytes([buf[0], buf[1]]);
    if version != CURRENT_VERSION {
        return Err(format!("invalid header version {version}"));
    }
    let id: FileId = buf[2..].try_into().unwrap();
    if id.iter().all(|&b| b == 0) {
        return Err("file id is all-zero".into());
    }
    Ok(id)
}

/// A new header with a random file ID.
pub fn random_header() -> (FileId, [u8; HEADER_LEN as usize]) {
    let mut id = [0u8; FILE_ID_LEN];
    rand_bytes(&mut id);
    let mut buf = [0u8; HEADER_LEN as usize];
    buf[..2].copy_from_slice(&CURRENT_VERSION.to_be_bytes());
    buf[2..].copy_from_slice(&id);
    (id, buf)
}

/// A (possibly partial) block touched by a plaintext range.
#[derive(Clone, Copy, Debug)]
pub struct IntraBlock {
    pub block_no: u64,
    /// Offset into the block's plaintext.
    pub skip: u64,
    /// Length of payload data in this block.
    pub length: u64,
}

impl IntraBlock {
    pub fn is_partial(&self) -> bool {
        self.skip > 0 || self.length < PLAIN_BS
    }
}

/// Block decryption failed: the data is corrupt or was tampered with.
#[derive(Debug)]
pub struct CorruptBlock {
    pub block_no: u64,
    pub reason: &'static str,
}

/// Encrypts and decrypts file content blocks, as `contentenc.ContentEnc`.
pub(crate) struct ContentEnc {
    aead: Aead,
    cipher_bs: u64,
    iv_len: usize,
}

impl ContentEnc {
    pub fn new(aead: Aead) -> ContentEnc {
        let iv_len = aead.nonce_len();
        ContentEnc {
            cipher_bs: PLAIN_BS + iv_len as u64 + AUTH_TAG_LEN as u64,
            iv_len,
            aead,
        }
    }

    pub fn block_overhead(&self) -> u64 {
        self.cipher_bs - PLAIN_BS
    }

    /// Associated data: big-endian block number followed by the file ID.
    fn concat_ad(block_no: u64, file_id: Option<&FileId>) -> Vec<u8> {
        let mut ad = Vec::with_capacity(8 + FILE_ID_LEN);
        ad.extend_from_slice(&block_no.to_be_bytes());
        if let Some(id) = file_id {
            ad.extend_from_slice(id);
        }
        ad
    }

    /// Verify and decrypt one block. An empty block decrypts to nothing, and a
    /// full-size all-zero block is a file hole and decrypts to zeros.
    pub fn decrypt_block(
        &self,
        ciphertext: &[u8],
        block_no: u64,
        file_id: Option<&FileId>,
    ) -> Result<Vec<u8>, CorruptBlock> {
        if ciphertext.is_empty() {
            return Ok(Vec::new());
        }
        if ciphertext.len() as u64 == self.cipher_bs && ciphertext.iter().all(|&b| b == 0) {
            return Ok(vec![0u8; PLAIN_BS as usize]);
        }
        if ciphertext.len() < self.iv_len {
            return Err(CorruptBlock {
                block_no,
                reason: "block is too short",
            });
        }
        let (nonce, rest) = ciphertext.split_at(self.iv_len);
        if nonce.iter().all(|&b| b == 0) {
            return Err(CorruptBlock {
                block_no,
                reason: "all-zero nonce",
            });
        }
        self.aead
            .open(nonce, rest, &Self::concat_ad(block_no, file_id))
            .map_err(|_| CorruptBlock {
                block_no,
                reason: "authentication failed",
            })
    }

    /// Decrypt consecutive blocks. On failure, returns the plaintext of the
    /// blocks before the corrupt one together with the error.
    pub fn decrypt_blocks(
        &self,
        ciphertext: &[u8],
        first_block_no: u64,
        file_id: &FileId,
    ) -> Result<Vec<u8>, CorruptBlock> {
        let mut out = Vec::with_capacity(ciphertext.len());
        for (i, block) in ciphertext.chunks(self.cipher_bs as usize).enumerate() {
            out.extend_from_slice(&self.decrypt_block(
                block,
                first_block_no + i as u64,
                Some(file_id),
            )?);
        }
        Ok(out)
    }

    /// Encrypt one block with a fresh random nonce. Output: nonce || ciphertext.
    pub fn encrypt_block(
        &self,
        plaintext: &[u8],
        block_no: u64,
        file_id: Option<&FileId>,
    ) -> Vec<u8> {
        if plaintext.is_empty() {
            return Vec::new();
        }
        let mut nonce = vec![0u8; self.iv_len];
        rand_bytes(&mut nonce);
        self.encrypt_block_nonce(plaintext, block_no, file_id, &nonce)
    }

    fn encrypt_block_nonce(
        &self,
        plaintext: &[u8],
        block_no: u64,
        file_id: Option<&FileId>,
        nonce: &[u8],
    ) -> Vec<u8> {
        let sealed = self
            .aead
            .seal(nonce, plaintext, &Self::concat_ad(block_no, file_id));
        let mut out = Vec::with_capacity(nonce.len() + sealed.len());
        out.extend_from_slice(nonce);
        out.extend_from_slice(&sealed);
        debug_assert_eq!(
            out.len() as u64,
            plaintext.len() as u64 + self.block_overhead()
        );
        out
    }

    /// Encrypt consecutive plaintext blocks into one contiguous buffer.
    pub fn encrypt_blocks(
        &self,
        blocks: &[Vec<u8>],
        first_block_no: u64,
        file_id: &FileId,
    ) -> Vec<u8> {
        let mut nonces = vec![0u8; self.iv_len * blocks.len()];
        rand_bytes(&mut nonces);
        let mut out = Vec::with_capacity(blocks.len() * self.cipher_bs as usize);
        for (i, b) in blocks.iter().enumerate() {
            if b.is_empty() {
                continue;
            }
            let nonce = &nonces[i * self.iv_len..(i + 1) * self.iv_len];
            out.extend_from_slice(&self.encrypt_block_nonce(
                b,
                first_block_no + i as u64,
                Some(file_id),
                nonce,
            ));
        }
        out
    }

    /// The largest plaintext size whose ciphertext size still fits in an
    /// `off_t`. Larger offsets would overflow the offset math.
    pub fn max_plain_size(&self) -> u64 {
        let room = i64::MAX as u64 - HEADER_LEN;
        let full = room / self.cipher_bs;
        let rest = (room % self.cipher_bs).saturating_sub(self.block_overhead());
        full * PLAIN_BS + rest
    }

    pub fn block_no_to_cipher_off(&self, block_no: u64) -> u64 {
        HEADER_LEN + block_no * self.cipher_bs
    }

    pub fn plain_off_to_block_no(plain_off: u64) -> u64 {
        plain_off / PLAIN_BS
    }

    /// Plaintext size of a file with ciphertext size `cipher_size`. Illegal
    /// sizes give a best guess, as in the reference implementation.
    pub fn cipher_size_to_plain_size(&self, cipher_size: u64) -> u64 {
        if cipher_size == 0 || cipher_size <= HEADER_LEN {
            if cipher_size != 0 && cipher_size < HEADER_LEN {
                log::warn!("cipherSize {cipher_size} < header size {HEADER_LEN}: corrupt file");
            }
            return 0;
        }
        let mut cipher_size = cipher_size;
        let last_block_size = (cipher_size - HEADER_LEN) % self.cipher_bs;
        if last_block_size > 0 && last_block_size <= self.block_overhead() {
            let padded = cipher_size - last_block_size + self.block_overhead() + 1;
            log::warn!(
                "cipherSize {cipher_size}: incomplete last block ({last_block_size} bytes), padding to {padded} bytes"
            );
            cipher_size = padded;
        }
        let block_count = (cipher_size - 1 - HEADER_LEN) / self.cipher_bs + 1;
        let overhead = self.block_overhead() * block_count + HEADER_LEN;
        if overhead > cipher_size {
            log::warn!("cipherSize {cipher_size} < overhead {overhead}: corrupt file");
            return 0;
        }
        cipher_size - overhead
    }

    /// Ciphertext size of a file with plaintext size `plain_size`.
    pub fn plain_size_to_cipher_size(&self, plain_size: u64) -> u64 {
        if plain_size == 0 {
            return 0;
        }
        self.plain_off_to_cipher_off(plain_size - 1) + 1
    }

    /// The highest ciphertext offset that is written when writing at `plain_off`.
    pub fn plain_off_to_cipher_off(&self, plain_off: u64) -> u64 {
        let start = self.block_no_to_cipher_off(Self::plain_off_to_block_no(plain_off));
        start + plain_off % PLAIN_BS + self.block_overhead()
    }

    /// Split a plaintext range into (possibly partial) blocks.
    pub fn explode_plain_range(mut offset: u64, mut length: u64) -> Vec<IntraBlock> {
        let mut blocks = Vec::new();
        while length > 0 {
            let block_no = Self::plain_off_to_block_no(offset);
            let skip = offset - block_no * PLAIN_BS;
            let len = length.min(PLAIN_BS - skip);
            blocks.push(IntraBlock {
                block_no,
                skip,
                length: len,
            });
            offset += len;
            length -= len;
        }
        blocks
    }

    /// The ciphertext range covering the complete blocks in `blocks`.
    pub fn joint_ciphertext_range(&self, blocks: &[IntraBlock]) -> (u64, u64) {
        let first = self.block_no_to_cipher_off(blocks[0].block_no);
        let last = self.block_no_to_cipher_off(blocks[blocks.len() - 1].block_no);
        (first, last + self.cipher_bs - first)
    }

    /// Merge `new` into `old` at `offset`. The result may be longer than both.
    pub fn merge_blocks(old: &[u8], new: &[u8], offset: usize) -> Vec<u8> {
        if old.is_empty() && offset == 0 {
            return new.to_vec();
        }
        let out_len = old.len().max(offset + new.len());
        let mut out = vec![0u8; out_len];
        out[..old.len()].copy_from_slice(old);
        out[offset..offset + new.len()].copy_from_slice(new);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{ContentCipher, CryptoCore};

    fn enc(cipher: ContentCipher, bits: usize) -> ContentEnc {
        ContentEnc::new(CryptoCore::new(&[1u8; 32], cipher, bits, true).aead)
    }

    #[test]
    fn sizes_match_file_format_doc() {
        // Documentation/file-format.md examples
        let gcm = enc(ContentCipher::AesGcm, 128);
        assert_eq!(gcm.plain_size_to_cipher_size(0), 0);
        assert_eq!(gcm.plain_size_to_cipher_size(1), 51);
        assert_eq!(gcm.plain_size_to_cipher_size(5000), 5082);
        let x = enc(ContentCipher::XChaCha20Poly1305, 192);
        assert_eq!(x.plain_size_to_cipher_size(1), 59);
        assert_eq!(x.plain_size_to_cipher_size(5000), 5098);
        for c in [&gcm, &x] {
            for p in [0u64, 1, 4095, 4096, 4097, 5000, 8192, 1_000_000] {
                assert_eq!(
                    c.cipher_size_to_plain_size(c.plain_size_to_cipher_size(p)),
                    p
                );
            }
        }
    }

    #[test]
    fn max_plain_size_is_the_largest_addressable() {
        for (c, bits) in [
            (ContentCipher::AesGcm, 128),
            (ContentCipher::XChaCha20Poly1305, 192),
        ] {
            let e = enc(c, bits);
            let m = e.max_plain_size();
            assert!(e.plain_size_to_cipher_size(m) <= i64::MAX as u64);
            let next = (m + 1) as u128;
            let blocks = (next - 1) / PLAIN_BS as u128;
            let c_next = HEADER_LEN as u128
                + blocks * e.cipher_bs as u128
                + (next - 1) % PLAIN_BS as u128
                + e.block_overhead() as u128
                + 1;
            assert!(c_next > i64::MAX as u128);
        }
    }

    #[test]
    fn block_roundtrip_all_ciphers() {
        for (c, bits) in [
            (ContentCipher::AesGcm, 128),
            (ContentCipher::AesSiv, 128),
            (ContentCipher::XChaCha20Poly1305, 192),
        ] {
            let e = enc(c, bits);
            let id = [9u8; 16];
            let ct = e.encrypt_block(b"hello", 3, Some(&id));
            assert_eq!(e.decrypt_block(&ct, 3, Some(&id)).unwrap(), b"hello");
            assert!(e.decrypt_block(&ct, 4, Some(&id)).is_err());
            assert!(e.decrypt_block(&ct, 3, Some(&[8u8; 16])).is_err());
        }
    }
}
