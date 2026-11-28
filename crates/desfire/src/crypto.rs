//! Cryptographic building blocks used by DESFire AES secure messaging:
//! AES-128 (ECB block, CBC), AES-CMAC, the DESFire CRC32 and
//! ISO/IEC 9797-1 padding method 2.

use aes::Aes128;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray};
use cmac::{Cmac, Mac};

pub const BLOCK: usize = 16;

/// A 16-byte AES-128 key that is wiped from memory when dropped.
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct AesKey(pub [u8; 16]);

impl AesKey {
    pub fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

impl std::fmt::Debug for AesKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print key material, not even in debug output.
        f.write_str("AesKey(<redacted>)")
    }
}

/// A 16-byte 2-key Triple-DES key (K1 ‖ K2), wiped on drop. A single DES key
/// is represented with K1 = K2 (that is how DESFire stores DES keys); the
/// factory PICC master key is such a key.
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct TdesKey(pub [u8; 16]);

impl TdesKey {
    /// From 8 (DES) or 16 (2K3DES) bytes.
    pub fn from_slice(b: &[u8]) -> Option<Self> {
        let mut k = [0u8; 16];
        match b.len() {
            8 => {
                k[..8].copy_from_slice(b);
                k[8..].copy_from_slice(b);
            }
            16 => k.copy_from_slice(b),
            _ => return None,
        }
        Some(Self(k))
    }

    /// Whether both halves are equal, i.e. it acts as single DES.
    pub fn is_single_des(&self) -> bool {
        self.0[..8] == self.0[8..]
    }
}

impl std::fmt::Debug for TdesKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TdesKey(<redacted>)")
    }
}

/// Encrypt (or decrypt) one 8-byte block with 2-key Triple DES (EDE).
pub fn tdes_block(key: &TdesKey, block: &mut [u8], encrypt: bool) {
    use des::TdesEde2;
    let c = TdesEde2::new(GenericArray::from_slice(&key.0));
    let b = GenericArray::from_mut_slice(block);
    if encrypt {
        c.encrypt_block(b);
    } else {
        c.decrypt_block(b);
    }
}

fn cipher(key: &AesKey) -> Aes128 {
    Aes128::new(GenericArray::from_slice(&key.0))
}

/// Encrypt one 16-byte block (ECB).
pub fn encrypt_block(key: &AesKey, block: &[u8; 16]) -> [u8; 16] {
    let mut b = GenericArray::clone_from_slice(block);
    cipher(key).encrypt_block(&mut b);
    b.into()
}

/// AES-128-CBC encryption without padding; `data.len()` must be a multiple of 16.
pub fn cbc_encrypt(key: &AesKey, iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    assert_eq!(data.len() % BLOCK, 0, "CBC input must be block aligned");
    let c = cipher(key);
    let mut prev = *iv;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks_exact(BLOCK) {
        let mut b = GenericArray::clone_from_slice(chunk);
        for (x, p) in b.iter_mut().zip(prev.iter()) {
            *x ^= p;
        }
        c.encrypt_block(&mut b);
        prev.copy_from_slice(&b);
        out.extend_from_slice(&b);
    }
    out
}

/// AES-128-CBC decryption without padding; `data.len()` must be a multiple of 16.
pub fn cbc_decrypt(key: &AesKey, iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    assert_eq!(data.len() % BLOCK, 0, "CBC input must be block aligned");
    let c = cipher(key);
    let mut prev = *iv;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks_exact(BLOCK) {
        let mut b = GenericArray::clone_from_slice(chunk);
        c.decrypt_block(&mut b);
        for (x, p) in b.iter_mut().zip(prev.iter()) {
            *x ^= p;
        }
        prev.copy_from_slice(chunk);
        out.extend_from_slice(&b);
    }
    out
}

/// Full 16-byte AES-CMAC.
pub fn cmac(key: &AesKey, data: &[u8]) -> [u8; 16] {
    let mut m = <Cmac<Aes128> as KeyInit>::new(GenericArray::from_slice(&key.0));
    m.update(data);
    m.finalize().into_bytes().into()
}

/// Double a 128-bit value in GF(2^128) (CMAC subkey derivation, RFC 4493).
fn dbl(b: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut carry = 0u8;
    for i in (0..16).rev() {
        out[i] = (b[i] << 1) | carry;
        carry = b[i] >> 7;
    }
    if carry != 0 {
        out[15] ^= 0x87;
    }
    out
}

/// AES-CMAC that starts from `iv` instead of zero, as DESFire EV1 secure
/// messaging uses it: the MAC of every message continues the chain of the
/// previous one. With `iv = 0` this is plain AES-CMAC.
pub fn cmac_iv(key: &AesKey, iv: &[u8; 16], data: &[u8]) -> [u8; 16] {
    let l = encrypt_block(key, &[0u8; 16]);
    let k1 = dbl(&l);
    let k2 = dbl(&k1);
    let mut m = data.to_vec();
    let complete = !m.is_empty() && m.len() % BLOCK == 0;
    if !complete {
        m.push(0x80);
        while m.len() % BLOCK != 0 {
            m.push(0);
        }
    }
    let last = m.len() - BLOCK;
    for (i, b) in m[last..].iter_mut().enumerate() {
        *b ^= if complete { k1[i] } else { k2[i] };
    }
    let enc = cbc_encrypt(key, iv, &m);
    enc[enc.len() - BLOCK..].try_into().expect("16 bytes")
}

/// EV2 truncated MAC: the 8 odd-indexed bytes (1, 3, ..., 15) of the CMAC.
pub fn cmac_t(key: &AesKey, data: &[u8]) -> [u8; 8] {
    let full = cmac(key, data);
    let mut t = [0u8; 8];
    for (i, b) in t.iter_mut().enumerate() {
        *b = full[2 * i + 1];
    }
    t
}

/// DESFire CRC32: CRC-32/JAMCRC (IEEE polynomial, reflected, init 0xFFFFFFFF,
/// no final XOR). Transmitted little-endian.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// ISO/IEC 9797-1 padding method 2: append 0x80, then zeros up to a block
/// boundary. Always adds at least one byte.
pub fn pad(data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(data.len() + BLOCK);
    v.extend_from_slice(data);
    v.push(0x80);
    while v.len() % BLOCK != 0 {
        v.push(0);
    }
    v
}

/// Remove ISO/IEC 9797-1 method 2 padding. `None` if the padding is invalid.
pub fn unpad(data: &[u8]) -> Option<&[u8]> {
    let end = data.iter().rposition(|&b| b != 0)?;
    if data[end] == 0x80 && data.len() - end <= BLOCK {
        Some(&data[..end])
    } else {
        None
    }
}

/// Constant-time comparison (for MACs).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Fill a buffer with cryptographically secure random bytes from the OS.
pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS random number generator failed");
    b
}

#[cfg(test)]
pub(crate) fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(s: &str) -> AesKey {
        AesKey(h(s).try_into().unwrap())
    }

    #[test]
    fn cmac_rfc4493() {
        // RFC 4493 test vectors (AES-128).
        let k = key("2b7e151628aed2a6abf7158809cf4f3c");
        assert_eq!(
            cmac(&k, &[]).to_vec(),
            h("bb1d6929e95937287fa37d129b756746")
        );
        assert_eq!(
            cmac(&k, &h("6bc1bee22e409f96e93d7e117393172a")).to_vec(),
            h("070a16b46b4d4144f79bdd9dd04a287c")
        );
    }

    #[test]
    fn cmac_iv_zero_is_cmac() {
        let k = key("2b7e151628aed2a6abf7158809cf4f3c");
        for m in [
            &b""[..],
            &h("6bc1bee22e409f96e93d7e117393172a"),
            &h("6bc1bee22e409f96e93d7e117393172aae2d8a57"),
        ] {
            assert_eq!(cmac_iv(&k, &[0; 16], m), cmac(&k, m));
        }
        assert_ne!(cmac_iv(&k, &[1; 16], b"x"), cmac(&k, b"x"));
    }

    #[test]
    fn cbc_roundtrip_nist() {
        // NIST SP 800-38A F.2.1 (CBC-AES128.Encrypt), first block.
        let k = key("2b7e151628aed2a6abf7158809cf4f3c");
        let iv: [u8; 16] = h("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let pt = h("6bc1bee22e409f96e93d7e117393172a");
        let ct = cbc_encrypt(&k, &iv, &pt);
        assert_eq!(ct, h("7649abac8119b246cee98e9b12e9197d"));
        assert_eq!(cbc_decrypt(&k, &iv, &ct), pt);
    }

    #[test]
    fn desfire_crc32() {
        // From the proxmark3 DESFire self-test: CRC over data || status 00.
        let c = crc32(&h("04440F32763180 00"));
        assert_eq!(c.to_le_bytes().to_vec(), h("99CE1AD4"));
    }

    #[test]
    fn padding() {
        assert_eq!(pad(&[1, 2]).len(), 16);
        assert_eq!(pad(&[0u8; 16]).len(), 32);
        assert_eq!(unpad(&pad(&[1, 2, 0])), Some(&[1u8, 2, 0][..]));
        assert_eq!(unpad(&[0u8; 16]), None);
        assert_eq!(unpad(&[1u8; 16]), None);
    }
}
