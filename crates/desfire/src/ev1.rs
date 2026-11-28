//! EV1 secure messaging, used after `AuthenticateAES` (0xAA, AES-128) or
//! `AuthenticateISO` (0x1A, 2-key Triple DES - e.g. the factory PICC master
//! key). With AES it is the fallback for cards without EV2 support.
//!
//! Differences to EV2:
//! - No command counter / transaction identifier. Instead one running IV
//!   ties all messages of a session together: every command and response
//!   updates it, either through a CMAC or as the CBC state of an encryption.
//! - MACs are the first 8 bytes of that CMAC (the whole block for 3DES);
//!   they are only *transmitted* with data-writing commands, but always
//!   computed.
//! - Encrypted payloads carry a CRC32 and zero padding.

use crate::crypto::{self, AesKey, TdesKey};

/// The cipher of an EV1 session.
#[derive(Clone)]
pub enum SessionCipher {
    Aes(AesKey),
    Tdes(TdesKey),
}

impl SessionCipher {
    /// Block size: 16 (AES) or 8 (Triple DES).
    pub fn block(&self) -> usize {
        match self {
            SessionCipher::Aes(_) => 16,
            SessionCipher::Tdes(_) => 8,
        }
    }

    fn enc(&self, b: &mut [u8]) {
        match self {
            SessionCipher::Aes(k) => {
                let out =
                    crypto::encrypt_block(k, &<[u8; 16]>::try_from(&b[..]).expect("16 bytes"));
                b.copy_from_slice(&out);
            }
            SessionCipher::Tdes(k) => crypto::tdes_block(k, b, true),
        }
    }

    fn dec(&self, b: &mut [u8]) {
        match self {
            SessionCipher::Aes(k) => {
                let out = crypto::cbc_decrypt(k, &[0u8; 16], b);
                b.copy_from_slice(&out);
            }
            SessionCipher::Tdes(k) => crypto::tdes_block(k, b, false),
        }
    }

    /// CBC encryption of block-aligned `data` starting from `iv`.
    pub fn cbc_encrypt(&self, iv: &[u8], data: &[u8]) -> Vec<u8> {
        let n = self.block();
        assert_eq!(data.len() % n, 0, "CBC input must be block aligned");
        let mut prev = iv.to_vec();
        let mut out = Vec::with_capacity(data.len());
        for chunk in data.chunks_exact(n) {
            let mut b: Vec<u8> = chunk.iter().zip(&prev).map(|(x, p)| x ^ p).collect();
            self.enc(&mut b);
            prev.copy_from_slice(&b);
            out.extend_from_slice(&b);
        }
        out
    }

    /// CBC decryption of block-aligned `data` starting from `iv`.
    pub fn cbc_decrypt(&self, iv: &[u8], data: &[u8]) -> Vec<u8> {
        let n = self.block();
        assert_eq!(data.len() % n, 0, "CBC input must be block aligned");
        let mut prev = iv.to_vec();
        let mut out = Vec::with_capacity(data.len());
        for chunk in data.chunks_exact(n) {
            let mut b = chunk.to_vec();
            self.dec(&mut b);
            for (x, p) in b.iter_mut().zip(&prev) {
                *x ^= p;
            }
            prev.copy_from_slice(chunk);
            out.extend_from_slice(&b);
        }
        out
    }

    /// CMAC (NIST SP 800-38B) starting from `iv` instead of zero.
    pub fn cmac(&self, iv: &[u8], data: &[u8]) -> Vec<u8> {
        let n = self.block();
        let rb = if n == 8 { 0x1B } else { 0x87 };
        let dbl = |x: &[u8]| -> Vec<u8> {
            let mut o = vec![0u8; n];
            let mut carry = 0u8;
            for i in (0..n).rev() {
                o[i] = (x[i] << 1) | carry;
                carry = x[i] >> 7;
            }
            if carry != 0 {
                o[n - 1] ^= rb;
            }
            o
        };
        let mut l = vec![0u8; n];
        self.enc(&mut l);
        let k1 = dbl(&l);
        let k2 = dbl(&k1);
        let mut m = data.to_vec();
        let complete = !m.is_empty() && m.len() % n == 0;
        if !complete {
            m.push(0x80);
            while m.len() % n != 0 {
                m.push(0);
            }
        }
        let last = m.len() - n;
        let sub = if complete { &k1 } else { &k2 };
        for (b, k) in m[last..].iter_mut().zip(sub) {
            *b ^= k;
        }
        let enc = self.cbc_encrypt(iv, &m);
        enc[enc.len() - n..].to_vec()
    }
}

pub struct Ev1Session {
    pub(crate) cipher: SessionCipher,
    pub(crate) iv: Vec<u8>,
    pub(crate) key_no: u8,
}

impl std::fmt::Debug for Ev1Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ev1Session")
            .field("key_no", &self.key_no)
            .finish_non_exhaustive()
    }
}

/// AES session key of EV1 authentication.
pub fn session_key(rnd_a: &[u8; 16], rnd_b: &[u8; 16]) -> AesKey {
    let mut k = [0u8; 16];
    k[0..4].copy_from_slice(&rnd_a[0..4]);
    k[4..8].copy_from_slice(&rnd_b[0..4]);
    k[8..12].copy_from_slice(&rnd_a[12..16]);
    k[12..16].copy_from_slice(&rnd_b[12..16]);
    AesKey(k)
}

/// Triple-DES session key of `AuthenticateISO` with 8-byte challenges.
/// For a single-DES key (equal halves) the session key is single DES too:
/// RndA[0..4] ‖ RndB[0..4], used for both halves.
pub fn session_key_tdes(rnd_a: &[u8; 8], rnd_b: &[u8; 8], single_des: bool) -> TdesKey {
    let mut k = [0u8; 16];
    k[0..4].copy_from_slice(&rnd_a[0..4]);
    k[4..8].copy_from_slice(&rnd_b[0..4]);
    if single_des {
        let (a, b) = k.split_at_mut(8);
        b.copy_from_slice(a);
    } else {
        k[8..12].copy_from_slice(&rnd_a[4..8]);
        k[12..16].copy_from_slice(&rnd_b[4..8]);
    }
    TdesKey(k)
}

/// Commands that transmit their MAC in MAC communication mode.
pub(crate) fn transmits_mac(cmd: u8) -> bool {
    // WriteData (+ISO variant), Credit, Debit, LimitedCredit, WriteRecord,
    // UpdateRecord, CommitReaderID, Roll/Init/FinalizeKeySettings (as pm3)
    matches!(
        cmd,
        0x3D | 0x8D | 0x0C | 0xDC | 0x1C | 0x3B | 0xDB | 0xC8 | 0x55 | 0x56 | 0x57
    )
}

impl Ev1Session {
    pub fn new(key: AesKey, key_no: u8) -> Self {
        Self {
            cipher: SessionCipher::Aes(key),
            iv: vec![0; 16],
            key_no,
        }
    }

    pub fn new_tdes(key: TdesKey, key_no: u8) -> Self {
        Self {
            cipher: SessionCipher::Tdes(key),
            iv: vec![0; 8],
            key_no,
        }
    }

    pub fn block(&self) -> usize {
        self.cipher.block()
    }

    /// CMAC over `data`, continuing the chain; returns the full block.
    pub fn cmac(&mut self, data: &[u8]) -> Vec<u8> {
        let m = self.cipher.cmac(&self.iv, data);
        self.iv.copy_from_slice(&m);
        m
    }

    /// CBC-encrypt (block aligned) with the running IV.
    pub fn encrypt(&mut self, data: &[u8]) -> Vec<u8> {
        let c = self.cipher.cbc_encrypt(&self.iv, data);
        let n = self.block();
        self.iv.copy_from_slice(&c[c.len() - n..]);
        c
    }

    /// CBC-decrypt (block aligned) with the running IV.
    pub fn decrypt(&mut self, data: &[u8]) -> Vec<u8> {
        let p = self.cipher.cbc_decrypt(&self.iv, data);
        let n = self.block();
        self.iv.copy_from_slice(&data[data.len() - n..]);
        p
    }
}

/// `data ‖ CRC32(crc_prefix ‖ data)`, zero-padded to `block` bytes.
pub fn with_crc(crc_prefix: &[u8], data: &[u8], block: usize) -> Vec<u8> {
    let mut c = crc_prefix.to_vec();
    c.extend_from_slice(data);
    let mut out = data.to_vec();
    out.extend_from_slice(&crypto::crc32(&c).to_le_bytes());
    while out.len() % block != 0 {
        out.push(0);
    }
    out
}

/// Find the data inside `data ‖ CRC32(data ‖ status) ‖ zeros`.
/// With `expected` the length is known; otherwise the CRC position is searched
/// and an ambiguous result is refused.
pub fn strip_crc(
    plain: &[u8],
    status: u8,
    expected: Option<usize>,
    block: usize,
) -> Option<Vec<u8>> {
    let check = |len: usize| -> bool {
        if len + 4 > plain.len()
            || plain[len + 4..].iter().any(|&b| b != 0)
            || plain.len() - (len + 4) >= block
        {
            return false;
        }
        let mut c = plain[..len].to_vec();
        c.push(status);
        crypto::crc32(&c).to_le_bytes() == plain[len..len + 4]
    };
    match expected {
        Some(n) => check(n).then(|| plain[..n].to_vec()),
        None => {
            let mut hits = (0..=plain.len().saturating_sub(4)).filter(|&n| check(n));
            match (hits.next(), hits.next()) {
                (Some(n), None) => Some(plain[..n].to_vec()),
                _ => None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::h;

    const CMAC_DATA: &str = "6BC1BEE22E409F96E93D7E117393172AAE2D8A571E03AC9C9EB76FAC45AF8E51";

    #[test]
    fn session_key_layout() {
        let a: [u8; 16] = core::array::from_fn(|i| i as u8);
        let b: [u8; 16] = core::array::from_fn(|i| 0x10 + i as u8);
        assert_eq!(
            session_key(&a, &b).0,
            [
                0, 1, 2, 3, 0x10, 0x11, 0x12, 0x13, 12, 13, 14, 15, 0x1C, 0x1D, 0x1E, 0x1F
            ]
        );
        let a8: [u8; 8] = core::array::from_fn(|i| i as u8);
        let b8: [u8; 8] = core::array::from_fn(|i| 0x10 + i as u8);
        assert_eq!(
            session_key_tdes(&a8, &b8, false).0,
            [
                0, 1, 2, 3, 0x10, 0x11, 0x12, 0x13, 4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17
            ]
        );
        assert!(session_key_tdes(&a8, &b8, true).is_single_des());
    }

    #[test]
    fn cmac_2tdea_vectors() {
        // NIST SP 800-38B two-key TDEA examples (as in the proxmark3 self-test).
        let c = SessionCipher::Tdes(TdesKey(
            h("0123456789ABCDEF23456789ABCDEF01").try_into().unwrap(),
        ));
        let m = h(CMAC_DATA);
        let iv = [0u8; 8];
        assert_eq!(c.cmac(&iv, &m[..0]), h("79CE52A7F786A960"));
        assert_eq!(c.cmac(&iv, &m[..16]), h("CC18A0B79AF2413B"));
        assert_eq!(c.cmac(&iv, &m[..20]), h("C06D377ECD101969"));
        assert_eq!(c.cmac(&iv, &m[..32]), h("9CD33580F9B64DFB"));
    }

    #[test]
    fn cmac_des_vectors() {
        // Single DES (key as 2TDEA with equal halves).
        let c = SessionCipher::Tdes(TdesKey::from_slice(&h("0123456789ABCDEF")).unwrap());
        let m = h(CMAC_DATA);
        let iv = [0u8; 8];
        assert_eq!(c.cmac(&iv, &m[..0]), h("86F79C13FD306E67"));
        assert_eq!(c.cmac(&iv, &m[..16]), h("BEA4212292462A85"));
        assert_eq!(c.cmac(&iv, &m[..20]), h("3E2F8310C569275E"));
        assert_eq!(c.cmac(&iv, &m[..32]), h("9D1FC4D4C0259132"));
    }

    #[test]
    fn aes_cmac_unchanged() {
        let k = AesKey(h("2b7e151628aed2a6abf7158809cf4f3c").try_into().unwrap());
        let c = SessionCipher::Aes(k.clone());
        for m in [
            &b""[..],
            &h("6bc1bee22e409f96e93d7e117393172a"),
            &h(CMAC_DATA)[..20],
        ] {
            assert_eq!(c.cmac(&[0; 16], m), crypto::cmac(&k, m).to_vec());
        }
    }

    #[test]
    fn crc_roundtrip() {
        for block in [8usize, 16] {
            for len in [0usize, 1, 11, 12, 13, 27, 40] {
                let data: Vec<u8> = (0..len as u8).map(|x| x.wrapping_mul(37)).collect();
                let mut card = data.clone();
                let mut c = data.clone();
                c.push(0);
                card.extend_from_slice(&crypto::crc32(&c).to_le_bytes());
                while card.len() % block != 0 {
                    card.push(0);
                }
                assert_eq!(strip_crc(&card, 0, Some(len), block).unwrap(), data);
                if let Some(d) = strip_crc(&card, 0, None, block) {
                    assert_eq!(d, data);
                }
                assert_eq!(with_crc(&[], &data, block).len() % block, 0);
            }
        }
    }

    #[test]
    fn iv_chains() {
        let mut s = Ev1Session::new(AesKey([7; 16]), 0);
        let m1 = s.cmac(b"\x45");
        let m2 = s.cmac(b"\x45");
        assert_ne!(m1, m2, "same message, different MAC: the IV moved on");
        let c = s.encrypt(&[0u8; 32]);
        assert_eq!(s.iv, c[16..32]);
    }
}
