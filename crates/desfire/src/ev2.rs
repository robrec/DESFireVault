//! EV2 secure messaging (AES-128), as used after `AuthenticateEV2First`.
//!
//! Reference: NXP AN12343 "MIFARE DESFire EV2/EV3 features and hints" and the
//! MF3D(H)x3 data sheet.
//!
//! After authentication both sides share:
//! - `KSesAuthENC` / `KSesAuthMAC`: session keys derived from the static key
//!   and the two random challenges,
//! - `TI`: 4-byte transaction identifier chosen by the card,
//! - `CmdCtr`: 16-bit command counter, starts at 0, +1 per command/response.
//!
//! Every command carries `MACt(KSesAuthMAC, Cmd || CmdCtr || TI || CmdHeader || Data)`;
//! every response `MACt(KSesAuthMAC, RC || CmdCtr+1 || TI || RespData)`.
//! In "full" mode the data part is AES-CBC encrypted with an IV that is itself
//! derived from TI and CmdCtr, so no two messages share an IV.

use crate::crypto::{self, AesKey};

/// How a command's payload is protected while a session is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommMode {
    /// No protection on the payload (the command counter still advances).
    Plain,
    /// Payload in clear, 8-byte MAC appended (integrity only).
    Mac,
    /// Payload encrypted and MACed (confidentiality + integrity).
    Full,
}

/// State of an authenticated EV2 session. Keys are wiped on drop.
pub struct Session {
    pub(crate) enc: AesKey,
    pub(crate) mac: AesKey,
    pub(crate) ti: [u8; 4],
    pub(crate) ctr: u16,
    /// Key number the session was authenticated with.
    pub(crate) key_no: u8,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("key_no", &self.key_no)
            .field("ctr", &self.ctr)
            .finish_non_exhaustive()
    }
}

/// Session vector SV1/SV2 (32 bytes) as defined for AuthenticateEV2First.
fn session_vector(label: [u8; 2], rnd_a: &[u8; 16], rnd_b: &[u8; 16]) -> [u8; 32] {
    let mut sv = [0u8; 32];
    sv[0..2].copy_from_slice(&label);
    sv[2..6].copy_from_slice(&[0x00, 0x01, 0x00, 0x80]);
    sv[6..8].copy_from_slice(&rnd_a[0..2]);
    for i in 0..6 {
        sv[8 + i] = rnd_a[2 + i] ^ rnd_b[i];
    }
    sv[14..24].copy_from_slice(&rnd_b[6..16]);
    sv[24..32].copy_from_slice(&rnd_a[8..16]);
    sv
}

/// Derive `(KSesAuthENC, KSesAuthMAC)`.
pub fn session_keys(key: &AesKey, rnd_a: &[u8; 16], rnd_b: &[u8; 16]) -> (AesKey, AesKey) {
    let enc = crypto::cmac(key, &session_vector([0xA5, 0x5A], rnd_a, rnd_b));
    let mac = crypto::cmac(key, &session_vector([0x5A, 0xA5], rnd_a, rnd_b));
    (AesKey(enc), AesKey(mac))
}

/// Rotate left by one byte (RndA' / RndB').
pub fn rotl1(x: &[u8; 16]) -> [u8; 16] {
    let mut r = [0u8; 16];
    r[..15].copy_from_slice(&x[1..]);
    r[15] = x[0];
    r
}

impl Session {
    pub fn new(enc: AesKey, mac: AesKey, ti: [u8; 4], key_no: u8) -> Self {
        Self {
            enc,
            mac,
            ti,
            ctr: 0,
            key_no,
        }
    }

    /// IV for encrypting a command (`A5 5A`) or decrypting a response (`5A A5`):
    /// `E(KSesAuthENC, label || TI || CmdCtr || 0^8)`.
    pub fn iv(&self, for_command: bool) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0..2].copy_from_slice(if for_command {
            &[0xA5, 0x5A]
        } else {
            &[0x5A, 0xA5]
        });
        b[2..6].copy_from_slice(&self.ti);
        b[6..8].copy_from_slice(&self.ctr.to_le_bytes());
        crypto::encrypt_block(&self.enc, &b)
    }

    /// `MACt(KSesAuthMAC, code || CmdCtr || TI || payload)`.
    /// For commands `code` is the command byte, for responses the return code.
    pub fn mac(&self, code: u8, payload: &[u8]) -> [u8; 8] {
        let mut m = Vec::with_capacity(7 + payload.len());
        m.push(code);
        m.extend_from_slice(&self.ctr.to_le_bytes());
        m.extend_from_slice(&self.ti);
        m.extend_from_slice(payload);
        crypto::cmac_t(&self.mac, &m)
    }

    /// Pad and encrypt command data (full mode).
    pub fn encrypt_command_data(&self, data: &[u8]) -> Vec<u8> {
        let padded = zeroize::Zeroizing::new(crypto::pad(data));
        crypto::cbc_encrypt(&self.enc, &self.iv(true), &padded)
    }

    /// Decrypt and unpad response data (full mode). Call after the counter
    /// has been advanced for the response.
    pub fn decrypt_response_data(&self, enc: &[u8]) -> Option<Vec<u8>> {
        if enc.len() % crypto::BLOCK != 0 {
            return None;
        }
        let plain = zeroize::Zeroizing::new(crypto::cbc_decrypt(&self.enc, &self.iv(false), enc));
        crypto::unpad(&plain).map(<[u8]>::to_vec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::h;

    fn k(s: &str) -> AesKey {
        AesKey(h(s).try_into().unwrap())
    }
    fn b16(s: &str) -> [u8; 16] {
        h(s).try_into().unwrap()
    }

    #[test]
    fn session_keys_an12343() {
        // AN12343 p. 33-34
        let (enc, mac) = session_keys(
            &k("00000000000000000000000000000000"),
            &b16("B04D0787C93EE0CC8CACC8E86F16C6FE"),
            &b16("FA659AD0DCA738DD65DC7DC38612AD81"),
        );
        assert_eq!(enc.0.to_vec(), h("63DC07286289A7A6C0334CA31C314A04"));
        assert_eq!(mac.0.to_vec(), h("774F26743ECE6AF5033B6AE8522946F6"));
    }

    #[test]
    fn session_keys_nonzero_key() {
        // Second vector from the proxmark3 self-test (cross-checked there).
        let (enc, mac) = session_keys(
            &k("00112233445566778899AABBCCDDEEFF"),
            &b16("0123456789ABCDEF0123456789ABCDEF"),
            &b16("FEDCBA9876543210FEDCBA9876543210"),
        );
        assert_eq!(enc.0.to_vec(), h("195428119C8528D59580A73C7C96C6A3"));
        assert_eq!(mac.0.to_vec(), h("0AF00F6E39F904C4A6388C812D53DC94"));
    }

    #[test]
    fn command_iv() {
        let z = k("00000000000000000000000000000000");
        let mut s = Session::new(
            k("66A8CB93269DC9BC2885B7A91B9C697B"),
            z.clone(),
            [0xED, 0x56, 0xF6, 0xE6],
            0,
        );
        assert_eq!(s.iv(true).to_vec(), h("DA0F644A4986275957CF1EC3AF4CCE53"));

        s.enc = k("445A8626B33384593212 32FADF6ADE2B");
        s.ti = [0x11, 0x22, 0x33, 0x44];
        s.ctr = 5;
        assert_eq!(s.iv(true).to_vec(), h("177494FCC4F1DAB2AFBE8FAE2057A9D2"));
    }

    #[test]
    fn mac_sequence_an12343() {
        // AN12343 p. 54: WriteData then ReadData in MAC mode.
        let z = k("00000000000000000000000000000000");
        let mut s = Session::new(
            z,
            k("9366FA195EB566F5BD2BAD4020B83002"),
            [0xE2, 0xD3, 0xAF, 0x69],
            0,
        );

        // WriteData command, CmdCtr = 0
        let mut wr = h("00 000000 190000");
        wr.extend(std::iter::repeat_n(0x22, 25));
        assert_eq!(s.mac(0x8D, &wr).to_vec(), h("68F2C28C575A1628"));

        // its response, CmdCtr = 1
        s.ctr += 1;
        assert_eq!(s.mac(0x00, &[]).to_vec(), h("0820F68898C2A7F1"));

        // ReadData command, CmdCtr = 1
        assert_eq!(
            s.mac(0xAD, &h("00 000000 300000")).to_vec(),
            h("0D9BE191D5960834")
        );

        // its response, CmdCtr = 2
        s.ctr += 1;
        let mut rd = vec![0x22; 25];
        rd.extend(std::iter::repeat_n(0x00, 23));
        assert_eq!(s.mac(0x00, &rd).to_vec(), h("A49A44222D926666"));
    }

    #[test]
    fn full_mode_roundtrip() {
        let s = Session::new(
            k("000102030405060708090A0B0C0D0E0F"),
            k("0F0E0D0C0B0A09080706050403020100"),
            [1, 2, 3, 4],
            0,
        );
        for len in [0usize, 1, 15, 16, 17, 31, 32, 100] {
            let data: Vec<u8> = (0..len as u8).collect();
            let enc = s.encrypt_command_data(&data);
            assert_eq!(enc.len() % 16, 0);
            // Decrypting with the command IV must give back the data.
            let plain = crypto::cbc_decrypt(&s.enc, &s.iv(true), &enc);
            assert_eq!(crypto::unpad(&plain).unwrap(), &data[..]);
        }
    }

    #[test]
    fn rotation() {
        let x = b16("000102030405060708090A0B0C0D0E0F");
        assert_eq!(rotl1(&x).to_vec(), h("0102030405060708090A0B0C0D0E0F00"));
    }
}
