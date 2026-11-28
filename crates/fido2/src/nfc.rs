//! CTAP2 over ISO 7816-4 (the NFC transport of the FIDO specification).
//!
//! - `SELECT` the FIDO applet (AID A0000006472F0001).
//! - `NFCCTAP_MSG` (80 10 00 00) carries one CTAP2 command byte + CBOR.
//! - Long commands use ISO 7816 command chaining (CLA bit 0x10).
//! - Long answers come with SW 61xx and are fetched with GET RESPONSE.
//! - SW 9100 means "still working" (CTAP 2.1): poll with NFCCTAP_GETRESPONSE.

use desfire::Transport;

use crate::Error;

pub const FIDO_AID: [u8; 8] = [0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01];

/// Command data bytes per APDU before chaining.
const CHUNK: usize = 240;

/// Anything that can run one CTAP2 command (NFC or USB HID).
pub trait Ctap {
    /// Send command byte + CBOR; return the CBOR payload of a successful answer.
    fn ctap(&mut self, cmd: u8, cbor: &[u8]) -> Result<Vec<u8>, Error>;
}

impl<C: Ctap + ?Sized> Ctap for &mut C {
    fn ctap(&mut self, cmd: u8, cbor: &[u8]) -> Result<Vec<u8>, Error> {
        (**self).ctap(cmd, cbor)
    }
}

pub struct Nfc<T: Transport> {
    t: T,
}

impl<T: Transport> Nfc<T> {
    pub fn new(t: T) -> Self {
        Self { t }
    }

    pub fn into_inner(self) -> T {
        self.t
    }

    pub fn transport(&mut self) -> &mut T {
        &mut self.t
    }

    fn apdu(
        &mut self,
        cla: u8,
        ins: u8,
        p1: u8,
        p2: u8,
        data: &[u8],
    ) -> Result<(u16, Vec<u8>), Error> {
        let mut a = vec![cla, ins, p1, p2];
        if !data.is_empty() {
            a.push(data.len() as u8);
            a.extend_from_slice(data);
        }
        a.push(0x00);
        let mut r = self.t.transceive(&a)?;
        if r.len() < 2 {
            return Err(Error::Protocol("APDU response without status word"));
        }
        let sw2 = r.pop().unwrap();
        let sw1 = r.pop().unwrap();
        Ok((u16::from_be_bytes([sw1, sw2]), r))
    }

    /// Send with command chaining, collect 61xx continuations.
    fn exchange(&mut self, ins: u8, data: &[u8]) -> Result<(u16, Vec<u8>), Error> {
        let chunks: Vec<&[u8]> = if data.is_empty() {
            vec![&[][..]]
        } else {
            data.chunks(CHUNK).collect()
        };
        let n = chunks.len();
        let mut res = (0u16, Vec::new());
        for (i, c) in chunks.into_iter().enumerate() {
            let cla = if i + 1 < n { 0x90 } else { 0x80 };
            res = self.apdu(cla, ins, 0, 0, c)?;
            if i + 1 < n && res.0 != 0x9000 {
                return Err(Error::Sw(res.0));
            }
        }
        let (mut sw, mut out) = res;
        while sw >> 8 == 0x61 {
            let (s, more) = self.apdu(0x00, 0xC0, 0, 0, &[])?;
            out.extend_from_slice(&more);
            sw = s;
        }
        Ok((sw, out))
    }

    /// SELECT the FIDO applet; returns its version string (U2F_V2 / FIDO_2_0).
    pub fn select(&mut self) -> Result<String, Error> {
        let (sw, r) = self.apdu(0x00, 0xA4, 0x04, 0x00, &FIDO_AID)?;
        if sw != 0x9000 {
            return Err(Error::NotFido);
        }
        Ok(String::from_utf8_lossy(&r).into_owned())
    }

    /// One CTAP2 command; returns the CBOR payload after a successful
    /// status byte (may be empty).
    fn nfc_ctap(&mut self, cmd: u8, cbor: &[u8]) -> Result<Vec<u8>, Error> {
        let mut msg = Vec::with_capacity(1 + cbor.len());
        msg.push(cmd);
        msg.extend_from_slice(cbor);
        let (mut sw, mut out) = self.exchange(0x10, &msg)?;
        // 9100: processing (e.g. waiting for user presence) - keep polling.
        let mut polls = 0;
        while sw == 0x9100 {
            polls += 1;
            if polls > 300 {
                return Err(Error::Timeout);
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
            let (s, o) = self.exchange(0x11, &[])?;
            sw = s;
            out = o;
        }
        if sw != 0x9000 {
            return Err(Error::Sw(sw));
        }
        let Some((&status, body)) = out.split_first() else {
            return Err(Error::Protocol("empty CTAP response"));
        };
        if status != 0 {
            return Err(Error::Ctap(status));
        }
        Ok(body.to_vec())
    }
}

impl<T: Transport> Ctap for Nfc<T> {
    fn ctap(&mut self, cmd: u8, cbor: &[u8]) -> Result<Vec<u8>, Error> {
        self.nfc_ctap(cmd, cbor)
    }
}
