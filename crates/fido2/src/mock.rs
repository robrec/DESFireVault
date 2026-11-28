//! A software FIDO2 authenticator (subset) for tests: SELECT, getInfo,
//! clientPIN (retries, key agreement, PIN token), makeCredential and
//! getAssertion with hmac-secret, PIN protocol 1 or 2. It verifies the PIN
//! hash, pinAuth and saltAuth like a real key and counts wrong PINs.

use std::collections::HashMap;

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::cbor::{Value, map, text};
use crate::pin::{PlatformKey, Protocol, SharedSecret, authenticate_with};
use desfire::{Transport, TransportError};

pub struct MockKey {
    pub pin: Option<String>,
    pub retries: u32,
    protocol: Protocol,
    key_agreement: PlatformKey,
    pin_token: Vec<u8>,
    /// credential id -> (CredRandomWithUV, CredRandomWithoutUV)
    creds: HashMap<Vec<u8>, ([u8; 32], [u8; 32])>,
    chained: Vec<u8>,
    /// Count of wrong PINs since the key was "powered up".
    wrong_in_row: u32,
}

const OK: u8 = 0x00;

impl MockKey {
    pub fn new(pin: Option<&str>, protocol: Protocol) -> Self {
        let mut t = vec![0u8; 32];
        getrandom::fill(&mut t).unwrap();
        Self {
            pin: pin.map(str::to_string),
            retries: 8,
            protocol,
            key_agreement: PlatformKey::generate(),
            pin_token: t,
            creds: HashMap::new(),
            chained: Vec::new(),
            wrong_in_row: 0,
        }
    }

    fn info(&self) -> Value {
        map(vec![
            (
                Value::Int(1),
                Value::Array(vec![text("U2F_V2"), text("FIDO_2_0")]),
            ),
            (Value::Int(2), Value::Array(vec![text("hmac-secret")])),
            (Value::Int(3), Value::Bytes(vec![0x42; 16])),
            (
                Value::Int(4),
                map(vec![
                    (text("rk"), Value::Bool(true)),
                    (text("up"), Value::Bool(true)),
                    (text("clientPin"), Value::Bool(self.pin.is_some())),
                ]),
            ),
            (
                Value::Int(6),
                Value::Array(vec![Value::Int(self.protocol.number())]),
            ),
        ])
    }

    fn shared_with(&self, platform_cose: &Value) -> Result<SharedSecret, u8> {
        self.key_agreement
            .shared(platform_cose, self.protocol)
            .map_err(|_| 0x02)
    }

    fn check_pin_auth(&self, cdh: &[u8], v: &Value, auth_key: i64) -> Result<bool, u8> {
        match (
            self.pin.is_some(),
            v.get(auth_key).and_then(Value::as_bytes),
        ) {
            (_, Some(auth)) => {
                let want = authenticate_with(self.protocol, &self.pin_token, cdh);
                if want != auth {
                    return Err(0x33); // PIN_AUTH_INVALID
                }
                Ok(true)
            }
            (true, None) => Ok(false),
            (false, None) => Ok(false),
        }
    }

    fn handle(&mut self, cmd: u8, body: &[u8]) -> Result<Vec<u8>, u8> {
        let v = if body.is_empty() {
            Value::Map(vec![])
        } else {
            Value::decode(body).map_err(|_| 0x12)?
        };
        match cmd {
            0x04 => Ok(self.info().encode()),
            0x06 => {
                let sub = v.get(2).and_then(Value::as_int).ok_or(0x14)?;
                match sub {
                    0x01 => Ok(
                        map(vec![(Value::Int(3), Value::Int(i64::from(self.retries)))]).encode(),
                    ),
                    0x02 => Ok(map(vec![(Value::Int(1), self.key_agreement.cose())]).encode()),
                    0x05 => {
                        let pin = self.pin.clone().ok_or(0x35)?;
                        if self.retries == 0 {
                            return Err(0x32);
                        }
                        if self.wrong_in_row >= 3 {
                            return Err(0x34);
                        }
                        let shared = self.shared_with(v.get(3).ok_or(0x14)?)?;
                        let enc = v.get(6).and_then(Value::as_bytes).ok_or(0x14)?;
                        let got = shared.decrypt(enc).map_err(|_| 0x02)?;
                        let want = &Sha256::digest(pin.as_bytes())[..16];
                        if got.as_slice() != want {
                            self.retries -= 1;
                            self.wrong_in_row += 1;
                            self.key_agreement = PlatformKey::generate();
                            return Err(if self.retries == 0 { 0x32 } else { 0x31 });
                        }
                        self.retries = 8;
                        self.wrong_in_row = 0;
                        let tok = shared.encrypt(&self.pin_token);
                        Ok(map(vec![(Value::Int(2), Value::Bytes(tok))]).encode())
                    }
                    _ => Err(0x02),
                }
            }
            0x01 => {
                let cdh = v.get(1).and_then(Value::as_bytes).ok_or(0x14)?.to_vec();
                let uv = self.check_pin_auth(&cdh, &v, 8)?;
                if self.pin.is_some() && !uv {
                    return Err(0x36); // PIN_REQUIRED (CTAP 2.0 behaviour)
                }
                let rp = v
                    .get(2)
                    .and_then(|r| r.get_text("id"))
                    .and_then(Value::as_text)
                    .ok_or(0x14)?;
                let mut id = vec![0u8; 64];
                getrandom::fill(&mut id).unwrap();
                let mut a = [0u8; 32];
                let mut b = [0u8; 32];
                getrandom::fill(&mut a).unwrap();
                getrandom::fill(&mut b).unwrap();
                self.creds.insert(id.clone(), (a, b));
                let mut ad = Sha256::digest(rp.as_bytes()).to_vec();
                ad.push(0x41 | 0x80 | if uv { 0x04 } else { 0 }); // UP, AT, ED
                ad.extend_from_slice(&[0, 0, 0, 1]);
                ad.extend_from_slice(&[0x42; 16]);
                ad.extend_from_slice(&(id.len() as u16).to_be_bytes());
                ad.extend_from_slice(&id);
                ad.extend_from_slice(&self.key_agreement.cose().encode()); // any COSE key will do
                ad.extend_from_slice(&map(vec![(text("hmac-secret"), Value::Bool(true))]).encode());
                Ok(map(vec![
                    (Value::Int(1), text("none")),
                    (Value::Int(2), Value::Bytes(ad)),
                    (Value::Int(3), map(vec![])),
                ])
                .encode())
            }
            0x02 => {
                let rp = v.get(1).and_then(Value::as_text).ok_or(0x14)?.to_string();
                let cdh = v.get(2).and_then(Value::as_bytes).ok_or(0x14)?.to_vec();
                let uv = self.check_pin_auth(&cdh, &v, 6)?;
                let id = v
                    .get(3)
                    .and_then(Value::as_array)
                    .and_then(|a| {
                        a.iter().find_map(|c| {
                            c.get_text("id")
                                .and_then(Value::as_bytes)
                                .map(<[u8]>::to_vec)
                        })
                    })
                    .ok_or(0x14)?;
                let (with_uv, without_uv) = *self.creds.get(&id).ok_or(0x2E)?;
                let ext = v
                    .get(4)
                    .and_then(|e| e.get_text("hmac-secret"))
                    .ok_or(0x14)?;
                let shared = self.shared_with(ext.get(1).ok_or(0x14)?)?;
                let salt_enc = ext.get(2).and_then(Value::as_bytes).ok_or(0x14)?;
                let salt_auth = ext.get(3).and_then(Value::as_bytes).ok_or(0x14)?;
                if shared.authenticate(salt_enc) != salt_auth {
                    return Err(0x02);
                }
                let salt = shared.decrypt(salt_enc).map_err(|_| 0x02)?;
                let cred_random = if uv { with_uv } else { without_uv };
                let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&cred_random).unwrap();
                m.update(&salt);
                let out = shared.encrypt(&m.finalize().into_bytes());
                let mut ad = Sha256::digest(rp.as_bytes()).to_vec();
                ad.push(0x01 | 0x80 | if uv { 0x04 } else { 0 });
                ad.extend_from_slice(&[0, 0, 0, 2]);
                ad.extend_from_slice(&map(vec![(text("hmac-secret"), Value::Bytes(out))]).encode());
                Ok(map(vec![
                    (Value::Int(2), Value::Bytes(ad)),
                    (Value::Int(3), Value::Bytes(vec![0; 70])),
                ])
                .encode())
            }
            _ => Err(0x01),
        }
    }
}

impl Transport for MockKey {
    fn transceive(&mut self, apdu: &[u8]) -> Result<Vec<u8>, TransportError> {
        let (cla, ins) = (apdu[0], apdu[1]);
        let data: &[u8] = if apdu.len() > 5 {
            &apdu[5..5 + usize::from(apdu[4])]
        } else {
            &[]
        };
        if ins == 0xA4 {
            return Ok(if data == crate::nfc::FIDO_AID {
                b"FIDO_2_0\x90\x00".to_vec()
            } else {
                vec![0x6A, 0x82]
            });
        }
        if ins != 0x10 {
            return Ok(vec![0x6D, 0x00]);
        }
        self.chained.extend_from_slice(data);
        if cla & 0x10 != 0 {
            return Ok(vec![0x90, 0x00]);
        }
        let msg = std::mem::take(&mut self.chained);
        let mut out = match self.handle(msg[0], &msg[1..]) {
            Ok(body) => [vec![OK], body].concat(),
            Err(code) => vec![code],
        };
        out.extend_from_slice(&[0x90, 0x00]);
        Ok(out)
    }

    fn max_apdu_len(&self) -> usize {
        250
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Client, Error};

    #[test]
    fn hmac_secret_without_pin() {
        for proto in [Protocol::V1, Protocol::V2] {
            let mut key = MockKey::new(None, proto);
            let mut c = Client::connect(&mut key).unwrap();
            assert!(c.info().supports_hmac_secret());
            let id = c.make_credential(None, "test").unwrap();
            let s1 = c.hmac_secret(&id, &[1; 32], None).unwrap();
            let s1b = c.hmac_secret(&id, &[1; 32], None).unwrap();
            let s2 = c.hmac_secret(&id, &[2; 32], None).unwrap();
            assert_eq!(*s1, *s1b, "same salt, same secret");
            assert_ne!(*s1, *s2, "different salt, different secret");
            assert!(matches!(
                c.hmac_secret(&[9; 64], &[1; 32], None),
                Err(Error::NoCredential)
            ));
        }
    }

    #[test]
    fn pin_flow_and_safety() {
        for proto in [Protocol::V1, Protocol::V2] {
            let mut key = MockKey::new(Some("123456"), proto);
            {
                let mut c = Client::connect(&mut key).unwrap();
                assert!(c.info().make_credential_needs_pin());
                assert!(matches!(
                    c.make_credential(None, "t"),
                    Err(Error::PinRequired)
                ));
                // Wrong PIN: one try is used, the error says how many are left.
                assert!(matches!(c.pin_token("000000"), Err(Error::WrongPin(7))));
                let t = c.pin_token("123456").unwrap();
                let id = c.make_credential(Some(&t), "t").unwrap();
                let with_uv = c.hmac_secret(&id, &[5; 32], Some(&t)).unwrap();
                let without = c.hmac_secret(&id, &[5; 32], None).unwrap();
                assert_ne!(*with_uv, *without, "UV and non-UV secrets differ");
                assert_eq!(*with_uv, *c.hmac_secret(&id, &[5; 32], Some(&t)).unwrap());
            }
            // The guard refuses when few tries are left.
            key.retries = 4;
            let mut c = Client::connect(&mut key).unwrap();
            assert!(matches!(
                c.pin_token("123456"),
                Err(Error::TooFewRetries(4))
            ));
            assert!(c.pin_token("12").is_err());
        }
    }
}
