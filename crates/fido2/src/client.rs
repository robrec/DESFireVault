//! CTAP2 operations DESFireVault needs.
//!
//! - [`Client::make_credential`]: create a **non-discoverable** credential
//!   (`rk: false`) with the hmac-secret extension. Nothing is stored on the
//!   security key; the returned credential ID is kept in the vault header.
//! - [`Client::hmac_secret`]: `getAssertion` with hmac-secret: the key
//!   computes HMAC(credential secret, salt) and returns it encrypted to us.
//!
//! PIN safety: every PIN use first reads the retry counter and refuses below
//! [`MIN_RETRIES`]; a PIN is tried at most once per call. A wrong PIN costs
//! one of the key's tries (8 in total on a YubiKey, then it is blocked and
//! only a full FIDO reset helps).

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::cbor::{Value, map, text};
use crate::nfc::{Ctap, Nfc};
use crate::pin::{self, PlatformKey, Protocol};
use crate::{Error, ctap_err};
use desfire::Transport;

pub const CMD_MAKE_CREDENTIAL: u8 = 0x01;
pub const CMD_GET_ASSERTION: u8 = 0x02;
pub const CMD_GET_INFO: u8 = 0x04;
pub const CMD_CLIENT_PIN: u8 = 0x06;

/// Refuse to send a PIN when fewer tries than this are left.
pub const MIN_RETRIES: u32 = 5;

/// Relying party ID DESFireVault registers its credentials under.
pub const RP_ID: &str = "desfirevault";

/// What `authenticatorGetInfo` told us.
#[derive(Debug, Clone)]
pub struct Info {
    pub versions: Vec<String>,
    pub extensions: Vec<String>,
    pub aaguid: Vec<u8>,
    pub client_pin_set: Option<bool>,
    pub make_cred_uv_not_required: bool,
    pub pin_protocols: Vec<i64>,
    pub max_credential_id_len: Option<i64>,
}

impl Info {
    pub fn supports_hmac_secret(&self) -> bool {
        self.extensions.iter().any(|e| e == "hmac-secret")
    }

    /// Whether registering a credential needs the PIN on this key.
    pub fn make_credential_needs_pin(&self) -> bool {
        self.client_pin_set == Some(true) && !self.make_cred_uv_not_required
    }
}

/// A PIN token, valid until the key is power-cycled (removed from the field).
pub struct PinToken {
    protocol: Protocol,
    token: Zeroizing<Vec<u8>>,
}

pub struct Client<C: Ctap> {
    nfc: C,
    info: Info,
    protocol: Protocol,
}

impl<T: Transport> Client<Nfc<T>> {
    /// NFC / ISO 7816: select the FIDO applet, read the capabilities.
    pub fn connect(t: T) -> Result<Self, Error> {
        let mut nfc = Nfc::new(t);
        nfc.select()?;
        Self::new(nfc)
    }

    pub fn into_inner(self) -> T {
        self.nfc.into_inner()
    }
}

impl Client<crate::hid::Hid> {
    /// USB: the first FIDO security key plugged in.
    pub fn usb() -> Result<Self, Error> {
        Self::new(crate::hid::Hid::open_first()?)
    }

    /// Called once per operation when the key waits for a touch.
    pub fn on_touch_needed(&mut self, f: impl FnMut() + 'static) {
        self.nfc.on_touch_needed = Some(Box::new(f));
    }
}

impl<C: Ctap> Client<C> {
    /// Read the authenticator's capabilities over an open CTAP channel.
    pub fn new(mut nfc: C) -> Result<Self, Error> {
        let raw = nfc.ctap(CMD_GET_INFO, &[])?;
        let v = Value::decode(&raw)?;
        let strings = |k| -> Vec<String> {
            v.get(k)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_text().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        };
        let opts = v.get(4);
        let opt = |name: &str| opts.and_then(|o| o.get_text(name)).and_then(Value::as_bool);
        let info = Info {
            versions: strings(1),
            extensions: strings(2),
            aaguid: v
                .get(3)
                .and_then(Value::as_bytes)
                .unwrap_or_default()
                .to_vec(),
            client_pin_set: opt("clientPin"),
            make_cred_uv_not_required: opt("makeCredUvNotRqd").unwrap_or(false),
            pin_protocols: v
                .get(6)
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_int).collect())
                .unwrap_or_else(|| vec![1]),
            max_credential_id_len: v.get(8).and_then(Value::as_int),
        };
        let protocol = if info.pin_protocols.contains(&2) {
            Protocol::V2
        } else {
            Protocol::V1
        };
        Ok(Self {
            nfc,
            info,
            protocol,
        })
    }

    pub fn info(&self) -> &Info {
        &self.info
    }

    fn client_pin(&mut self, sub: i64, extra: Vec<(Value, Value)>) -> Result<Value, Error> {
        let mut m = vec![
            (Value::Int(1), Value::Int(self.protocol.number())),
            (Value::Int(2), Value::Int(sub)),
        ];
        m.extend(extra);
        let raw = self.nfc.ctap(CMD_CLIENT_PIN, &map(m).encode())?;
        if raw.is_empty() {
            return Ok(Value::Map(vec![]));
        }
        Ok(Value::decode(&raw)?)
    }

    /// Remaining PIN tries.
    pub fn pin_retries(&mut self) -> Result<u32, Error> {
        let r = self.client_pin(0x01, vec![])?;
        r.get(3)
            .and_then(Value::as_int)
            .map(|n| n as u32)
            .ok_or(Error::Protocol("getPinRetries without count"))
    }

    fn key_agreement(&mut self) -> Result<(PlatformKey, pin::SharedSecret), Error> {
        let r = self.client_pin(0x02, vec![])?;
        let peer = r
            .get(1)
            .ok_or(Error::Protocol("getKeyAgreement without key"))?;
        let ours = PlatformKey::generate();
        let shared = ours.shared(peer, self.protocol)?;
        Ok((ours, shared))
    }

    /// Exchange the PIN for a PIN token. Checks the retry counter first and
    /// tries exactly once.
    pub fn pin_token(&mut self, pin: &str) -> Result<PinToken, Error> {
        if self.info.client_pin_set != Some(true) {
            return Err(Error::PinNotSet);
        }
        let n = pin.chars().count();
        if !(4..=63).contains(&n) || pin.len() > 63 {
            return Err(Error::Invalid("a FIDO2 PIN has 4 to 63 characters"));
        }
        let retries = self.pin_retries()?;
        if retries < MIN_RETRIES {
            return Err(Error::TooFewRetries(retries));
        }
        let (ours, shared) = self.key_agreement()?;
        let hash = pin::pin_hash(pin);
        let r = self.client_pin(
            0x05,
            vec![
                (Value::Int(3), ours.cose()),
                (Value::Int(6), Value::Bytes(shared.encrypt(&*hash))),
            ],
        );
        let r = match r {
            Err(Error::Ctap(0x31)) => {
                let left = self.pin_retries().unwrap_or(0);
                return Err(Error::WrongPin(left));
            }
            other => other?,
        };
        let enc = r
            .get(2)
            .and_then(Value::as_bytes)
            .ok_or(Error::Protocol("no PIN token"))?;
        let token = shared.decrypt(enc)?;
        Ok(PinToken {
            protocol: self.protocol,
            token: Zeroizing::new(token.to_vec()),
        })
    }

    fn pin_auth(token: &PinToken, client_data_hash: &[u8]) -> Vec<(Value, Value)> {
        vec![
            (
                Value::Int(8),
                Value::Bytes(pin::authenticate_with(
                    token.protocol,
                    &token.token,
                    client_data_hash,
                )),
            ),
            (Value::Int(9), Value::Int(token.protocol.number())),
        ]
    }

    /// Register a non-discoverable credential with hmac-secret. Returns its
    /// credential ID. Needs `pin` if [`Info::make_credential_needs_pin`].
    pub fn make_credential(
        &mut self,
        token: Option<&PinToken>,
        user_name: &str,
    ) -> Result<Vec<u8>, Error> {
        if !self.info.supports_hmac_secret() {
            return Err(Error::NoHmacSecret);
        }
        if self.info.make_credential_needs_pin() && token.is_none() {
            return Err(Error::PinRequired);
        }
        let mut cdh = [0u8; 32];
        getrandom::fill(&mut cdh).expect("OS RNG");
        let mut user_id = [0u8; 16];
        getrandom::fill(&mut user_id).expect("OS RNG");
        let mut m = vec![
            (Value::Int(1), Value::Bytes(cdh.to_vec())),
            (
                Value::Int(2),
                map(vec![
                    (text("id"), text(RP_ID)),
                    (text("name"), text("DESFireVault")),
                ]),
            ),
            (
                Value::Int(3),
                map(vec![
                    (text("id"), Value::Bytes(user_id.to_vec())),
                    (text("name"), text(user_name)),
                    (text("displayName"), text(user_name)),
                ]),
            ),
            (
                Value::Int(4),
                Value::Array(vec![map(vec![
                    (text("alg"), Value::Int(-7)),
                    (text("type"), text("public-key")),
                ])]),
            ),
            (
                Value::Int(6),
                map(vec![(text("hmac-secret"), Value::Bool(true))]),
            ),
            (Value::Int(7), map(vec![(text("rk"), Value::Bool(false))])),
        ];
        if let Some(t) = token {
            m.extend(Self::pin_auth(t, &cdh));
        }
        let raw = self
            .nfc
            .ctap(CMD_MAKE_CREDENTIAL, &map(m).encode())
            .map_err(ctap_err)?;
        let v = Value::decode(&raw)?;
        let auth_data = v
            .get(2)
            .and_then(Value::as_bytes)
            .ok_or(Error::Protocol("no authData"))?;
        let ad = parse_auth_data(auth_data)?;
        if ad.rp_id_hash != Sha256::digest(RP_ID.as_bytes()).as_slice() {
            return Err(Error::Protocol("authData for another relying party"));
        }
        if ad
            .extensions
            .as_ref()
            .and_then(|e| e.get_text("hmac-secret"))
            .and_then(Value::as_bool)
            != Some(true)
        {
            return Err(Error::NoHmacSecret);
        }
        ad.credential_id
            .ok_or(Error::Protocol("no attested credential data"))
    }

    /// The 32-byte hmac-secret for `salt` from credential `credential_id`.
    /// With a PIN token the key computes its "with UV" secret, otherwise the
    /// "without UV" one; they differ, so always use the same mode per slot.
    pub fn hmac_secret(
        &mut self,
        credential_id: &[u8],
        salt: &[u8; 32],
        token: Option<&PinToken>,
    ) -> Result<Zeroizing<[u8; 32]>, Error> {
        let (ours, shared) = self.key_agreement()?;
        let salt_enc = shared.encrypt(salt);
        let salt_auth = shared.authenticate(&salt_enc);
        let mut ext = vec![
            (Value::Int(1), ours.cose()),
            (Value::Int(2), Value::Bytes(salt_enc)),
            (Value::Int(3), Value::Bytes(salt_auth)),
        ];
        if self.protocol == Protocol::V2 {
            ext.push((Value::Int(4), Value::Int(2)));
        }
        let mut cdh = [0u8; 32];
        getrandom::fill(&mut cdh).expect("OS RNG");
        let mut m = vec![
            (Value::Int(1), text(RP_ID)),
            (Value::Int(2), Value::Bytes(cdh.to_vec())),
            (
                Value::Int(3),
                Value::Array(vec![map(vec![
                    (text("id"), Value::Bytes(credential_id.to_vec())),
                    (text("type"), text("public-key")),
                ])]),
            ),
            (Value::Int(4), map(vec![(text("hmac-secret"), map(ext))])),
            (Value::Int(5), map(vec![(text("up"), Value::Bool(true))])),
        ];
        if let Some(t) = token {
            m.extend(Self::pin_auth(t, &cdh).into_iter().map(|(k, v)| match k {
                Value::Int(8) => (Value::Int(6), v),
                Value::Int(9) => (Value::Int(7), v),
                k => (k, v),
            }));
        }
        let raw = self
            .nfc
            .ctap(CMD_GET_ASSERTION, &map(m).encode())
            .map_err(ctap_err)?;
        let v = Value::decode(&raw)?;
        let auth_data = v
            .get(2)
            .and_then(Value::as_bytes)
            .ok_or(Error::Protocol("no authData"))?;
        let ad = parse_auth_data(auth_data)?;
        let out = ad
            .extensions
            .as_ref()
            .and_then(|e| e.get_text("hmac-secret"))
            .and_then(Value::as_bytes)
            .ok_or(Error::NoHmacSecret)?;
        let plain = shared.decrypt(out)?;
        if plain.len() != 32 {
            return Err(Error::Protocol("hmac-secret output has wrong length"));
        }
        let mut s = Zeroizing::new([0u8; 32]);
        s.copy_from_slice(&plain);
        Ok(s)
    }
}

pub(crate) struct AuthData {
    pub rp_id_hash: Vec<u8>,
    pub credential_id: Option<Vec<u8>>,
    pub extensions: Option<Value>,
}

/// rpIdHash(32) flags(1) signCount(4) [attestedCredData] [extensions]
pub(crate) fn parse_auth_data(b: &[u8]) -> Result<AuthData, Error> {
    if b.len() < 37 {
        return Err(Error::Protocol("authData too short"));
    }
    let flags = b[32];
    let mut rest = &b[37..];
    let mut credential_id = None;
    if flags & 0x40 != 0 {
        if rest.len() < 18 {
            return Err(Error::Protocol("attested credential data too short"));
        }
        let n = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
        if rest.len() < 18 + n {
            return Err(Error::Protocol("credential ID truncated"));
        }
        credential_id = Some(rest[18..18 + n].to_vec());
        let (_pubkey, after) = Value::decode_prefix(&rest[18 + n..])?;
        rest = after;
    }
    let extensions = if flags & 0x80 != 0 {
        let (e, after) = Value::decode_prefix(rest)?;
        rest = after;
        Some(e)
    } else {
        None
    };
    if !rest.is_empty() {
        return Err(Error::Protocol("trailing bytes in authData"));
    }
    Ok(AuthData {
        rp_id_hash: b[..32].to_vec(),
        credential_id,
        extensions,
    })
}
