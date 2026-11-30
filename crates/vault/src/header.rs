//! Vault header (card file 00, readable without authentication).
//!
//! ```text
//! version 1:  magic "DFV1" | len u16 | 1 | vault_id [16] | n_slots u8 | slot*
//!   slot: kind u8 | len u16 | public parameters | nonce [24] | wrapped DEK [48]
//! version 2:  magic "DFV1" | len u16 | 2 | vault_id [16] | threshold u8 | n_slots u8 | slot*
//!   slot: kind u8 | len u16 | x u8 | public parameters | nonce [24] | wrapped share [48]
//! ```
//!
//! Version 1: every slot opens the vault on its own (threshold 1).
//! Version 2 with threshold 2: each slot holds one share of a 2-of-n
//! sharing of the DEK (see [`crate::share`]); any two methods open it.
//!
//! Each slot wraps the same 32-byte DEK with XChaCha20-Poly1305 under a
//! key-encryption key (KEK) derived from that slot's factor(s). The AAD binds
//! the wrapped key to the vault id and to the slot's public parameters, so
//! neither can be swapped or weakened without the unwrap failing.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::Error;
use crate::kdf::{self, Argon2Params};
use crate::recovery::RecoveryKey;
use crate::secmem::{Locked, getrandom_fill};
use crate::share::Secret;

pub const MAGIC: &[u8; 4] = b"DFV1";
pub const VERSION: u8 = 1;
/// Header version of vaults that need two methods.
pub const VERSION_SHARED: u8 = 2;
/// magic + len
pub const PREFIX_LEN: usize = 6;
const WRAPPED_LEN: usize = 32 + 16;

const KIND_PASSWORD: u8 = 1;
const KIND_RECOVERY: u8 = 2;
const KIND_FIDO2: u8 = 3;
const KIND_FIDO2_REGISTERED: u8 = 4;
/// Every slot ends with nonce [24] | wrapped [48]; an unknown kind keeps
/// whatever comes before as its public parameters.
const SLOT_TAIL: usize = 24 + WRAPPED_LEN;

/// Public parameters of a key slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotKind {
    Password {
        salt: [u8; 16],
        params: Argon2Params,
    },
    Recovery {
        salt: [u8; 16],
    },
    /// FIDO2 hmac-secret. If `password` is set, the slot needs both factors.
    Fido2 {
        credential_id: Vec<u8>,
        hmac_salt: [u8; 32],
        pin_required: bool,
        password: Option<([u8; 16], Argon2Params)>,
    },
    /// A FIDO2 key registered in advance (issue #30): added without the key
    /// being there, through the public key derived from its hmac-secret for
    /// `hmac_salt` (see [`crate::registered`]). `ephemeral` is this slot's
    /// own key-agreement key; `recipient` the registered public key.
    Fido2Registered {
        credential_id: Vec<u8>,
        hmac_salt: [u8; 32],
        pin_required: bool,
        recipient: [u8; 33],
        ephemeral: [u8; 33],
    },
    /// A kind this version does not know (made by a newer DESFireVault):
    /// kept unchanged, cannot be used here.
    Unknown {
        code: u8,
        public: Vec<u8>,
    },
}

impl SlotKind {
    fn code(&self) -> u8 {
        match self {
            SlotKind::Password { .. } => KIND_PASSWORD,
            SlotKind::Recovery { .. } => KIND_RECOVERY,
            SlotKind::Fido2 { .. } => KIND_FIDO2,
            SlotKind::Fido2Registered { .. } => KIND_FIDO2_REGISTERED,
            SlotKind::Unknown { code, .. } => *code,
        }
    }

    /// Human-readable name.
    pub fn label(&self) -> &'static str {
        match self {
            SlotKind::Password { .. } => "password",
            SlotKind::Recovery { .. } => "recovery key",
            SlotKind::Fido2 { password: None, .. } => "FIDO2 security key",
            SlotKind::Fido2 {
                password: Some(_), ..
            } => "FIDO2 security key + password",
            SlotKind::Fido2Registered { .. } => "FIDO2 security key (registered in advance)",
            SlotKind::Unknown { .. } => "unknown unlock method (from a newer DESFireVault)",
        }
    }

    /// FIDO2 parameters of a security-key slot of either kind:
    /// `(credential_id, hmac_salt, pin_required, needs_password)`.
    pub fn fido2(&self) -> Option<(&[u8], &[u8; 32], bool, bool)> {
        match self {
            SlotKind::Fido2 {
                credential_id,
                hmac_salt,
                pin_required,
                password,
            } => Some((credential_id, hmac_salt, *pin_required, password.is_some())),
            SlotKind::Fido2Registered {
                credential_id,
                hmac_salt,
                pin_required,
                ..
            } => Some((credential_id, hmac_salt, *pin_required, false)),
            _ => None,
        }
    }

    fn encode_public(&self, out: &mut Vec<u8>) {
        fn params(out: &mut Vec<u8>, p: &Argon2Params) {
            out.extend_from_slice(&p.m_kib.to_le_bytes());
            out.extend_from_slice(&p.t.to_le_bytes());
            out.extend_from_slice(&p.p.to_le_bytes());
        }
        match self {
            SlotKind::Password { salt, params: p } => {
                out.extend_from_slice(salt);
                params(out, p);
            }
            SlotKind::Recovery { salt } => out.extend_from_slice(salt),
            SlotKind::Fido2 {
                credential_id,
                hmac_salt,
                pin_required,
                password,
            } => {
                out.push(credential_id.len() as u8);
                out.extend_from_slice(credential_id);
                out.extend_from_slice(hmac_salt);
                out.push(u8::from(*pin_required) | if password.is_some() { 2 } else { 0 });
                if let Some((salt, p)) = password {
                    out.extend_from_slice(salt);
                    params(out, p);
                }
            }
            SlotKind::Fido2Registered {
                credential_id,
                hmac_salt,
                pin_required,
                recipient,
                ephemeral,
            } => {
                out.push(credential_id.len() as u8);
                out.extend_from_slice(credential_id);
                out.extend_from_slice(hmac_salt);
                out.push(u8::from(*pin_required));
                out.extend_from_slice(recipient);
                out.extend_from_slice(ephemeral);
            }
            SlotKind::Unknown { public, .. } => out.extend_from_slice(public),
        }
    }

    fn decode_public(code: u8, r: &mut Reader<'_>) -> Result<Self, Error> {
        fn params(r: &mut Reader<'_>) -> Result<Argon2Params, Error> {
            Ok(Argon2Params {
                m_kib: r.u32()?,
                t: r.u32()?,
                p: r.u32()?,
            })
        }
        Ok(match code {
            KIND_PASSWORD => SlotKind::Password {
                salt: r.array()?,
                params: params(r)?,
            },
            KIND_RECOVERY => SlotKind::Recovery { salt: r.array()? },
            KIND_FIDO2 => {
                let n = usize::from(r.u8()?);
                let credential_id = r.take(n)?.to_vec();
                let hmac_salt = r.array()?;
                let flags = r.u8()?;
                let password = if flags & 2 != 0 {
                    Some((r.array()?, params(r)?))
                } else {
                    None
                };
                SlotKind::Fido2 {
                    credential_id,
                    hmac_salt,
                    pin_required: flags & 1 != 0,
                    password,
                }
            }
            KIND_FIDO2_REGISTERED => {
                let n = usize::from(r.u8()?);
                let credential_id = r.take(n)?.to_vec();
                let hmac_salt = r.array()?;
                let flags = r.u8()?;
                SlotKind::Fido2Registered {
                    credential_id,
                    hmac_salt,
                    pin_required: flags & 1 != 0,
                    recipient: r.array()?,
                    ephemeral: r.array()?,
                }
            }
            // Newer kinds: everything before nonce and wrapped key.
            _ => {
                let n =
                    r.b.len()
                        .checked_sub(SLOT_TAIL)
                        .ok_or(Error::Format("slot too short"))?;
                SlotKind::Unknown {
                    code,
                    public: r.take(n)?.to_vec(),
                }
            }
        })
    }
}

/// One key slot: public parameters plus the wrapped DEK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    pub kind: SlotKind,
    /// Share coordinate (2-of-n vaults), 0 otherwise.
    x: u8,
    nonce: [u8; 24],
    wrapped: Vec<u8>,
}

/// The parsed header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub vault_id: [u8; 16],
    /// How many unlock methods are needed: 1, or 2 (two-factor).
    pub threshold: u8,
    pub slots: Vec<Slot>,
}

/// A slot opened with its factor: what it holds (DEK or share) and the
/// slot's key-encryption key, which lets the unlocked vault re-wrap the slot
/// later without the factor (see `Vault::set_threshold`).
pub struct Opened {
    pub index: usize,
    pub payload: Locked,
    pub kek: Locked,
}

/// Stable identity of a slot across re-wrapping: hash of its public
/// parameters (random salts / credential IDs make it unique).
pub fn fingerprint(kind: &SlotKind) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut p = vec![kind.code()];
    kind.encode_public(&mut p);
    let mut h = Sha256::new();
    h.update(b"DFV slot fingerprint");
    h.update(&p);
    h.finalize().into()
}

/// What a slot needs to be opened.
pub enum Factor<'a> {
    Password(&'a [u8]),
    Recovery(&'a RecoveryKey),
    /// The 32-byte hmac-secret output from the security key, plus the
    /// password if the slot needs both.
    Fido2 {
        hmac_secret: &'a [u8],
        password: Option<&'a [u8]>,
    },
    /// The KEK itself, for a slot of a security key registered in advance:
    /// made with the registered public key while the key is not there
    /// ([`crate::registered::wrap_for`]). Accepted for that kind only.
    Kek(&'a Locked),
}

impl Header {
    pub fn new() -> Self {
        let mut vault_id = [0u8; 16];
        getrandom_fill(&mut vault_id);
        Self {
            vault_id,
            threshold: 1,
            slots: Vec::new(),
        }
    }

    /// An empty header for the same vault with another threshold.
    pub fn empty_like(&self, threshold: u8) -> Self {
        Self {
            vault_id: self.vault_id,
            threshold,
            slots: Vec::new(),
        }
    }

    fn aad(&self, kind: &SlotKind, x: u8) -> Vec<u8> {
        let mut a = Vec::with_capacity(64);
        a.extend_from_slice(MAGIC);
        if self.threshold == 1 {
            a.push(VERSION);
            a.extend_from_slice(&self.vault_id);
        } else {
            a.push(VERSION_SHARED);
            a.extend_from_slice(&self.vault_id);
            a.push(self.threshold);
            a.push(x);
        }
        a.push(kind.code());
        kind.encode_public(&mut a);
        a
    }

    /// Derive the KEK for `kind` from `factor`.
    fn kek(kind: &SlotKind, factor: &Factor<'_>, vault_id: &[u8; 16]) -> Result<Locked, Error> {
        let mut kek = Locked::new(32);
        match (kind, factor) {
            (SlotKind::Password { salt, params }, Factor::Password(pw)) => {
                let a = kdf::argon2id(pw, salt, *params)?;
                kdf::hkdf(a.as_ref(), vault_id, b"DFV1 kek password", kek.as_mut());
            }
            (SlotKind::Recovery { salt }, Factor::Recovery(rk)) => {
                let mut s = Zeroizing::new(salt.to_vec());
                s.extend_from_slice(vault_id);
                kdf::hkdf(rk.secret(), &s, b"DFV1 kek recovery", kek.as_mut());
            }
            (
                SlotKind::Fido2 { password, .. },
                Factor::Fido2 {
                    hmac_secret,
                    password: pw,
                },
            ) => {
                let mut ikm = Zeroizing::new(hmac_secret.to_vec());
                match (password, pw) {
                    (None, _) => {}
                    (Some((salt, params)), Some(pw)) => {
                        ikm.extend_from_slice(kdf::argon2id(pw, salt, *params)?.as_ref());
                    }
                    (Some(_), None) => return Err(Error::WrongFactor),
                }
                kdf::hkdf(&ikm, vault_id, b"DFV1 kek fido2", kek.as_mut());
            }
            (
                SlotKind::Fido2Registered {
                    recipient,
                    ephemeral,
                    ..
                },
                Factor::Fido2 { hmac_secret, .. },
            ) => {
                return crate::registered::kek_from_secret(hmac_secret, recipient, ephemeral);
            }
            (SlotKind::Fido2Registered { .. }, Factor::Kek(k)) => {
                kek.as_mut().copy_from_slice(k.as_ref());
            }
            _ => return Err(Error::WrongFactor),
        }
        Ok(kek)
    }

    /// The key-encryption key `factor` gives for a slot of `kind`.
    pub fn slot_kek(&self, kind: &SlotKind, factor: &Factor<'_>) -> Result<Locked, Error> {
        if let SlotKind::Password { params, .. } = kind {
            params.check()?;
        }
        Self::kek(kind, factor, &self.vault_id)
    }

    /// Add a slot for `factor` that wraps the DEK (threshold 1) or a new
    /// share of `secret` (threshold 2).
    pub fn add_slot(
        &mut self,
        kind: SlotKind,
        factor: &Factor<'_>,
        secret: &Secret,
    ) -> Result<(), Error> {
        let kek = self.slot_kek(&kind, factor)?;
        self.add_slot_with_kek(kind, &kek, secret)
    }

    /// [`Header::add_slot`] with the slot's KEK already known.
    pub fn add_slot_with_kek(
        &mut self,
        kind: SlotKind,
        kek: &Locked,
        secret: &Secret,
    ) -> Result<(), Error> {
        if secret.threshold() != self.threshold {
            return Err(Error::Invalid("secret does not fit the header".into()));
        }
        let x = if self.threshold == 1 {
            0
        } else {
            (1..=255u8)
                .find(|x| self.slots.iter().all(|s| s.x != *x))
                .ok_or(Error::Invalid("too many key slots".into()))?
        };
        let payload = secret.share(x);
        let dek = &payload;
        let mut nonce = [0u8; 24];
        getrandom_fill(&mut nonce);
        let aad = self.aad(&kind, x);
        let wrapped = XChaCha20Poly1305::new_from_slice(kek.as_ref())
            .expect("32-byte key")
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: dek.as_ref(),
                    aad: &aad,
                },
            )
            .expect("encryption cannot fail");
        self.slots.push(Slot {
            kind,
            x,
            nonce,
            wrapped,
        });
        Ok(())
    }

    /// Try to unwrap what slot `index` holds: the DEK (threshold 1) or its
    /// share (threshold 2; combine two with [`Header::combine`]).
    pub fn open_slot(&self, index: usize, factor: &Factor<'_>) -> Result<Locked, Error> {
        Ok(self.open_slot_full(index, factor)?.payload)
    }

    /// [`Header::open_slot`], also returning the slot's KEK.
    pub fn open_slot_full(&self, index: usize, factor: &Factor<'_>) -> Result<Opened, Error> {
        let slot = self.slots.get(index).ok_or(Error::Format("no such slot"))?;
        let kek = self.slot_kek(&slot.kind, factor)?;
        let payload = self.unwrap(index, &kek)?;
        Ok(Opened {
            index,
            payload,
            kek,
        })
    }

    fn unwrap(&self, index: usize, kek: &Locked) -> Result<Locked, Error> {
        let slot = self.slots.get(index).ok_or(Error::Format("no such slot"))?;
        let aad = self.aad(&slot.kind, slot.x);
        let dek = Zeroizing::new(
            XChaCha20Poly1305::new_from_slice(kek.as_ref())
                .expect("32-byte key")
                .decrypt(
                    XNonce::from_slice(&slot.nonce),
                    Payload {
                        msg: &slot.wrapped,
                        aad: &aad,
                    },
                )
                .map_err(|_| Error::WrongFactor)?,
        );
        if dek.len() != 32 {
            return Err(Error::Format("wrapped key has wrong length"));
        }
        Ok(Locked::from_slice(&dek))
    }

    /// Open the vault with a single factor (threshold-1 vaults). A
    /// two-factor vault answers [`Error::NeedSecondMethod`] if the factor is
    /// right but alone not enough.
    pub fn open(&self, factor: &Factor<'_>) -> Result<Locked, Error> {
        let opened = self.find_slot(factor)?;
        let s = self.combine(&[opened])?;
        Ok(Locked::from_slice(s.dek().as_ref()))
    }

    /// Combine opened slots into the vault secret. A two-factor vault needs
    /// two different slots.
    pub fn combine(&self, opened: &[Opened]) -> Result<Secret, Error> {
        let first = opened.first().ok_or(Error::WrongFactor)?;
        if self.threshold == 1 {
            return Ok(Secret::single(&first.payload));
        }
        let x = |i: usize| self.slots.get(i).map_or(0, |s| s.x);
        for (n, a) in opened.iter().enumerate() {
            for b in &opened[n + 1..] {
                if x(a.index) != x(b.index)
                    && let Some(s) = Secret::combine(
                        x(a.index),
                        a.payload.as_ref(),
                        x(b.index),
                        b.payload.as_ref(),
                    )
                {
                    return Ok(s);
                }
            }
        }
        Err(Error::NeedSecondMethod)
    }

    /// Find the first slot this factor opens.
    pub fn find_slot(&self, factor: &Factor<'_>) -> Result<Opened, Error> {
        let mut last = Error::WrongFactor;
        for (i, s) in self.slots.iter().enumerate() {
            let fits = matches!(
                (&s.kind, factor),
                (SlotKind::Password { .. }, Factor::Password(_))
                    | (SlotKind::Recovery { .. }, Factor::Recovery(_))
                    | (SlotKind::Fido2 { .. }, Factor::Fido2 { .. })
                    | (SlotKind::Fido2Registered { .. }, Factor::Fido2 { .. })
            );
            if fits {
                match self.open_slot_full(i, factor) {
                    Ok(o) => return Ok(o),
                    Err(e) => last = e,
                }
            }
        }
        Err(last)
    }

    pub fn encode(&self) -> Vec<u8> {
        let shared = self.threshold != 1;
        let mut body = vec![if shared { VERSION_SHARED } else { VERSION }];
        body.extend_from_slice(&self.vault_id);
        if shared {
            body.push(self.threshold);
        }
        body.push(self.slots.len() as u8);
        for s in &self.slots {
            let mut p = Vec::new();
            if shared {
                p.push(s.x);
            }
            s.kind.encode_public(&mut p);
            p.extend_from_slice(&s.nonce);
            p.extend_from_slice(&s.wrapped);
            body.push(s.kind.code());
            body.extend_from_slice(&(p.len() as u16).to_le_bytes());
            body.extend_from_slice(&p);
        }
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&(body.len() as u16).to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    /// Length of the whole header from its 6-byte prefix, or `None` if the
    /// prefix is not a DESFireVault header.
    pub fn encoded_len(prefix: &[u8]) -> Option<usize> {
        if prefix.len() < PREFIX_LEN || &prefix[..4] != MAGIC {
            return None;
        }
        Some(PREFIX_LEN + usize::from(u16::from_le_bytes([prefix[4], prefix[5]])))
    }

    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        let total = Self::encoded_len(data).ok_or(Error::Format("not a DESFireVault header"))?;
        let mut r = Reader {
            b: data
                .get(PREFIX_LEN..total)
                .ok_or(Error::Format("header truncated"))?,
        };
        let shared = match r.u8()? {
            VERSION => false,
            VERSION_SHARED => true,
            _ => return Err(Error::Format("unsupported header version")),
        };
        let vault_id = r.array()?;
        let threshold = if shared { r.u8()? } else { 1 };
        if threshold != 1 && threshold != 2 {
            return Err(Error::Format("unsupported threshold"));
        }
        let n = r.u8()?;
        let mut slots = Vec::new();
        for _ in 0..n {
            let code = r.u8()?;
            let len = usize::from(r.u16()?);
            let mut sr = Reader { b: r.take(len)? };
            let x = if shared { sr.u8()? } else { 0 };
            if shared && x == 0 {
                return Err(Error::Format("share without coordinate"));
            }
            let kind = SlotKind::decode_public(code, &mut sr)?;
            let nonce = sr.array()?;
            let wrapped = sr.take(WRAPPED_LEN)?.to_vec();
            if !sr.b.is_empty() {
                return Err(Error::Format("trailing bytes in slot"));
            }
            slots.push(Slot {
                kind,
                x,
                nonce,
                wrapped,
            });
        }
        Ok(Self {
            vault_id,
            threshold,
            slots,
        })
    }
}

impl Default for Header {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) struct Reader<'a> {
    pub(crate) b: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.b.len() < n {
            return Err(Error::Format("truncated"));
        }
        let (a, rest) = self.b.split_at(n);
        self.b = rest;
        Ok(a)
    }
    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    pub(crate) fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    pub(crate) fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub(crate) fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        Ok(self.take(N)?.try_into().unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share::Secret;

    #[test]
    fn unknown_slot_kinds_are_kept_and_skipped() {
        // A header from a newer version with a slot kind 9: it decodes, the
        // slot survives re-encoding byte for byte, and it opens nothing.
        let secret = Secret::single(&Locked::from_slice(&[5u8; 32]));
        let mut h = Header::new();
        h.add_slot(
            SlotKind::Recovery { salt: [1; 16] },
            &Factor::Recovery(&RecoveryKey::generate()),
            &secret,
        )
        .unwrap();
        let mut raw = h.encode();
        // Append a kind-9 slot by hand: public "hello", nonce, wrapped key.
        let mut p = b"hello".to_vec();
        p.extend_from_slice(&[0xAB; SLOT_TAIL]);
        raw.push(9);
        raw.extend_from_slice(&(p.len() as u16).to_le_bytes());
        raw.extend_from_slice(&p);
        let n_pos = PREFIX_LEN + 1 + 16;
        raw[n_pos] += 1;
        let body_len = (raw.len() - PREFIX_LEN) as u16;
        raw[4..6].copy_from_slice(&body_len.to_le_bytes());
        let d = Header::decode(&raw).unwrap();
        assert_eq!(d.slots.len(), 2);
        assert_eq!(
            d.slots[1].kind,
            SlotKind::Unknown {
                code: 9,
                public: b"hello".to_vec()
            }
        );
        assert_eq!(d.encode(), raw);
        assert!(matches!(
            d.find_slot(&Factor::Password(b"x")),
            Err(Error::WrongFactor)
        ));
    }

    fn fast() -> Argon2Params {
        Argon2Params::MINIMUM
    }

    fn pw_slot() -> SlotKind {
        SlotKind::Password {
            salt: [3; 16],
            params: fast(),
        }
    }

    #[test]
    fn password_and_recovery_slots() {
        let dek = Locked::from_slice(&[9u8; 32]);
        let rk = RecoveryKey::generate();
        let mut h = Header::new();
        h.add_slot(
            pw_slot(),
            &Factor::Password(b"hunter2"),
            &Secret::single(&dek),
        )
        .unwrap();
        h.add_slot(
            SlotKind::Recovery { salt: [4; 16] },
            &Factor::Recovery(&rk),
            &Secret::single(&dek),
        )
        .unwrap();

        let h2 = Header::decode(&h.encode()).unwrap();
        assert_eq!(h2, h);
        assert_eq!(
            h2.open(&Factor::Password(b"hunter2")).unwrap().as_ref(),
            dek.as_ref()
        );
        assert_eq!(
            h2.open(&Factor::Recovery(&rk)).unwrap().as_ref(),
            dek.as_ref()
        );
        assert!(matches!(
            h2.open(&Factor::Password(b"hunter3")),
            Err(Error::WrongFactor)
        ));
    }

    #[test]
    fn fido2_with_and_without_password() {
        let dek = Locked::from_slice(&[5u8; 32]);
        let secret = [0x42u8; 32];
        let mut h = Header::new();
        let only = SlotKind::Fido2 {
            credential_id: vec![1; 64],
            hmac_salt: [7; 32],
            pin_required: true,
            password: None,
        };
        let both = SlotKind::Fido2 {
            credential_id: vec![2; 64],
            hmac_salt: [8; 32],
            pin_required: false,
            password: Some(([6; 16], fast())),
        };
        h.add_slot(
            only,
            &Factor::Fido2 {
                hmac_secret: &secret,
                password: None,
            },
            &Secret::single(&dek),
        )
        .unwrap();
        h.add_slot(
            both,
            &Factor::Fido2 {
                hmac_secret: &secret,
                password: Some(b"pw"),
            },
            &Secret::single(&dek),
        )
        .unwrap();
        let h = Header::decode(&h.encode()).unwrap();
        assert_eq!(
            h.open_slot(
                0,
                &Factor::Fido2 {
                    hmac_secret: &secret,
                    password: None
                }
            )
            .unwrap()
            .as_ref(),
            dek.as_ref()
        );
        assert!(
            h.open_slot(
                1,
                &Factor::Fido2 {
                    hmac_secret: &secret,
                    password: None
                }
            )
            .is_err()
        );
        assert!(
            h.open_slot(
                1,
                &Factor::Fido2 {
                    hmac_secret: &secret,
                    password: Some(b"no")
                }
            )
            .is_err()
        );
        assert_eq!(
            h.open_slot(
                1,
                &Factor::Fido2 {
                    hmac_secret: &secret,
                    password: Some(b"pw")
                }
            )
            .unwrap()
            .as_ref(),
            dek.as_ref()
        );
    }

    #[test]
    fn tampering_is_detected() {
        let dek = Locked::from_slice(&[1u8; 32]);
        let mut h = Header::new();
        h.add_slot(pw_slot(), &Factor::Password(b"pw"), &Secret::single(&dek))
            .unwrap();

        // Weakened KDF parameters on the card: refused before any guessing.
        let mut weak = h.clone();
        weak.slots[0].kind = SlotKind::Password {
            salt: [3; 16],
            params: Argon2Params {
                m_kib: 8,
                t: 1,
                p: 1,
            },
        };
        assert!(matches!(
            weak.open(&Factor::Password(b"pw")),
            Err(Error::WeakKdf)
        ));

        // Other valid parameters: AAD mismatch -> unwrap fails.
        let mut other = h.clone();
        other.slots[0].kind = SlotKind::Password {
            salt: [3; 16],
            params: Argon2Params { t: 4, ..fast() },
        };
        assert!(other.open(&Factor::Password(b"pw")).is_err());

        // Slot moved to another vault id: fails.
        let mut moved = h.clone();
        moved.vault_id = [0xEE; 16];
        assert!(moved.open(&Factor::Password(b"pw")).is_err());

        assert!(Header::decode(b"XXXX\x00\x00").is_err());
        assert!(Header::decode(&h.encode()[..20]).is_err());
    }
}
