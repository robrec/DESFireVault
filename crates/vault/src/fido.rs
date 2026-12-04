//! FIDO2 security keys as vault key slots (hmac-secret).
//!
//! A slot stores the credential ID and a random 32-byte salt. Unlocking asks
//! the security key for `HMAC(credential secret, salt)`; that value (plus
//! the password, for two-factor slots) derives the key that unwraps the DEK.
//! The credential is non-discoverable: nothing is stored on the key.
//!
//! PIN handling: registering may need the PIN (CTAP 2.0 keys with a PIN
//! set). A slot with `pin_required` asks for the PIN on every unlock and uses
//! the key's "with UV" secret; otherwise only presence (touch / NFC tap) is
//! needed. Every PIN use goes through the retry-counter guard in `fido2`.

use fido2::nfc::Ctap;
use fido2::{Client, PinToken};
use zeroize::Zeroizing;

use crate::Error;
use crate::header::{Factor, Header, Opened, SlotKind};
use crate::kdf::Argon2Params;
use crate::secmem::getrandom_fill;

impl From<fido2::Error> for Error {
    fn from(e: fido2::Error) -> Self {
        Error::Fido(e)
    }
}

/// Options for a new FIDO2 slot.
pub struct NewSlot<'a> {
    /// Ask for the security key's PIN on every unlock.
    pub pin_on_unlock: bool,
    /// Two-factor: the vault password is needed as well.
    pub password: Option<&'a [u8]>,
    /// Shown on the key's credential (e.g. in credential management).
    pub label: &'a str,
}

/// A slot ready to be added with [`crate::Vault::add_slot`] / [`crate::create`]:
/// the slot description and the factor that opens it.
pub struct Fido2Slot {
    pub kind: SlotKind,
    secret: Zeroizing<[u8; 32]>,
    password: Option<Zeroizing<Vec<u8>>>,
}

impl Fido2Slot {
    pub fn factor(&self) -> Factor<'_> {
        Factor::Fido2 {
            hmac_secret: &*self.secret,
            password: self.password.as_ref().map(|p| p.as_slice()),
        }
    }
}

/// Get a PIN token if `pin` is given (one try, retry counter checked first).
pub fn pin_token<C: Ctap>(
    client: &mut Client<C>,
    pin: Option<&str>,
) -> Result<Option<PinToken>, Error> {
    match pin {
        Some(p) => Ok(Some(client.pin_token(p)?)),
        None => Ok(None),
    }
}

/// Register a new credential on the key and derive the slot's secret.
/// `token` is needed if the key requires the PIN for registration
/// ([`fido2::Info::make_credential_needs_pin`]) or `pin_on_unlock` is set.
pub fn new_slot<C: Ctap>(
    client: &mut Client<C>,
    token: Option<&PinToken>,
    opts: &NewSlot<'_>,
) -> Result<Fido2Slot, Error> {
    if opts.pin_on_unlock && token.is_none() {
        return Err(Error::Fido(fido2::Error::PinRequired));
    }
    let credential_id = client.make_credential(token, opts.label)?;
    if credential_id.len() > 255 {
        return Err(Error::Invalid(
            "credential ID too long for a key slot".into(),
        ));
    }
    let mut hmac_salt = [0u8; 32];
    getrandom_fill(&mut hmac_salt);
    let secret = client.hmac_secret(
        &credential_id,
        &hmac_salt,
        if opts.pin_on_unlock { token } else { None },
    )?;
    let password = opts.password.map(|_| {
        let mut salt = [0u8; 16];
        getrandom_fill(&mut salt);
        (salt, Argon2Params::DEFAULT)
    });
    Ok(Fido2Slot {
        kind: SlotKind::Fido2 {
            credential_id,
            hmac_salt,
            pin_required: opts.pin_on_unlock,
            password,
        },
        secret,
        password: opts.password.map(|p| Zeroizing::new(p.to_vec())),
    })
}

/// Switch "PIN on every unlock" for FIDO2 slot `index`, with its key
/// plugged in. The key's hmac-secret differs with and without PIN (CTAP 2.1
/// "with UV" / "without UV" secret), so the slot gets a new salt and secret:
/// put the result in its place with [`crate::Vault::replace_slot`]. `token`
/// is needed to switch the PIN on; switching it off needs only a touch.
/// A key that is not the slot's answers `NoCredential`.
pub fn set_pin_required<C: Ctap>(
    client: &mut Client<C>,
    header: &Header,
    index: usize,
    pin_on_unlock: bool,
    token: Option<&PinToken>,
) -> Result<Fido2Slot, Error> {
    let Some(SlotKind::Fido2 {
        credential_id,
        password,
        ..
    }) = header.slots.get(index).map(|s| &s.kind)
    else {
        return Err(Error::Invalid("not a security key slot".into()));
    };
    if password.is_some() {
        return Err(Error::Invalid(
            "a \"key and password\" slot keeps its settings; add the key again instead".into(),
        ));
    }
    if pin_on_unlock && token.is_none() {
        return Err(Error::Fido(fido2::Error::PinRequired));
    }
    let mut hmac_salt = [0u8; 32];
    getrandom_fill(&mut hmac_salt);
    let secret = client.hmac_secret(
        credential_id,
        &hmac_salt,
        if pin_on_unlock { token } else { None },
    )?;
    Ok(Fido2Slot {
        kind: SlotKind::Fido2 {
            credential_id: credential_id.clone(),
            hmac_salt,
            pin_required: pin_on_unlock,
            password: None,
        },
        secret,
        password: None,
    })
}

/// Which FIDO2 slots exist and whether any needs a PIN / password.
pub fn slots_overview(header: &Header) -> (usize, bool, bool) {
    let mut n = 0;
    let (mut pin, mut pw) = (false, false);
    for s in &header.slots {
        if let SlotKind::Fido2 {
            pin_required,
            password,
            ..
        } = &s.kind
        {
            n += 1;
            pin |= *pin_required;
            pw |= password.is_some();
        }
    }
    (n, pin, pw)
}

/// Find the slot of the presented security key and get its hmac-secret:
/// `(index, secret)`. Used to prove the key again, e.g. when switching
/// two-factor on or off ([`crate::Vault::rebuild_slots`]).
pub fn find_key<C: Ctap>(
    client: &mut Client<C>,
    header: &Header,
    token: Option<&PinToken>,
) -> Result<(usize, Zeroizing<[u8; 32]>), Error> {
    let mut last = Error::Fido(fido2::Error::NoCredential);
    for (i, s) in header.slots.iter().enumerate() {
        let SlotKind::Fido2 {
            credential_id,
            hmac_salt,
            pin_required,
            ..
        } = &s.kind
        else {
            continue;
        };
        if *pin_required && token.is_none() {
            last = Error::Fido(fido2::Error::PinRequired);
            continue;
        }
        match client.hmac_secret(
            credential_id,
            hmac_salt,
            if *pin_required { token } else { None },
        ) {
            Ok(secret) => return Ok((i, secret)),
            Err(fido2::Error::NoCredential) => continue, // another key's slot
            Err(e) => return Err(e.into()),
        }
    }
    Err(last)
}

/// Open the presented security key's slot: `(index, payload)`, to pass to
/// [`crate::unlock_opened`] (together with a second method for a two-factor
/// vault). Tries every FIDO2 slot; slots of other keys are skipped (the key
/// does not know their credential). `token` is used for slots that require
/// the PIN; `password` for the older "key + password" slots.
pub fn open<C: Ctap>(
    client: &mut Client<C>,
    header: &Header,
    token: Option<&PinToken>,
    password: Option<&[u8]>,
) -> Result<Opened, Error> {
    let mut last = Error::Fido(fido2::Error::NoCredential);
    for (i, s) in header.slots.iter().enumerate() {
        let SlotKind::Fido2 {
            credential_id,
            hmac_salt,
            pin_required,
            password: needs_pw,
        } = &s.kind
        else {
            continue;
        };
        if *pin_required && token.is_none() {
            last = Error::Fido(fido2::Error::PinRequired);
            continue;
        }
        if needs_pw.is_some() && password.is_none() {
            last = Error::WrongFactor;
            continue;
        }
        let secret = match client.hmac_secret(
            credential_id,
            hmac_salt,
            if *pin_required { token } else { None },
        ) {
            Ok(s) => s,
            Err(fido2::Error::NoCredential) => continue, // another key's slot
            Err(e) => return Err(e.into()),
        };
        let factor = Factor::Fido2 {
            hmac_secret: &*secret,
            password: if needs_pw.is_some() { password } else { None },
        };
        match header.open_slot_full(i, &factor) {
            Ok(o) => return Ok(o),
            Err(e) => last = e,
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secmem::Locked;
    use crate::{CardState, Layout, Secret, create, probe, unlock_opened};
    use desfire::Desfire;
    use desfire::mock::MockCard;
    use fido2::mock::MockKey;
    use fido2::pin::Protocol;

    fn fast_slot(s: &mut Fido2Slot) {
        // Tests: make the password part cheap.
        if let SlotKind::Fido2 {
            password: Some((_, p)),
            ..
        } = &mut s.kind
        {
            *p = Argon2Params::MINIMUM;
        }
    }

    #[test]
    fn fido2_only_vault_with_backup_key() {
        let mut key_a = MockKey::new(Some("1234"), Protocol::V1);
        let mut key_b = MockKey::new(None, Protocol::V2);
        let mut card = MockCard::new(8192);

        // Set up with key A (PIN needed for registering, not for unlocking).
        let slot_a = {
            let mut c = Client::connect(&mut key_a).unwrap();
            let t = pin_token(&mut c, Some("1234")).unwrap();
            new_slot(
                &mut c,
                t.as_ref(),
                &NewSlot {
                    pin_on_unlock: false,
                    password: None,
                    label: "a",
                },
            )
            .unwrap()
        };
        let mut d = Desfire::new(&mut card);
        let mut v = create(
            &mut d,
            &[(slot_a.kind.clone(), slot_a.factor())],
            Some(Layout {
                header: 512,
                body: 256,
            }),
        )
        .unwrap();

        // Add key B as backup.
        let slot_b = {
            let mut c = Client::connect(&mut key_b).unwrap();
            new_slot(
                &mut c,
                None,
                &NewSlot {
                    pin_on_unlock: false,
                    password: None,
                    label: "b",
                },
            )
            .unwrap()
        };
        v.add_slot(slot_b.kind.clone(), &slot_b.factor()).unwrap();
        v.add(crate::Kind::Text, "x", b"secret", 1).unwrap();
        v.save(&mut d).unwrap();
        drop(v);

        // Unlock with either key, without PIN.
        for key in [&mut key_a, &mut key_b] {
            let CardState::Vault(h) = probe(&mut d).unwrap() else {
                panic!()
            };
            let mut c = Client::connect(&mut *key).unwrap();
            let opened = open(&mut c, &h, None, None).unwrap();
            let v = unlock_opened(&mut d, h, vec![opened]).unwrap();
            assert_eq!(v.entries().len(), 1);
        }

        // A third, unknown key opens nothing.
        let mut stranger = MockKey::new(None, Protocol::V1);
        let CardState::Vault(h) = probe(&mut d).unwrap() else {
            panic!()
        };
        let mut c = Client::connect(&mut stranger).unwrap();
        assert!(open(&mut c, &h, None, None).is_err());
    }

    #[test]
    fn pin_on_unlock_switched_later() {
        let mut key = MockKey::new(Some("1234"), Protocol::V2);
        let mut other = MockKey::new(None, Protocol::V1);
        let mut card = MockCard::new(8192);
        let mut d = Desfire::new(&mut card);
        let slot = {
            let mut c = Client::connect(&mut key).unwrap();
            let t = pin_token(&mut c, Some("1234")).unwrap();
            new_slot(
                &mut c,
                t.as_ref(),
                &NewSlot {
                    pin_on_unlock: false,
                    password: None,
                    label: "k",
                },
            )
            .unwrap()
        };
        let mut v = create(&mut d, &[(slot.kind.clone(), slot.factor())], None).unwrap();
        v.set_slot_name(0, "YubiKey blue").unwrap();
        v.save(&mut d).unwrap();

        let relock = |d: &mut Desfire<&mut MockCard>, key: &mut MockKey, pin: Option<&str>| {
            let CardState::Vault(h) = probe(d).unwrap() else {
                panic!()
            };
            let mut c = Client::connect(key).unwrap();
            let t = pin_token(&mut c, pin).unwrap();
            let opened = open(&mut c, &h, t.as_ref(), None)?;
            unlock_opened(d, h, vec![opened])
        };

        // Switch the PIN on: the PIN is needed for that.
        {
            let mut c = Client::connect(&mut key).unwrap();
            assert!(matches!(
                set_pin_required(&mut c, v.header(), 0, true, None),
                Err(Error::Fido(fido2::Error::PinRequired))
            ));
            let t = pin_token(&mut c, Some("1234")).unwrap();
            let s = set_pin_required(&mut c, v.header(), 0, true, t.as_ref()).unwrap();
            v.change_slots(&mut d, |v| v.replace_slot(0, s.kind.clone(), &s.factor()))
                .unwrap();
            // Another key cannot switch this slot.
            let mut o = Client::connect(&mut other).unwrap();
            assert!(set_pin_required(&mut o, v.header(), 0, false, None).is_err());
        }
        drop(v);
        assert!(
            relock(&mut d, &mut key, None).is_err(),
            "touch alone no longer opens"
        );
        let mut v = relock(&mut d, &mut key, Some("1234")).unwrap();
        assert_eq!(v.slot_name(0), Some("YubiKey blue"), "name kept");
        assert!(matches!(
            v.header().slots[0].kind,
            SlotKind::Fido2 {
                pin_required: true,
                ..
            }
        ));

        // And off again: a touch is enough.
        {
            let mut c = Client::connect(&mut key).unwrap();
            let s = set_pin_required(&mut c, v.header(), 0, false, None).unwrap();
            v.change_slots(&mut d, |v| v.replace_slot(0, s.kind.clone(), &s.factor()))
                .unwrap();
        }
        drop(v);
        let v = relock(&mut d, &mut key, None).unwrap();
        assert_eq!(v.slot_name(0), Some("YubiKey blue"));
    }

    #[test]
    fn pin_on_unlock_and_two_factor() {
        let mut key = MockKey::new(Some("9876"), Protocol::V1);
        let mut c = Client::connect(&mut key).unwrap();
        let t = pin_token(&mut c, Some("9876")).unwrap();
        let mut s = new_slot(
            &mut c,
            t.as_ref(),
            &NewSlot {
                pin_on_unlock: true,
                password: Some(b"pw"),
                label: "k",
            },
        )
        .unwrap();
        fast_slot(&mut s);
        let dek = Locked::from_slice(&[3; 32]);
        let mut h = Header::new();
        h.add_slot(s.kind.clone(), &s.factor(), &Secret::single(&dek))
            .unwrap();

        // Without PIN token: refused; without password: refused.
        assert!(open(&mut c, &h, None, Some(b"pw")).is_err());
        assert!(open(&mut c, &h, t.as_ref(), None).is_err());
        assert!(open(&mut c, &h, t.as_ref(), Some(b"nope")).is_err());
        assert_eq!(
            open(&mut c, &h, t.as_ref(), Some(b"pw"))
                .unwrap()
                .payload
                .as_ref(),
            dek.as_ref()
        );
    }
}
