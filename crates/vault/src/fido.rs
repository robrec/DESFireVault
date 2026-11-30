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
        return Err(Error::Invalid(
            match header.slots.get(index).map(|s| &s.kind) {
                Some(SlotKind::Fido2Registered { .. }) => {
                    "a key registered in advance keeps its PIN setting; register it again and add it anew"
                }
                _ => "not a security key slot",
            }
            .into(),
        ));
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

/// A security key registered in advance (issue #30, see
/// [`crate::registered`]): everything needed to add it to a vault without
/// the key. Public data only - it can be saved and passed on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredKey {
    /// The user's name for it, e.g. "YubiKey in the deposit box".
    pub name: String,
    pub credential_id: Vec<u8>,
    pub hmac_salt: [u8; 32],
    pub pin_required: bool,
    /// P-256 public key derived from the key's hmac-secret for `hmac_salt`.
    pub public: [u8; 33],
}

impl RegisteredKey {
    /// A new slot for this key: its parameters and the KEK to add it with
    /// (`Vault::add_slot(kind, &Factor::Kek(&kek))` or [`crate::create`]).
    pub fn slot(&self) -> Result<(SlotKind, crate::secmem::Locked), Error> {
        let (ephemeral, kek) = crate::registered::wrap_for(&self.public)?;
        Ok((
            SlotKind::Fido2Registered {
                credential_id: self.credential_id.clone(),
                hmac_salt: self.hmac_salt,
                pin_required: self.pin_required,
                recipient: self.public,
                ephemeral,
            },
            kek,
        ))
    }

    /// As a small text file (`key=value` lines, hex).
    pub fn to_text(&self) -> String {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        format!(
            "# DESFireVault: security key registered in advance (public data, no secret)\n\
             version=1\nname={}\ncredential={}\nsalt={}\npin={}\npublic={}\n",
            self.name.replace(['\n', '\r'], " "),
            hex(&self.credential_id),
            hex(&self.hmac_salt),
            u8::from(self.pin_required),
            hex(&self.public)
        )
    }

    /// Read [`RegisteredKey::to_text`] back.
    pub fn from_text(s: &str) -> Result<Self, Error> {
        let get = |k: &str| {
            s.lines()
                .filter_map(|l| l.split_once('='))
                .find(|(key, _)| key.trim() == k)
                .map(|(_, v)| v.trim().to_string())
                .ok_or(Error::Format("registered key file incomplete"))
        };
        let unhex = |v: String| -> Result<Vec<u8>, Error> {
            (0..v.len())
                .step_by(2)
                .map(|i| {
                    v.get(i..i + 2)
                        .and_then(|h| u8::from_str_radix(h, 16).ok())
                        .ok_or(Error::Format("registered key file: bad hex"))
                })
                .collect()
        };
        if get("version")? != "1" {
            return Err(Error::Format("registered key file of an unknown version"));
        }
        let credential_id = unhex(get("credential")?)?;
        if credential_id.is_empty() || credential_id.len() > 255 {
            return Err(Error::Format("registered key file: bad credential"));
        }
        let key = RegisteredKey {
            name: get("name")?,
            credential_id,
            hmac_salt: unhex(get("salt")?)?
                .try_into()
                .map_err(|_| Error::Format("registered key file: bad salt"))?,
            pin_required: get("pin")? == "1",
            public: unhex(get("public")?)?
                .try_into()
                .map_err(|_| Error::Format("registered key file: bad public key"))?,
        };
        // Must be a point on the curve.
        crate::registered::wrap_for(&key.public)?;
        Ok(key)
    }
}

/// Where registered keys are kept: `$XDG_CONFIG_HOME/desfirevault/keys`
/// (default `~/.config/desfirevault/keys`).
pub fn registered_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|p| !p.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config")))
        .map(|p| p.join("desfirevault").join("keys"))
}

/// All registered keys (files `*.key` in [`registered_dir`]), by name.
pub fn list_registered() -> Vec<RegisteredKey> {
    let Some(dir) = registered_dir() else {
        return Vec::new();
    };
    let mut v: Vec<RegisteredKey> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "key"))
        .filter_map(|e| std::fs::read_to_string(e.path()).ok())
        .filter_map(|t| RegisteredKey::from_text(&t).ok())
        .collect();
    v.sort_by_key(|k| k.name.to_lowercase());
    v
}

/// Save a registered key in [`registered_dir`]; never overwrites (a name
/// that exists already is refused). Returns the file.
pub fn save_registered(key: &RegisteredKey) -> Result<std::path::PathBuf, Error> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = registered_dir().ok_or(Error::Invalid("no home directory".into()))?;
    if key.name.trim().is_empty() {
        return Err(Error::Invalid("give the key a name".into()));
    }
    if list_registered()
        .iter()
        .any(|k| k.name.eq_ignore_ascii_case(key.name.trim()))
    {
        return Err(Error::Invalid(format!(
            "a key named \"{}\" is registered already",
            key.name.trim()
        )));
    }
    let slug: String = key
        .name
        .trim()
        .chars()
        .map(|c| {
            if c.is_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|e| Error::Invalid(format!("{}: {e}", dir.display())))?;
    let mut path = dir.join(format!("{slug}.key"));
    let mut n = 2;
    while path.exists() {
        path = dir.join(format!("{slug}-{n}.key"));
        n += 1;
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| Error::Invalid(format!("{}: {e}", path.display())))?;
    f.write_all(key.to_text().as_bytes())
        .map_err(|e| Error::Invalid(format!("{}: {e}", path.display())))?;
    Ok(path)
}

/// Register the plugged-in key in advance: a new credential, its
/// hmac-secret for a fresh salt, and the public key derived from it.
/// Checks right away that a slot made for it opens with the key again.
/// `token` as for [`new_slot`] (needed with `pin_on_unlock`).
pub fn register<C: Ctap>(
    client: &mut Client<C>,
    token: Option<&PinToken>,
    name: &str,
    pin_on_unlock: bool,
) -> Result<RegisteredKey, Error> {
    if pin_on_unlock && token.is_none() {
        return Err(Error::Fido(fido2::Error::PinRequired));
    }
    let credential_id = client.make_credential(token, name)?;
    if credential_id.len() > 255 {
        return Err(Error::Invalid(
            "credential ID too long for a key slot".into(),
        ));
    }
    let mut hmac_salt = [0u8; 32];
    getrandom_fill(&mut hmac_salt);
    let uv = if pin_on_unlock { token } else { None };
    let secret = client.hmac_secret(&credential_id, &hmac_salt, uv)?;
    let key = RegisteredKey {
        name: name.trim().to_string(),
        credential_id,
        hmac_salt,
        pin_required: pin_on_unlock,
        public: crate::registered::public_key(&*secret)?,
    };
    // Proof: wrap without the key, open with it (second touch).
    let (
        SlotKind::Fido2Registered {
            recipient,
            ephemeral,
            ..
        },
        kek,
    ) = key.slot()?
    else {
        unreachable!("slot() makes a registered slot");
    };
    let again = client.hmac_secret(&key.credential_id, &key.hmac_salt, uv)?;
    let check = crate::registered::kek_from_secret(&*again, &recipient, &ephemeral)?;
    if check.as_ref() != kek.as_ref() {
        return Err(Error::Invalid(
            "the key gave a different answer the second time; not registered".into(),
        ));
    }
    Ok(key)
}

/// Which FIDO2 slots exist and whether any needs a PIN / password.
pub fn slots_overview(header: &Header) -> (usize, bool, bool) {
    let mut n = 0;
    let (mut pin, mut pw) = (false, false);
    for s in &header.slots {
        if let Some((_, _, pin_required, password)) = s.kind.fido2() {
            n += 1;
            pin |= pin_required;
            pw |= password;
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
        let Some((credential_id, hmac_salt, pin_required, _)) = s.kind.fido2() else {
            continue;
        };
        if pin_required && token.is_none() {
            last = Error::Fido(fido2::Error::PinRequired);
            continue;
        }
        match client.hmac_secret(
            credential_id,
            hmac_salt,
            if pin_required { token } else { None },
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
        let Some((credential_id, hmac_salt, pin_required, needs_pw)) = s.kind.fido2() else {
            continue;
        };
        if pin_required && token.is_none() {
            last = Error::Fido(fido2::Error::PinRequired);
            continue;
        }
        if needs_pw && password.is_none() {
            last = Error::WrongFactor;
            continue;
        }
        let secret = match client.hmac_secret(
            credential_id,
            hmac_salt,
            if pin_required { token } else { None },
        ) {
            Ok(s) => s,
            Err(fido2::Error::NoCredential) => continue, // another key's slot
            Err(e) => return Err(e.into()),
        };
        let factor = Factor::Fido2 {
            hmac_secret: &*secret,
            password: if needs_pw { password } else { None },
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
    fn key_registered_in_advance_is_added_without_it() {
        // Issue #30: register the backup key once (with PIN on unlock),
        // then add it to a vault while it is away, open the vault with it.
        let mut backup = MockKey::new(Some("4321"), Protocol::V2);
        let registered = {
            let mut c = Client::connect(&mut backup).unwrap();
            let t = pin_token(&mut c, Some("4321")).unwrap();
            register(&mut c, t.as_ref(), "deposit box", true).unwrap()
        };
        let text = registered.to_text();
        assert!(!text.contains("4321"));
        let registered = RegisteredKey::from_text(&text).unwrap();
        assert_eq!(registered.name, "deposit box");

        // A password vault; the backup key is added without being there.
        let mut card = MockCard::new(8192);
        let mut d = Desfire::new(&mut card);
        let pw_kind = SlotKind::Password {
            salt: [3; 16],
            params: Argon2Params::MINIMUM,
        };
        let mut v = create(
            &mut d,
            &[(pw_kind.clone(), Factor::Password(b"correct horse"))],
            Some(Layout {
                header: 512,
                body: 256,
            }),
        )
        .unwrap();
        let (kind, kek) = registered.slot().unwrap();
        v.add_slot(kind, &Factor::Kek(&kek)).unwrap();
        v.add(crate::Kind::Text, "x", b"secret", 1).unwrap();
        // Two-factor works without fetching the backup key: its KEK is known.
        assert!(v.slots_without_kek().is_empty());
        v.save(&mut d).unwrap();
        drop(v);

        // Opening with the key needs its PIN; then it opens.
        let CardState::Vault(h) = probe(&mut d).unwrap() else {
            panic!()
        };
        assert!(matches!(h.slots[1].kind, SlotKind::Fido2Registered { .. }));
        let mut c = Client::connect(&mut backup).unwrap();
        assert!(matches!(
            open(&mut c, &h, None, None),
            Err(Error::Fido(fido2::Error::PinRequired))
        ));
        let t = pin_token(&mut c, Some("4321")).unwrap();
        let opened = open(&mut c, &h, t.as_ref(), None).unwrap();
        let v = unlock_opened(&mut d, h.clone(), vec![opened]).unwrap();
        assert_eq!(v.entries().len(), 1);

        // Another key does not open it; a KEK as "factor" is refused for
        // every other kind of slot.
        let mut stranger = MockKey::new(None, Protocol::V1);
        let mut c = Client::connect(&mut stranger).unwrap();
        assert!(open(&mut c, &h, None, None).is_err());
        assert!(matches!(
            h.open_slot(0, &Factor::Kek(&kek)),
            Err(Error::WrongFactor)
        ));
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
