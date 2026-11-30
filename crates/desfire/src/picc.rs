//! Card (PICC) level: master key, key settings, configuration, originality.
//!
//! Everything here changes the *card*, not one application. DESFireVault
//! exposes these only as explicit, explained opt-ins (see DESIGN.md). The
//! current PICC master key always comes from the user; it is never guessed.

use crate::crypto::{self, AesKey, TdesKey};
use crate::{Aid, CommMode, Desfire, Error, RespKind, Result, SecureChannel, Transport};

/// A PICC master key as the user entered it.
pub enum PiccKey {
    /// DES / 2-key Triple DES - the type of the factory key.
    Tdes(TdesKey),
    /// AES-128 - after DESFireVault changed it.
    Aes(AesKey),
}

impl PiccKey {
    /// Parse hex: 16 or 32 hex digits. With `aes` the 32 digits are an AES
    /// key, otherwise a (2K3)DES key.
    pub fn from_hex(s: &str, aes: bool) -> Option<Self> {
        let clean: String = s
            .chars()
            .filter(|c| !c.is_whitespace() && *c != ':' && *c != '-')
            .collect();
        let b = (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(clean.get(i..i + 2)?, 16).ok())
            .collect::<Option<Vec<u8>>>()?;
        if aes {
            Some(PiccKey::Aes(AesKey(b.try_into().ok()?)))
        } else {
            TdesKey::from_slice(&b).map(PiccKey::Tdes)
        }
    }

    /// The keys `hex` can stand for. With the key type known that is one;
    /// a card that hides its settings does not tell its type, so 32 hex
    /// digits are then tried as AES first and as two-key Triple DES second.
    pub fn candidates(hex: &str, known: Option<PiccKeyType>) -> Vec<PiccKey> {
        match known {
            Some(t) => PiccKey::from_hex(hex, t == PiccKeyType::Aes)
                .into_iter()
                .collect(),
            None => [true, false]
                .into_iter()
                .filter_map(|aes| PiccKey::from_hex(hex, aes))
                .collect(),
        }
    }
}

/// True for the card's answer to a command that needs the PICC master key,
/// here listing applications or reading the settings while the directory
/// is hidden. Without a session the card says PERMISSION_DENIED, within
/// another session AUTHENTICATION_ERROR.
pub fn needs_picc_key(e: &Error) -> bool {
    matches!(
        e,
        Error::Status {
            sw2: 0x9D | 0xAE,
            ..
        }
    )
}

/// Type of the PICC master key as the card reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PiccKeyType {
    Tdes,
    Tdes3k,
    Aes,
}

impl PiccKeyType {
    pub fn label(self) -> &'static str {
        match self {
            PiccKeyType::Tdes => "DES / 2K3DES",
            PiccKeyType::Tdes3k => "3K3DES",
            PiccKeyType::Aes => "AES-128",
        }
    }
}

/// PICC master key settings (one byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeySettings(pub u8);

impl KeySettings {
    /// Factory default: everything allowed.
    pub const FACTORY: KeySettings = KeySettings(0x0F);

    /// The PICC master key can be changed.
    pub fn master_key_changeable(self) -> bool {
        self.0 & 0x01 != 0
    }
    /// Application IDs can be listed (and key settings read) without the PICC key.
    pub fn free_directory_list(self) -> bool {
        self.0 & 0x02 != 0
    }
    /// Applications can be created without the PICC key (deleting one
    /// needs its own master key or the PICC key).
    pub fn free_create(self) -> bool {
        self.0 & 0x04 != 0
    }
    /// These settings can still be changed.
    pub fn changeable(self) -> bool {
        self.0 & 0x08 != 0
    }

    pub fn with(self, bit: u8, on: bool) -> Self {
        KeySettings(if on { self.0 | bit } else { self.0 & !bit })
    }
}

/// Result of the NXP originality check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Originality {
    /// The signature over the UID verifies with this NXP key.
    Genuine(&'static str),
    /// The card returned a signature that matches no known NXP key.
    Unverified,
    /// The card does not provide a signature (EV1, or Read_Sig disabled).
    NotAvailable,
}

/// NXP originality public keys (secp224r1) for DESFire-family chips, from
/// the proxmark3 sources (`client/src/crypto/originality.c`).
const NXP_KEYS: &[(&str, &str)] = &[
    (
        "DESFire EV3",
        "041DB46C145D0A36539C6544BD6D9B0AA62FF91EC48CBC6ABAE36E0089A46F0D08C8A715EA40A63313B92E90DDC1730230E0458A33276FB743",
    ),
    (
        "DESFire EV2",
        "04B304DC4C615F5326FE9383DDEC9AA892DF3A57FA7FFB3276192BC0EAA252ED45A865E3B093A3D0DCE5BE29E92F1392CE7DE321E3E5C52B3A",
    ),
    (
        "DESFire EV2",
        "048A9B380AF2EE1B98DC417FECC263F8449C7625CECE82D9B916C992DA209D68422B81EC20B65A66B5102A61596AF3379200599316A00A1410",
    ),
    (
        "DESFire EV2 XL",
        "04CD5D45E50B1502F0BA4656FF37669597E7E183251150F9574CC8DA56BF01C7ABE019E29FEA48F9CE22C3EA4029A765E1BC95A89543BAD1BC",
    ),
    (
        "DESFire EV1",
        "04BB5D514F7050025C7D0F397310360EEC91EAF792E96FC7E0F496CB4E669D414F877B7B27901FE67C2E3B33CD39D1C797715189AC951C2ADD",
    ),
    (
        "DESFire Light",
        "040E98E117AAA36457F43173DC920A8757267F44CE4EC5ADD3C54075571AEBBF7B942A9774A1D94AD02572427E5AE0A2DD36591B1FB34FCF3D",
    ),
];

/// Verify an NXP originality signature (r ‖ s, 56 bytes) over `uid`.
/// NXP signs the raw UID (no hash), i.e. the UID is the "digest".
pub fn verify_originality(uid: &[u8], signature: &[u8]) -> Originality {
    use p224::ecdsa::signature::hazmat::PrehashVerifier;
    use p224::ecdsa::{Signature, VerifyingKey};
    if signature.len() != 56 || signature.iter().all(|&b| b == 0) {
        return Originality::NotAvailable;
    }
    let Ok(sig) = Signature::from_slice(signature) else {
        return Originality::Unverified;
    };
    // A short digest is the same integer when left-padded to the field size.
    let mut digest = [0u8; 28];
    if uid.len() > 28 {
        return Originality::Unverified;
    }
    digest[28 - uid.len()..].copy_from_slice(uid);
    for (name, hex) in NXP_KEYS {
        let Ok(bytes) = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
            .collect::<std::result::Result<Vec<u8>, _>>()
        else {
            continue;
        };
        if let Ok(vk) = VerifyingKey::from_sec1_bytes(&bytes)
            && vk.verify_prehash(&digest, &sig).is_ok()
        {
            return Originality::Genuine(name);
        }
    }
    Originality::Unverified
}

/// Everything DESFireVault can read about a card without its keys.
#[derive(Debug, Clone)]
pub struct CardReport {
    pub version: crate::CardVersion,
    pub free_memory: Option<u32>,
    pub key_settings: Option<(KeySettings, PiccKeyType)>,
    /// The card hides its settings and applications (directory listing
    /// switched off): only the PICC master key reads them.
    pub hidden: bool,
    /// `None` if the directory is hidden (needs the PICC master key).
    pub applications: Option<Vec<Aid>>,
    pub originality: Originality,
}

impl<T: Transport> Desfire<T> {
    /// Collect a [`CardReport`] (read-only, no keys needed). `uid` is the UID
    /// from anticollision (signature check).
    pub fn card_report(&mut self, uid: &[u8]) -> Result<CardReport> {
        // Selecting ends any session on the card too, so the commands
        // below go plain.
        self.select_application(Aid::PICC)?;
        let version = self.get_version()?;
        self.select_application(Aid::PICC)?;
        let free_memory = self.free_memory().ok();
        self.select_application(Aid::PICC)?;
        let ks = self.picc_key_settings();
        let hidden = ks.as_ref().is_err_and(needs_picc_key);
        let key_settings = ks.ok();
        self.select_application(Aid::PICC)?;
        let applications = self.get_application_ids().ok();
        self.select_application(Aid::PICC)?;
        let originality = match self.read_signature() {
            Ok(sig) => verify_originality(uid, &sig),
            Err(_) => Originality::NotAvailable,
        };
        self.select_application(Aid::PICC)?;
        Ok(CardReport {
            version,
            free_memory,
            key_settings,
            hidden,
            applications,
            originality,
        })
    }

    /// [`card_report`](Self::card_report), plus the settings and the
    /// applications read in a session with the PICC master key `hex` (for
    /// a card that hides them). The session ends afterwards.
    pub fn card_report_with_key(&mut self, uid: &[u8], hex: &str) -> Result<CardReport> {
        let mut r = self.card_report(uid)?;
        self.picc_authenticate_hex(hex)?;
        let ks = self.picc_key_settings();
        let apps = self.get_application_ids();
        self.select_application(Aid::PICC)?;
        r.key_settings = Some(ks?);
        r.applications = Some(apps?);
        Ok(r)
    }
}

pub mod cmd {
    pub const AUTHENTICATE_ISO: u8 = 0x1A;
    pub const CHANGE_KEY_SETTINGS: u8 = 0x54;
    pub const SET_CONFIGURATION: u8 = 0x5C;
    pub const GET_CARD_UID: u8 = 0x51;
    pub const FORMAT_PICC: u8 = 0xFC;
    pub const READ_SIG: u8 = 0x3C;
}

impl<T: Transport> Desfire<T> {
    /// Select the card level and authenticate with the PICC master key.
    pub fn picc_authenticate(&mut self, key: &PiccKey) -> Result<SecureChannel> {
        self.select_application(Aid::PICC)?;
        match key {
            PiccKey::Tdes(k) => {
                self.authenticate_iso(0, k)?;
                Ok(SecureChannel::Ev1)
            }
            PiccKey::Aes(k) => self.authenticate(0, k),
        }
    }

    /// Authenticate with the PICC master key typed as hex. Its type comes
    /// from the card; a card hiding its settings is tried with each type
    /// the digits can stand for ([`PiccKey::candidates`]). Returns the key
    /// the card accepted.
    pub fn picc_authenticate_hex(&mut self, hex: &str) -> Result<PiccKey> {
        self.select_application(Aid::PICC)?;
        let known = self.picc_key_settings().ok().map(|(_, t)| t);
        let keys = PiccKey::candidates(hex, known);
        if keys.is_empty() {
            return Err(Error::InvalidArgument(
                "the PICC master key is not valid hex of the right length",
            ));
        }
        self.picc_authenticate_any(keys)
    }

    /// Authenticate with the first of `keys` the card accepts. Returns that
    /// key; if none fits, the card's answer to the first one.
    pub fn picc_authenticate_any(&mut self, keys: Vec<PiccKey>) -> Result<PiccKey> {
        let mut first = None;
        for k in keys {
            match self.picc_authenticate(&k) {
                Ok(_) => return Ok(k),
                Err(e @ (Error::Status { .. } | Error::Auth(_))) => {
                    first.get_or_insert(e);
                }
                Err(e) => return Err(e),
            }
        }
        Err(first.unwrap_or(Error::InvalidArgument("no PICC master key given")))
    }

    /// PICC key settings and the type of the PICC master key. Works without
    /// authentication unless free directory listing was switched off.
    pub fn picc_key_settings(&mut self) -> Result<(KeySettings, PiccKeyType)> {
        let (ks, kt) = self.get_key_settings()?;
        let t = match kt >> 6 {
            0 => PiccKeyType::Tdes,
            1 => PiccKeyType::Tdes3k,
            _ => PiccKeyType::Aes,
        };
        Ok((KeySettings(ks), t))
    }

    /// Change the PICC master key to a new **AES-128** key (needs a session
    /// with the current PICC master key). The session ends afterwards.
    pub fn picc_change_master_key(&mut self, new: &AesKey, version: u8) -> Result<()> {
        if self.authenticated_key() != Some(0) {
            return Err(Error::NotAuthenticated);
        }
        // Key number 0 with the key type in bits 7-6 (10 = AES).
        let key_no = 0x80;
        match self.secure_channel() {
            Some(SecureChannel::Ev2) => {
                let mut data = zeroize::Zeroizing::new(new.0.to_vec());
                data.push(version);
                self.secure(
                    crate::commands::cmd::CHANGE_KEY,
                    &[key_no],
                    &data,
                    CommMode::Full,
                    RespKind::EndsSession,
                )?;
            }
            _ => {
                let block = self.ev1_block().unwrap_or(crypto::BLOCK);
                let mut data = zeroize::Zeroizing::new(new.0.to_vec());
                data.push(version);
                let mut c = zeroize::Zeroizing::new(vec![crate::commands::cmd::CHANGE_KEY, key_no]);
                c.extend_from_slice(&data);
                data.extend_from_slice(&crypto::crc32(&c).to_le_bytes());
                while data.len() % block != 0 {
                    data.push(0);
                }
                self.secure_ev1(
                    crate::commands::cmd::CHANGE_KEY,
                    &[key_no],
                    &[],
                    Some(data.to_vec()),
                    CommMode::Full,
                    RespKind::EndsSession,
                    None,
                )?;
            }
        }
        self.clear_session();
        Ok(())
    }

    /// `ChangeKeySettings` at card level (needs a PICC master key session).
    pub fn picc_change_key_settings(&mut self, ks: KeySettings) -> Result<()> {
        if self.authenticated_key() != Some(0) {
            return Err(Error::NotAuthenticated);
        }
        self.secure(
            cmd::CHANGE_KEY_SETTINGS,
            &[],
            &[ks.0],
            CommMode::Full,
            RespKind::Secured,
        )?;
        Ok(())
    }

    /// Switch the card to random UIDs (anti-collision answers a new random ID
    /// every time). **Cannot be undone.** Needs a PICC master key session.
    pub fn picc_enable_random_uid(&mut self) -> Result<()> {
        if self.authenticated_key() != Some(0) {
            return Err(Error::NotAuthenticated);
        }
        // SetConfiguration option 0x00: bit 1 = random ID, bit 0 = disable FormatPICC.
        self.secure(
            cmd::SET_CONFIGURATION,
            &[0x00],
            &[0x02],
            CommMode::Full,
            RespKind::Secured,
        )?;
        Ok(())
    }

    /// The real UID (also with random UIDs). Needs an authenticated session.
    pub fn get_card_uid(&mut self) -> Result<Vec<u8>> {
        if self.authenticated_key().is_none() {
            return Err(Error::NotAuthenticated);
        }
        let expected = if self.secure_channel() == Some(SecureChannel::Ev1) {
            Some(7)
        } else {
            None
        };
        self.secure_ex(
            cmd::GET_CARD_UID,
            &[],
            &[],
            CommMode::Full,
            RespKind::Secured,
            expected,
        )
    }

    /// `FormatPICC`: delete all applications and reclaim the memory. Needs a
    /// PICC master key session.
    pub fn format_picc(&mut self) -> Result<()> {
        if self.authenticated_key() != Some(0) {
            return Err(Error::NotAuthenticated);
        }
        self.maced(cmd::FORMAT_PICC, &[])?;
        Ok(())
    }

    /// NXP originality signature (EV2/EV3; 56 bytes). Read without a session.
    pub fn read_signature(&mut self) -> Result<Vec<u8>> {
        // Unlike other commands, Read_Sig reports success as status 0x90
        // (seen on EV3; the proxmark3 client expects the same).
        let (st, data) = self.exchange(cmd::READ_SIG, &[0x00])?;
        match st {
            0x90 | 0x00 => Ok(data),
            _ => Err(Error::Status { sw1: 0x91, sw2: st }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_settings_bits() {
        let f = KeySettings::FACTORY;
        assert!(
            f.master_key_changeable()
                && f.free_directory_list()
                && f.free_create()
                && f.changeable()
        );
        let k = f.with(0x02, false);
        assert_eq!(k.0, 0x0D);
        assert!(!k.free_directory_list());
    }

    #[test]
    fn picc_key_parsing() {
        assert!(
            matches!(PiccKey::from_hex("00000000 00000000", false), Some(PiccKey::Tdes(k)) if k.is_single_des())
        );
        assert!(matches!(
            PiccKey::from_hex(&"11".repeat(16), true),
            Some(PiccKey::Aes(_))
        ));
        assert!(PiccKey::from_hex("123", false).is_none());
        assert!(PiccKey::from_hex(&"11".repeat(8), true).is_none());
    }

    #[test]
    fn originality_rejects_garbage() {
        assert_eq!(
            verify_originality(&[4, 1, 2, 3, 4, 5, 6], &[0; 56]),
            Originality::NotAvailable
        );
        assert_eq!(
            verify_originality(&[4, 1, 2, 3, 4, 5, 6], &[1; 56]),
            Originality::Unverified
        );
    }

    use crate::Desfire;
    use crate::mock::MockCard;

    fn flow(card: MockCard, ev1: bool) {
        let mut d = Desfire::new(card);
        let factory = PiccKey::from_hex(&"00".repeat(16), false).unwrap();
        let new_key = AesKey([0x5A; 16]);

        // Factory state, readable without the key.
        assert_eq!(
            d.picc_key_settings().unwrap(),
            (KeySettings::FACTORY, PiccKeyType::Tdes)
        );
        assert!(
            !d.card_report(&[0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66])
                .unwrap()
                .hidden
        );

        // Factory key (Triple DES via AuthenticateISO) -> AES.
        assert_eq!(d.picc_authenticate(&factory).unwrap(), SecureChannel::Ev1);
        assert_eq!(d.picc_key_settings().unwrap().1, PiccKeyType::Tdes);
        d.picc_change_master_key(&new_key, 1).unwrap();
        assert_eq!(
            d.authenticated_key(),
            None,
            "session ends after changing the PICC key"
        );
        assert!(
            d.picc_authenticate(&factory).is_err(),
            "old factory key no longer works"
        );

        // New AES key: EV2 on EV2/EV3, EV1-AES on EV1.
        let aes = PiccKey::Aes(new_key.clone());
        let ch = d.picc_authenticate(&aes).unwrap();
        assert_eq!(
            ch,
            if ev1 {
                SecureChannel::Ev1
            } else {
                SecureChannel::Ev2
            }
        );
        assert_eq!(d.picc_key_settings().unwrap().1, PiccKeyType::Aes);

        // Hide the directory: listing needs the PICC key now.
        let hidden = KeySettings::FACTORY.with(0x02, false);
        d.picc_change_key_settings(hidden).unwrap();
        d.select_application(crate::Aid::PICC).unwrap();
        assert!(
            d.get_application_ids().is_err(),
            "directory hidden without the PICC key"
        );
        d.picc_authenticate(&aes).unwrap();
        assert!(d.get_application_ids().unwrap().is_empty());

        // Hidden settings (issue #28): the report says so instead of
        // showing defaults, the key type is found by trying, and the key
        // reads settings and applications.
        let uid = [0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let hex_key = "5A".repeat(16);
        let r = d.card_report(&uid).unwrap();
        assert!(r.hidden && r.key_settings.is_none() && r.applications.is_none());
        assert!(matches!(
            d.picc_authenticate_hex(&hex_key).unwrap(),
            PiccKey::Aes(_)
        ));
        let r = d.card_report_with_key(&uid, &hex_key).unwrap();
        assert_eq!(r.key_settings.unwrap(), (hidden, PiccKeyType::Aes));
        assert!(r.applications.unwrap().is_empty());
        assert!(matches!(
            d.picc_authenticate_hex(&"00".repeat(16)),
            Err(Error::Status { sw2: 0xAE, .. })
        ));
        assert!(d.picc_authenticate_hex("12").is_err(), "too short");
        d.picc_authenticate(&aes).unwrap();

        // Real UID, random UID, format.
        assert_eq!(
            d.get_card_uid().unwrap(),
            vec![0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66]
        );
        d.picc_enable_random_uid().unwrap();
        d.create_application(crate::Aid(0x123456), 0x0B, 1).unwrap();
        d.picc_authenticate(&aes).unwrap();
        d.format_picc().unwrap();
        d.picc_authenticate(&aes).unwrap();
        assert!(
            d.get_application_ids().unwrap().is_empty(),
            "format removed the app"
        );
        let card = d.into_inner();
        assert!(card.random_uid && card.picc_key_is_aes());
    }

    #[test]
    fn picc_flow_ev3() {
        flow(MockCard::new(8192), false);
    }

    #[test]
    fn picc_flow_ev1() {
        flow(MockCard::new_ev1(8192), true);
    }
}
