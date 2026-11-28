//! Parsing of the `GetVersion` response.

use crate::{Error, Result};

/// One of the two 7-byte blocks (hardware, software) of `GetVersion`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionBlock {
    pub vendor: u8,
    pub kind: u8,
    pub subtype: u8,
    pub major: u8,
    pub minor: u8,
    /// Storage size code: `2^(n >> 1)` bytes; if bit 0 is set the real size
    /// lies between that and the next power of two.
    pub storage: u8,
    pub protocol: u8,
}

impl VersionBlock {
    fn parse(b: &[u8]) -> Self {
        Self {
            vendor: b[0],
            kind: b[1],
            subtype: b[2],
            major: b[3],
            minor: b[4],
            storage: b[5],
            protocol: b[6],
        }
    }
}

/// One line of [`CardVersion::features`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Feature {
    pub name: &'static str,
    /// The chip generation offers it.
    pub available: bool,
    /// DESFireVault makes use of it.
    pub used: bool,
    pub note: &'static str,
}

/// Result of `GetVersion` (28 bytes on the wire).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardVersion {
    pub hw: VersionBlock,
    pub sw: VersionBlock,
    pub uid: Vec<u8>,
    pub batch: [u8; 5],
    /// BCD-coded calendar week.
    pub production_week: u8,
    /// BCD-coded year (20xx).
    pub production_year: u8,
}

impl CardVersion {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() < 28 {
            return Err(Error::Malformed("GetVersion response too short"));
        }
        let mut batch = [0u8; 5];
        batch.copy_from_slice(&raw[21..26]);
        Ok(Self {
            hw: VersionBlock::parse(&raw[0..7]),
            sw: VersionBlock::parse(&raw[7..14]),
            uid: raw[14..21].to_vec(),
            batch,
            production_week: raw[26],
            production_year: raw[27],
        })
    }

    /// Product generation derived from the hardware major version.
    pub fn generation(&self) -> &'static str {
        if self.hw.vendor != 0x04 {
            return "unknown (not NXP)";
        }
        match (self.hw.kind, self.hw.major) {
            (0x01, 0x00) => "EV0 (MF3ICD40, insecure: do not use)",
            (0x01, 0x01) => "EV1",
            (0x01, 0x12) => "EV2",
            (0x01, 0x22) => "EV2 XL",
            (0x01, 0x33) => "EV3",
            (0x08, _) => "DESFire Light",
            (0x81, _) => "DESFire (smartcard/implant variant)",
            _ => "unknown DESFire variant",
        }
    }

    /// Whether the card supports `AuthenticateEV2First` and EV2 secure messaging.
    pub fn supports_ev2_secure_messaging(&self) -> bool {
        self.hw.vendor == 0x04 && self.hw.major >= 0x12
    }

    /// Security caveats of this card generation, for display before use.
    /// Empty for EV2/EV3. Shared by CLI and GUI so both say the same.
    pub fn security_notes(&self) -> Vec<&'static str> {
        if self.hw.vendor == 0x04 && self.hw.kind == 0x01 && self.hw.major == 0x00 {
            return vec![
                "Original MIFARE DESFire (EV0, MF3ICD40): its protection was broken by published \
                 side-channel attacks. DESFireVault refuses to use it.",
            ];
        }
        if self.supports_ev2_secure_messaging() {
            return vec![];
        }
        vec![
            "This chip has no EV2 secure messaging, so DESFireVault falls back to the older \
             EV1 scheme (still AES-128).",
            "No command counter: EV1 chains the messages of a session only through a running \
             MAC. EV2/EV3 also bind every message to a counter and a transaction ID, which \
             protects better against replayed, reordered or dropped commands.",
            "Weaker session keys: EV1 builds them from 8 random bytes per side; EV2/EV3 derive \
             them with AES-CMAC from 32 random bytes.",
            "Older chip generation, certified to Common Criteria EAL4+ (EV2/EV3: EAL5+).",
            "Your secrets themselves stay encrypted by DESFireVault (XChaCha20-Poly1305 with a \
             key from your unlock method). These points weaken the protection of the card and \
             its radio link, not the encryption of the secrets.",
        ]
    }

    /// Feature table of this card generation: what the chip offers and what
    /// DESFireVault uses of it. Shared by CLI and GUI.
    pub fn features(&self) -> Vec<Feature> {
        let generation_no = if self.hw.vendor != 0x04 {
            0
        } else {
            match self.hw.major {
                0x00 => 0,
                0x01 => 1,
                0x12 | 0x22 => 2,
                m if m >= 0x30 => 3,
                _ => 0,
            }
        };
        let f = |name, min: u8, used, note| Feature {
            name,
            available: generation_no >= min && generation_no > 0,
            used: used && generation_no >= min,
            note,
        };
        vec![
            f("AES-128 keys", 1, true, "card and application keys"),
            f(
                "EV1 secure messaging (running MAC)",
                1,
                generation_no == 1,
                "fallback on EV1 cards",
            ),
            f(
                "EV2 secure messaging (command counter + transaction ID)",
                2,
                true,
                "protects every command against replay and reordering",
            ),
            f(
                "Backup data files with transactions",
                1,
                true,
                "atomic, tear-proof writes of header and entries",
            ),
            f(
                "NXP originality signature",
                2,
                true,
                "checked in the card info",
            ),
            f(
                "Random UID",
                1,
                false,
                "optional card setting (irreversible)",
            ),
            f(
                "Transaction MAC files",
                2,
                false,
                "proof of transactions for payment systems",
            ),
            f(
                "Multiple key sets / key rolling",
                2,
                false,
                "not needed: the vault rewraps its own keys",
            ),
            f("Delegated applications", 2, false, "for card issuers"),
            f(
                "Virtual card / proximity check",
                2,
                false,
                "against relay attacks in access systems",
            ),
            f(
                "Secure Dynamic Messaging (SUN / SDM)",
                3,
                false,
                "tap-to-verify URLs",
            ),
            f(
                "Transaction timer",
                3,
                false,
                "limits how long a transaction may take",
            ),
        ]
    }

    /// Common Criteria certification level of the generation, if known.
    pub fn certification(&self) -> Option<&'static str> {
        if self.hw.vendor != 0x04 {
            return None;
        }
        match self.hw.major {
            0x01 => Some("Common Criteria EAL4+"),
            0x12 | 0x22 | 0x33 => Some("Common Criteria EAL5+"),
            _ => None,
        }
    }

    /// Nominal user memory in bytes, if the size is exact.
    pub fn storage_bytes(&self) -> Option<u32> {
        let s = self.hw.storage;
        if s & 1 == 0 {
            1u32.checked_shl(u32::from(s >> 1))
        } else {
            None
        }
    }
}
