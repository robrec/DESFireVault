//! Vault entries, their plausibility checks and the confirmation quiz.
//!
//! Body (card file 01, encrypted by the card *and* by us):
//! ```text
//! len u16 | nonce [24] | XChaCha20-Poly1305(K_body, plaintext, aad)
//! plaintext: version u8 | next_id u32 | n u16 | entry*
//! entry:     kind u8 | id u32 | created u64 | label_len u8 | label | len u16 | payload
//! ```

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::Error;
use crate::header::{MAGIC, Reader};
use crate::secmem::{Locked, getrandom_fill};

const BODY_VERSION: u8 = 1;
pub const MAX_LABEL: usize = 64;

/// What kind of secret an entry holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// BIP39 mnemonic, stored as its entropy (16–32 bytes, English list).
    Bip39,
    /// BIP39 passphrase ("25th word").
    Bip39Passphrase,
    /// Any text: passphrase, password, PIN, note.
    Text,
    /// OpenSSH private key (text).
    SshKey,
}

impl Kind {
    fn code(self) -> u8 {
        match self {
            Kind::Bip39 => 1,
            Kind::Bip39Passphrase => 2,
            Kind::Text => 3,
            Kind::SshKey => 4,
        }
    }

    fn from_code(c: u8) -> Result<Self, Error> {
        Ok(match c {
            1 => Kind::Bip39,
            2 => Kind::Bip39Passphrase,
            3 => Kind::Text,
            4 => Kind::SshKey,
            _ => return Err(Error::Format("unknown entry type")),
        })
    }

    pub fn label(self) -> &'static str {
        match self {
            Kind::Bip39 => "BIP39 seed",
            Kind::Bip39Passphrase => "BIP39 passphrase",
            Kind::Text => "text",
            Kind::SshKey => "SSH key",
        }
    }
}

/// Entry metadata (safe to show in a list).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    pub id: u32,
    pub kind: Kind,
    pub label: String,
    /// Unix time of creation.
    pub created: u64,
}

/// Plaintext entry list, only alive while encoding/decoding.
pub(crate) struct Plain {
    pub next_id: u32,
    pub entries: Vec<(Meta, Zeroizing<Vec<u8>>)>,
    /// Slot fingerprint -> KEK of that slot, so the unlocked vault can
    /// re-wrap every slot (two-factor on/off) without its factor. Optional
    /// trailing section: older bodies end after the entries.
    pub keks: Vec<([u8; 32], Zeroizing<[u8; 32]>)>,
    /// Slot fingerprint -> name the user gave (e.g. "YubiKey blue").
    /// Optional trailing section after the KEK table.
    pub names: Vec<([u8; 32], String)>,
    /// Vault options ([`FLAG_OFFLINE`]). Optional trailing byte after the
    /// names; older versions ignore it (and drop it when they save).
    pub flags: u8,
    /// Ids of SSH key entries to load into the SSH agent while the vault is
    /// open and the card is on the reader. Optional section after `flags`.
    pub agent: Vec<u32>,
}

/// Option: take the network down while the vault is open.
pub const FLAG_OFFLINE: u8 = 0x01;

/// Longest slot name in bytes.
pub const MAX_SLOT_NAME: usize = 32;

impl Plain {
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut o = Zeroizing::new(vec![BODY_VERSION]);
        o.extend_from_slice(&self.next_id.to_le_bytes());
        o.extend_from_slice(&(self.entries.len() as u16).to_le_bytes());
        for (m, payload) in &self.entries {
            o.push(m.kind.code());
            o.extend_from_slice(&m.id.to_le_bytes());
            o.extend_from_slice(&m.created.to_le_bytes());
            o.push(m.label.len() as u8);
            o.extend_from_slice(m.label.as_bytes());
            o.extend_from_slice(&(payload.len() as u16).to_le_bytes());
            o.extend_from_slice(payload);
        }
        o.push(self.keks.len() as u8);
        for (fp, kek) in &self.keks {
            o.extend_from_slice(fp);
            o.extend_from_slice(&kek[..]);
        }
        o.push(self.names.len() as u8);
        for (fp, name) in &self.names {
            o.extend_from_slice(fp);
            o.push(name.len() as u8);
            o.extend_from_slice(name.as_bytes());
        }
        if self.flags != 0 || !self.agent.is_empty() {
            o.push(self.flags);
        }
        if !self.agent.is_empty() {
            o.push(self.agent.len() as u8);
            for id in &self.agent {
                o.extend_from_slice(&id.to_le_bytes());
            }
        }
        o
    }

    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader { b };
        if r.u8()? != BODY_VERSION {
            return Err(Error::Format("unsupported body version"));
        }
        let next_id = r.u32()?;
        let n = r.u16()?;
        let mut entries = Vec::with_capacity(usize::from(n));
        for _ in 0..n {
            let kind = Kind::from_code(r.u8()?)?;
            let id = r.u32()?;
            let created = r.u64()?;
            let ll = usize::from(r.u8()?);
            let label = String::from_utf8(r.take(ll)?.to_vec())
                .map_err(|_| Error::Format("label not UTF-8"))?;
            let pl = usize::from(r.u16()?);
            let payload = Zeroizing::new(r.take(pl)?.to_vec());
            entries.push((
                Meta {
                    id,
                    kind,
                    label,
                    created,
                },
                payload,
            ));
        }
        let mut keks = Vec::new();
        if !r.b.is_empty() {
            for _ in 0..r.u8()? {
                let fp: [u8; 32] = r.array()?;
                let kek = Zeroizing::new(r.array::<32>()?);
                keks.push((fp, kek));
            }
        }
        let mut names = Vec::new();
        if !r.b.is_empty() {
            for _ in 0..r.u8()? {
                let fp: [u8; 32] = r.array()?;
                let n = usize::from(r.u8()?);
                let name = String::from_utf8(r.take(n)?.to_vec())
                    .map_err(|_| Error::Format("slot name not UTF-8"))?;
                names.push((fp, name));
            }
        }
        let flags = if r.b.is_empty() { 0 } else { r.u8()? };
        let mut agent = Vec::new();
        if !r.b.is_empty() {
            for _ in 0..r.u8()? {
                agent.push(r.u32()?);
            }
        }
        Ok(Self {
            next_id,
            entries,
            keks,
            names,
            flags,
            agent,
        })
    }
}

fn body_aad(vault_id: &[u8; 16]) -> Vec<u8> {
    [MAGIC.as_slice(), b" body", vault_id].concat()
}

/// Encrypt the body for the card: `len | nonce | ciphertext`.
pub(crate) fn seal_body(key: &Locked, vault_id: &[u8; 16], plain: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 24];
    getrandom_fill(&mut nonce);
    let ct = XChaCha20Poly1305::new_from_slice(key.as_ref())
        .expect("32-byte key")
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plain,
                aad: &body_aad(vault_id),
            },
        )
        .expect("encryption cannot fail");
    let mut out = Vec::with_capacity(2 + 24 + ct.len());
    out.extend_from_slice(&((24 + ct.len()) as u16).to_le_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

/// Length of a sealed body from its 2-byte prefix.
pub(crate) fn sealed_len(prefix: &[u8]) -> usize {
    2 + usize::from(u16::from_le_bytes([prefix[0], prefix[1]]))
}

pub(crate) fn open_body(
    key: &Locked,
    vault_id: &[u8; 16],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if sealed.len() < 2 + 24 + 16 || sealed_len(sealed) != sealed.len() {
        return Err(Error::Format("body length"));
    }
    let nonce = &sealed[2..26];
    XChaCha20Poly1305::new_from_slice(key.as_ref())
        .expect("32-byte key")
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: &sealed[26..],
                aad: &body_aad(vault_id),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Corrupt)
}

// ---- BIP39 -------------------------------------------------------------------

/// The English BIP39 word list.
pub fn bip39_words() -> &'static [&'static str; 2048] {
    bip39::Language::English.word_list()
}

/// Words starting with `prefix` (for type-ahead; 4 letters are always unique).
pub fn bip39_suggest(prefix: &str) -> Vec<&'static str> {
    let p = prefix.trim().to_lowercase();
    if p.is_empty() {
        return vec![];
    }
    bip39_words()
        .iter()
        .copied()
        .filter(|w| w.starts_with(&p))
        .take(8)
        .collect()
}

/// Validate a mnemonic (word count, words, checksum) and return its entropy.
pub fn bip39_parse(words: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let norm = Zeroizing::new(
        words
            .split_whitespace()
            .map(str::to_lowercase)
            .collect::<Vec<_>>()
            .join(" "),
    );
    let n = norm.split(' ').count();
    if ![12, 15, 18, 21, 24].contains(&n) {
        return Err(Error::Invalid(format!(
            "a BIP39 seed has 12, 15, 18, 21 or 24 words, not {n}"
        )));
    }
    for (i, w) in norm.split(' ').enumerate() {
        if bip39::Language::English.find_word(w).is_none() {
            return Err(Error::Invalid(format!(
                "word {} is not in the BIP39 word list",
                i + 1
            )));
        }
    }
    let m =
        bip39::Mnemonic::parse_in_normalized(bip39::Language::English, &norm).map_err(|_| {
            Error::Invalid("checksum does not match: a word is wrong or in the wrong place".into())
        })?;
    Ok(Zeroizing::new(m.to_entropy()))
}

/// Words of a stored BIP39 entry.
pub fn bip39_words_of(entropy: &[u8]) -> Result<Zeroizing<Vec<String>>, Error> {
    let m = bip39::Mnemonic::from_entropy_in(bip39::Language::English, entropy)
        .map_err(|_| Error::Format("stored BIP39 entropy invalid"))?;
    Ok(Zeroizing::new(m.words().map(str::to_string).collect()))
}

/// One multiple-choice control question.
#[derive(Debug, Clone)]
pub struct Question {
    /// 1-based position asked for.
    pub position: usize,
    pub options: Vec<String>,
    /// Index into `options` of the right answer.
    pub answer: usize,
}

fn rand_below(n: usize) -> usize {
    let mut b = [0u8; 8];
    getrandom_fill(&mut b);
    (u64::from_le_bytes(b) % n as u64) as usize
}

/// `count` questions "which word is at position n?" with `choices` options.
pub fn bip39_quiz(words: &[String], count: usize, choices: usize) -> Vec<Question> {
    let list = bip39_words();
    let mut positions: Vec<usize> = (0..words.len()).collect();
    let mut qs = Vec::new();
    for _ in 0..count.min(words.len()) {
        let pos = positions.swap_remove(rand_below(positions.len()));
        let right = words[pos].clone();
        let mut opts = vec![right.clone()];
        while opts.len() < choices {
            let w = list[rand_below(2048)].to_string();
            if !opts.contains(&w) && !words.contains(&w) {
                opts.push(w);
            }
        }
        // Shuffle (Fisher-Yates).
        for i in (1..opts.len()).rev() {
            opts.swap(i, rand_below(i + 1));
        }
        let answer = opts.iter().position(|o| *o == right).unwrap();
        qs.push(Question {
            position: pos + 1,
            options: opts,
            answer,
        });
    }
    qs
}

// ---- other plausibility checks -----------------------------------------------------

/// What [`ssh_key_info`] found in an OpenSSH private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKeyInfo {
    /// e.g. `ssh-ed25519`
    pub key_type: String,
    /// Protected by its own passphrase (cipher other than `none`).
    pub encrypted: bool,
    /// Public key blob of the (first) key, stored unencrypted in the file:
    /// what the SSH agent lists and removes it by.
    pub public: Vec<u8>,
}

/// Plausibility check of an OpenSSH private key: walks the whole structure
/// (all length fields, nothing left over; for keys without a passphrase also
/// the two check numbers and the padding).
pub fn ssh_key_check(text: &str) -> Result<(), Error> {
    ssh_key_info(text).map(|_| ())
}

pub fn ssh_key_info(text: &str) -> Result<SshKeyInfo, Error> {
    let bad = |m: &str| Error::Invalid(format!("not a valid OpenSSH private key: {m}"));
    let t = text.trim();
    let begin = "-----BEGIN OPENSSH PRIVATE KEY-----";
    let end = "-----END OPENSSH PRIVATE KEY-----";
    if !(t.starts_with(begin) && t.ends_with(end) && t.len() > begin.len() + end.len()) {
        return Err(Error::Invalid(
            "not an OpenSSH private key (BEGIN/END lines missing)".into(),
        ));
    }
    let b64: String = t[begin.len()..t.len() - end.len()]
        .split_whitespace()
        .collect();
    let raw = Zeroizing::new(data_encoding::BASE64.decode(b64.as_bytes()).map_err(|_| {
        Error::Invalid("key body is not valid base64 (changed or damaged?)".into())
    })?);
    let magic = b"openssh-key-v1\0";
    if !raw.starts_with(magic) {
        return Err(Error::Invalid("unknown OpenSSH key format".into()));
    }
    let mut r = crate::header::Reader {
        b: &raw[magic.len()..],
    };
    let string = |r: &mut crate::header::Reader<'_>| -> Result<Vec<u8>, Error> {
        let n = u32::from_be_bytes(r.array()?) as usize;
        Ok(r.take(n)?.to_vec())
    };
    let mut walk = || -> Result<SshKeyInfo, Error> {
        let cipher = string(&mut r)?;
        let kdf = string(&mut r)?;
        let _kdf_options = string(&mut r)?;
        let n = u32::from_be_bytes(r.array()?);
        if n == 0 || n > 16 {
            return Err(Error::Format("number of keys"));
        }
        let mut key_type = String::new();
        let mut public = Vec::new();
        for i in 0..n {
            let blob = string(&mut r)?;
            let mut br = crate::header::Reader { b: &blob };
            let kt = string(&mut br)?;
            if i == 0 {
                key_type = String::from_utf8(kt).map_err(|_| Error::Format("key type"))?;
                public = blob.clone();
            }
        }
        let private = Zeroizing::new(string(&mut r)?);
        if !r.b.is_empty() {
            return Err(Error::Format("data after the key"));
        }
        let encrypted = cipher != b"none";
        if encrypted {
            if kdf == b"none" || private.len() % 8 != 0 {
                return Err(Error::Format("encrypted part"));
            }
        } else {
            let mut pr = crate::header::Reader { b: &private };
            let c1: [u8; 4] = pr.array()?;
            let c2: [u8; 4] = pr.array()?;
            if c1 != c2 || private.len() % 8 != 0 {
                return Err(Error::Format("check numbers"));
            }
            for _ in 0..n {
                let kt = string(&mut pr)?;
                if kt != key_type.as_bytes() && n == 1 {
                    return Err(Error::Format("key type mismatch"));
                }
                // Key material depends on the type; the padding check below
                // catches a wrong structure all the same.
                match kt.as_slice() {
                    b"ssh-ed25519" => {
                        string(&mut pr)?;
                        string(&mut pr)?;
                    }
                    _ => {
                        return Ok(SshKeyInfo {
                            key_type,
                            encrypted,
                            public,
                        });
                    }
                }
                string(&mut pr)?; // comment
            }
            for (i, b) in pr.b.iter().enumerate() {
                if usize::from(*b) != i + 1 {
                    return Err(Error::Format("padding"));
                }
            }
        }
        Ok(SshKeyInfo {
            key_type,
            encrypted,
            public,
        })
    };
    walk().map_err(|e| match e {
        Error::Format(m) => bad(m),
        _ => bad("truncated or changed"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // BIP39 test vector (Trezor), all-zero 128-bit entropy.
    const ABANDON: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn bip39_roundtrip_and_errors() {
        let e = bip39_parse(ABANDON).unwrap();
        assert_eq!(e.as_slice(), &[0u8; 16]);
        assert_eq!(bip39_words_of(&e).unwrap().join(" "), ABANDON);
        assert!(bip39_parse("  Abandon ABANDON abandon abandon abandon abandon abandon abandon abandon abandon abandon about ").is_ok());

        let bad_sum = ABANDON.replace("about", "abandon");
        assert!(matches!(bip39_parse(&bad_sum), Err(Error::Invalid(m)) if m.contains("checksum")));
        let bad_word = ABANDON.replace("about", "aboutt");
        assert!(matches!(bip39_parse(&bad_word), Err(Error::Invalid(m)) if m.contains("word 12")));
        assert!(bip39_parse("abandon about").is_err());
        assert_eq!(bip39_suggest("abo"), vec!["about", "above"]);
        assert_eq!(bip39_suggest("zoo"), vec!["zoo"]);
    }

    #[test]
    fn quiz_is_answerable() {
        let words: Vec<String> = ABANDON.split(' ').map(String::from).collect();
        let qs = bip39_quiz(&words, 3, 4);
        assert_eq!(qs.len(), 3);
        for q in &qs {
            assert_eq!(q.options.len(), 4);
            assert_eq!(q.options[q.answer], words[q.position - 1]);
        }
        let mut pos: Vec<_> = qs.iter().map(|q| q.position).collect();
        pos.dedup();
        assert_eq!(pos.len(), 3, "positions are distinct");
    }

    #[test]
    fn body_roundtrip_and_tamper() {
        let key = Locked::from_slice(&[3u8; 32]);
        let id = [1u8; 16];
        let p = Plain {
            next_id: 3,
            entries: vec![
                (
                    Meta {
                        id: 1,
                        kind: Kind::Text,
                        label: "wifi".into(),
                        created: 1,
                    },
                    Zeroizing::new(b"pw".to_vec()),
                ),
                (
                    Meta {
                        id: 2,
                        kind: Kind::Bip39,
                        label: "cold".into(),
                        created: 2,
                    },
                    Zeroizing::new(vec![0; 16]),
                ),
            ],
            keks: vec![([7; 32], Zeroizing::new([9; 32]))],
            names: vec![([7; 32], "YubiKey blue".into())],
            flags: FLAG_OFFLINE,
            agent: vec![2],
        };
        let sealed = seal_body(&key, &id, &p.encode());
        let back = Plain::decode(&open_body(&key, &id, &sealed).unwrap()).unwrap();
        assert_eq!(back.next_id, 3);
        assert_eq!(back.entries[0].0.label, "wifi");
        assert_eq!(back.entries[1].1.as_slice(), &[0u8; 16]);
        assert_eq!(back.keks.len(), 1);
        assert_eq!(&back.keks[0].1[..], &[9u8; 32]);
        assert_eq!(back.names[0].1, "YubiKey blue");
        assert_eq!(back.flags, FLAG_OFFLINE);
        assert_eq!(back.agent, vec![2]);
        // An older body without the agent list, the flags, the KEK table
        // and names still decodes.
        let enc = p.encode();
        let back = Plain::decode(&enc[..enc.len() - 5]).unwrap();
        assert_eq!(back.flags, FLAG_OFFLINE);
        assert!(back.agent.is_empty());
        let back = Plain::decode(&enc[..enc.len() - 6]).unwrap();
        assert_eq!(back.flags, 0);
        assert_eq!(back.names.len(), 1);
        let old = &enc[..enc.len() - 5 - 1 - 1 - 64 - 1 - 32 - 1 - 12];
        let back = Plain::decode(old).unwrap();
        assert!(back.keks.is_empty());
        assert_eq!(back.entries.len(), 2);

        let mut t = sealed.clone();
        *t.last_mut().unwrap() ^= 1;
        assert!(matches!(open_body(&key, &id, &t), Err(Error::Corrupt)));
        assert!(open_body(&key, &[2u8; 16], &sealed).is_err());
    }

    // Throwaway keys made for this test only (ssh-keygen -t ed25519).
    const SSH_PLAIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACAYV/mmhGWDSsU2j6BMxO3GVMoUQOY1XS49Ii8uF8QMtAAAAJBIyM6MSMjO\njAAAAAtzc2gtZWQyNTUxOQAAACAYV/mmhGWDSsU2j6BMxO3GVMoUQOY1XS49Ii8uF8QMtA\nAAAECktI2BM18HhkkBOsPPmMpzVrpPgcGoMeH500Xm4SFRFxhX+aaEZYNKxTaPoEzE7cZU\nyhRA5jVdLj0iLy4XxAy0AAAACHRlc3RAZGZ2AQIDBAU=\n-----END OPENSSH PRIVATE KEY-----";
    const SSH_ENCRYPTED: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABDoIiB1AT\n6Y9UZJK3FsyWxhAAAAIAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIGV4GfhcroUgCKE8\nMpqJ8CYximoZWQjN4w5EfBjwwB16AAAAkG0t7bEuSAHU8RMkL5wtDm91+PkI7eODvJiDGU\n9F8qamYRj6hFxNCee+aoHvtM7SKHVf79Fio2xjdqOCGWhNwz9RpLn274fz9nMqGfmCO9N8\n/gXG0ebV+E2lHXKIUh84Yww603zGfBS1jUeVlR4/M6TrijoT/3Bn6iwsFnq0kT3uz/k0qo\nhXELV2n6Hm2QG3vQ==\n-----END OPENSSH PRIVATE KEY-----";

    #[test]
    fn ssh_check() {
        assert!(ssh_key_check("hello").is_err());
        let i = ssh_key_info(SSH_PLAIN).unwrap();
        assert_eq!(i.key_type, "ssh-ed25519");
        assert!(!i.encrypted);
        // Same as `ssh-keygen -y` of this key.
        assert_eq!(
            data_encoding::BASE64.encode(&i.public),
            "AAAAC3NzaC1lZDI1NTE5AAAAIBhX+aaEZYNKxTaPoEzE7cZUyhRA5jVdLj0iLy4XxAy0"
        );
        let i = ssh_key_info(SSH_ENCRYPTED).unwrap();
        assert_eq!(i.key_type, "ssh-ed25519");
        assert!(i.encrypted);
        // Only the magic: refused now.
        let fake = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----";
        assert!(ssh_key_check(fake).is_err());
        // A line missing, a line doubled, foreign characters: refused.
        for key in [SSH_PLAIN, SSH_ENCRYPTED] {
            let lines: Vec<&str> = key.lines().collect();
            let mut missing = lines.clone();
            missing.remove(2);
            assert!(ssh_key_check(&missing.join("\n")).is_err());
            let mut doubled = lines.clone();
            doubled.insert(2, lines[2]);
            assert!(ssh_key_check(&doubled.join("\n")).is_err());
            assert!(ssh_key_check(&key.replacen('A', "\u{e4}", 1)).is_err());
        }
    }
}
