//! Recovery key: 160 random bits, shown once as `XXXX-XXXX-...`.
//!
//! Encoding: 20 random bytes + 2 checksum bytes (SHA-256 prefix) in base32
//! (RFC 4648 alphabet A–Z, 2–7), 36 characters in 9 groups of 4. The checksum
//! catches typos before an unlock attempt. When typing it back, `0`, `1` and
//! `8` are accepted for `O`, `I` and `B`, and case and separators are ignored.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::Error;
use crate::secmem::{Locked, getrandom_fill};

pub const SECRET_LEN: usize = 20;
const GROUPS: usize = 9;

/// A recovery key in locked memory.
pub struct RecoveryKey(Locked);

impl RecoveryKey {
    pub fn generate() -> Self {
        let mut l = Locked::new(SECRET_LEN);
        getrandom_fill(l.as_mut());
        Self(l)
    }

    pub fn secret(&self) -> &[u8] {
        self.0.as_ref()
    }

    fn checksum(secret: &[u8]) -> [u8; 2] {
        let d = Sha256::digest([b"DFV1 recovery checksum".as_slice(), secret].concat());
        [d[0], d[1]]
    }

    /// Display form, e.g. `ABCD-EFGH-...` (9 groups).
    pub fn display(&self) -> Zeroizing<String> {
        let mut raw = Zeroizing::new(self.secret().to_vec());
        raw.extend_from_slice(&Self::checksum(self.secret()));
        let enc = Zeroizing::new(data_encoding::BASE32_NOPAD.encode(&raw));
        let mut out = Zeroizing::new(String::with_capacity(GROUPS * 5));
        for (i, c) in enc.chars().enumerate() {
            if i > 0 && i % 4 == 0 {
                out.push('-');
            }
            out.push(c);
        }
        out
    }

    /// The `n`-th group (1-based), for the confirmation question.
    pub fn group(&self, n: usize) -> Option<String> {
        self.display()
            .split('-')
            .nth(n.checked_sub(1)?)
            .map(str::to_string)
    }

    /// Parse user input back into a key. Typos are caught by the checksum.
    pub fn parse(input: &str) -> Result<Self, Error> {
        let norm: Zeroizing<String> = Zeroizing::new(
            input
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .map(|c| match c.to_ascii_uppercase() {
                    '0' => 'O',
                    '1' => 'I',
                    '8' => 'B',
                    u => u,
                })
                .collect(),
        );
        let raw = Zeroizing::new(
            data_encoding::BASE32_NOPAD
                .decode(norm.as_bytes())
                .map_err(|_| Error::RecoveryKeyInvalid)?,
        );
        if raw.len() != SECRET_LEN + 2 {
            return Err(Error::RecoveryKeyInvalid);
        }
        let (secret, sum) = raw.split_at(SECRET_LEN);
        if Self::checksum(secret) != sum {
            return Err(Error::RecoveryKeyInvalid);
        }
        Ok(Self(Locked::from_slice(secret)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_typos() {
        let k = RecoveryKey::generate();
        let shown = k.display();
        assert_eq!(shown.split('-').count(), 9);
        assert_eq!(shown.len(), 36 + 8);

        let back = RecoveryKey::parse(&shown.to_lowercase().replace('-', " ")).unwrap();
        assert_eq!(back.secret(), k.secret());

        // Change one character: checksum must catch it.
        let mut bad: Vec<char> = shown.chars().collect();
        bad[0] = if bad[0] == 'A' { 'B' } else { 'A' };
        let bad: String = bad.into_iter().collect();
        assert!(RecoveryKey::parse(&bad).is_err());
        assert!(RecoveryKey::parse("ABCD").is_err());
        assert_eq!(k.group(3).unwrap().len(), 4);
    }
}
