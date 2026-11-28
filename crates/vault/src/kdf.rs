//! Key derivation: Argon2id for passwords, HKDF-SHA256 for everything else.

use desfire::AesKey;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::Error;
use crate::secmem::Locked;

/// Argon2id cost parameters, stored with each password slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory in KiB.
    pub m_kib: u32,
    /// Iterations.
    pub t: u32,
    /// Parallelism.
    pub p: u32,
}

impl Argon2Params {
    /// Default for new slots: 256 MiB, 3 passes (about 1 s on a laptop).
    pub const DEFAULT: Self = Self {
        m_kib: 256 * 1024,
        t: 3,
        p: 1,
    };
    /// Lower bound enforced when reading a card. Stops an attacker from
    /// writing weakened parameters to the card and having them used.
    pub const MINIMUM: Self = Self {
        m_kib: 64 * 1024,
        t: 2,
        p: 1,
    };
    /// Upper bound, so a manipulated card cannot make us allocate absurd memory.
    pub const MAXIMUM_M_KIB: u32 = 4 * 1024 * 1024;

    pub fn check(&self) -> Result<(), Error> {
        let min = Self::MINIMUM;
        if self.m_kib < min.m_kib || self.t < min.t || self.p < min.p {
            return Err(Error::WeakKdf);
        }
        if self.m_kib > Self::MAXIMUM_M_KIB || self.t > 64 || self.p > 16 {
            return Err(Error::Format("KDF parameters out of range"));
        }
        Ok(())
    }
}

/// Argon2id(password, salt) -> 32 bytes in locked memory.
pub fn argon2id(password: &[u8], salt: &[u8], params: Argon2Params) -> Result<Locked, Error> {
    params.check()?;
    let p = argon2::Params::new(params.m_kib, params.t, params.p, Some(32))
        .map_err(|_| Error::Format("invalid Argon2 parameters"))?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, p);
    let mut out = Locked::new(32);
    a.hash_password_into(password, salt, out.as_mut())
        .map_err(|_| Error::Format("Argon2 failed"))?;
    Ok(out)
}

/// Salt for PICC master keys derived from a password (see DESIGN.md,
/// "PICC-Key aus einem Passwort"). Fixed, not the UID: with a random UID the
/// real UID can only be read after authenticating.
pub const PICC_SALT: &[u8] = b"DESFireVault PICC master key v1";
/// Argon2id cost of the PICC derivation (= the vault password default).
pub const PICC_PARAMS: Argon2Params = Argon2Params::DEFAULT;
/// Shortest password accepted for a PICC master key.
pub const PICC_MIN_PASSWORD: usize = 12;

/// The AES-128 PICC master key for `password`:
/// Argon2id v1.3, m = 262144 KiB, t = 3, p = 1, salt = [`PICC_SALT`],
/// 16-byte output; the password as UTF-8 bytes exactly as typed.
pub fn picc_key_from_password(password: &str) -> Result<Zeroizing<[u8; 16]>, Error> {
    if password.chars().count() < PICC_MIN_PASSWORD {
        return Err(Error::Invalid(format!(
            "a PICC password needs at least {PICC_MIN_PASSWORD} characters"
        )));
    }
    let k = PICC_PARAMS;
    let p = argon2::Params::new(k.m_kib, k.t, k.p, Some(16))
        .map_err(|_| Error::Format("invalid Argon2 parameters"))?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, p);
    let mut out = Zeroizing::new([0u8; 16]);
    a.hash_password_into(password.as_bytes(), PICC_SALT, &mut out[..])
        .map_err(|_| Error::Format("Argon2 failed"))?;
    Ok(out)
}

/// HKDF-SHA256 extract+expand into `out`.
pub fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) {
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, out)
        .expect("HKDF output length is valid");
}

/// Keys derived from the vault's data encryption key (DEK).
pub struct VaultKeys {
    /// XChaCha20-Poly1305 key for the entry list.
    pub body: Locked,
    /// DESFire application master key (key 0).
    pub app: AesKey,
    /// DESFire read key (key 1).
    pub read: AesKey,
    /// DESFire write key (key 2).
    pub write: AesKey,
}

impl VaultKeys {
    pub fn derive(dek: &Locked, vault_id: &[u8; 16]) -> Self {
        let aes = |label: &[u8]| {
            let mut k = Zeroizing::new([0u8; 16]);
            hkdf(dek.as_ref(), vault_id, label, &mut *k);
            AesKey(*k)
        };
        let mut body = Locked::new(32);
        hkdf(dek.as_ref(), vault_id, b"DFV1 body", body.as_mut());
        Self {
            body,
            app: aes(b"DFV1 card key 0 (app master)"),
            read: aes(b"DFV1 card key 1 (read)"),
            write: aes(b"DFV1 card key 2 (write)"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weak_params_rejected() {
        let weak = Argon2Params {
            m_kib: 1024,
            t: 1,
            p: 1,
        };
        assert!(matches!(
            argon2id(b"pw", &[0; 16], weak),
            Err(Error::WeakKdf)
        ));
        let huge = Argon2Params {
            m_kib: u32::MAX,
            t: 3,
            p: 1,
        };
        assert!(huge.check().is_err());
    }

    #[test]
    fn argon2id_deterministic() {
        let p = Argon2Params::MINIMUM;
        let a = argon2id(b"correct horse", b"0123456789abcdef", p).unwrap();
        let b = argon2id(b"correct horse", b"0123456789abcdef", p).unwrap();
        let c = argon2id(b"correct horsf", b"0123456789abcdef", p).unwrap();
        assert_eq!(a.as_ref(), b.as_ref());
        assert_ne!(a.as_ref(), c.as_ref());
    }

    #[test]
    fn vault_keys_distinct() {
        let dek = Locked::from_slice(&[7u8; 32]);
        let k = VaultKeys::derive(&dek, &[1; 16]);
        assert_ne!(k.app.0, k.read.0);
        assert_ne!(k.read.0, k.write.0);
        let k2 = VaultKeys::derive(&dek, &[2; 16]);
        assert_ne!(k.app.0, k2.app.0, "vault id must separate key spaces");
    }

    const PICC_VECTOR: &str = "C9BCED66A8F0561231A3238CE3827ABC";

    #[test]
    fn picc_key_from_password_vector() {
        // Test vector for other tools (DESIGN.md, "PICC-Key aus einem Passwort").
        let k = picc_key_from_password("correct horse battery staple").unwrap();
        let hex: String = k.iter().map(|b| format!("{b:02X}")).collect();
        assert_eq!(hex, PICC_VECTOR);
        assert!(picc_key_from_password("short").is_err());
        // Exactly as typed: a trailing space is a different key.
        let k2 = picc_key_from_password("correct horse battery staple ").unwrap();
        assert_ne!(&k[..], &k2[..]);
    }
}
