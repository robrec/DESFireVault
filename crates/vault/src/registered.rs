// SPDX-License-Identifier: GPL-3.0-or-later
//! Security keys registered in advance (issue #30): put a key into a vault
//! while it is somewhere else (bank deposit box, family, friends).
//!
//! Registering (key present, once): the key's hmac-secret for a fixed salt
//! `S` gives `K`; `d = HKDF(K)` is a P-256 private key, only its public key
//! `P = d·G` is kept (with credential ID and `S`) - no secret on disk.
//!
//! Adding to a vault (key absent): a fresh ephemeral key `e` per slot,
//! `KEK = HKDF(ECDH(e, P), salt = E, info = "DFV1 kek fido2 registered" ‖ P)`
//! with `E = e·G`; the slot stores `P` and `E` (compressed SEC1).
//!
//! Opening (key present): `K` again from the key, `d` from `K`, `P` must
//! match, `KEK = HKDF(ECDH(d, E), ...)` as above.
//!
//! All vaults with this registered key share `K` (fixed salt): who captures
//! it once can open all of them, not only one - the price of not needing
//! the key at hand. The key itself is still needed to get `K`.

use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{NonZeroScalar, PublicKey};
use zeroize::Zeroizing;

use crate::Error;
use crate::kdf;
use crate::secmem::{Locked, getrandom_fill};

/// The private key `d` from the key's hmac-secret `K`.
fn secret_key(hmac_secret: &[u8]) -> Result<NonZeroScalar, Error> {
    // A 32-byte HKDF output is a valid scalar except with chance ~2^-32;
    // the counter makes the derivation total and deterministic.
    for counter in 0u8..=255 {
        let mut b = Zeroizing::new([0u8; 32]);
        let mut info = b"DFV1 registered key ".to_vec();
        info.push(counter);
        kdf::hkdf(hmac_secret, b"", &info, &mut *b);
        if let Some(d) = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr((*b).into())) {
            return Ok(d);
        }
    }
    Err(Error::Invalid("no key could be derived".into()))
}

fn encode(p: &PublicKey) -> [u8; 33] {
    p.to_sec1_point(true)
        .as_bytes()
        .try_into()
        .expect("compressed P-256 point is 33 bytes")
}

fn decode(b: &[u8; 33]) -> Result<PublicKey, Error> {
    // Rejects points not on the curve and the identity.
    PublicKey::from_sec1_bytes(b).map_err(|_| Error::Format("not a P-256 public key"))
}

/// The public key `P` that belongs to hmac-secret `K` (registering).
pub fn public_key(hmac_secret: &[u8]) -> Result<[u8; 33], Error> {
    let d = secret_key(hmac_secret)?;
    Ok(encode(&PublicKey::from_secret_scalar(&d)))
}

fn kek(shared_x: &[u8], recipient: &[u8; 33], ephemeral: &[u8; 33]) -> Locked {
    let mut info = b"DFV1 kek fido2 registered".to_vec();
    info.extend_from_slice(recipient);
    let mut k = Locked::new(32);
    kdf::hkdf(shared_x, ephemeral, &info, k.as_mut());
    k
}

/// A new slot's KEK for the registered public key `recipient`, without the
/// security key: `(ephemeral public key, KEK)`.
pub fn wrap_for(recipient: &[u8; 33]) -> Result<([u8; 33], Locked), Error> {
    let p = decode(recipient)?;
    let e = loop {
        let mut b = Zeroizing::new([0u8; 32]);
        getrandom_fill(&mut *b);
        if let Some(e) = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr((*b).into())) {
            break e;
        }
    };
    let ephemeral = encode(&PublicKey::from_secret_scalar(&e));
    let z = p256::ecdh::diffie_hellman(e, p.as_affine());
    let shared = Zeroizing::new(z.raw_secret_bytes().to_vec());
    Ok((ephemeral, kek(&shared, recipient, &ephemeral)))
}

/// The slot's KEK from the security key's hmac-secret (opening).
pub fn kek_from_secret(
    hmac_secret: &[u8],
    recipient: &[u8; 33],
    ephemeral: &[u8; 33],
) -> Result<Locked, Error> {
    let d = secret_key(hmac_secret)?;
    if encode(&PublicKey::from_secret_scalar(&d)) != *recipient {
        return Err(Error::WrongFactor);
    }
    let e = decode(ephemeral)?;
    let z = p256::ecdh::diffie_hellman(d, e.as_affine());
    let shared = Zeroizing::new(z.raw_secret_bytes().to_vec());
    Ok(kek(&shared, recipient, ephemeral))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_without_key_open_with_key() {
        let k = [7u8; 32];
        let p = public_key(&k).unwrap();
        let (e, kek_a) = wrap_for(&p).unwrap();
        let kek_b = kek_from_secret(&k, &p, &e).unwrap();
        assert_eq!(kek_a.as_ref(), kek_b.as_ref());
        // Another key's secret does not fit.
        assert!(matches!(
            kek_from_secret(&[8u8; 32], &p, &e),
            Err(Error::WrongFactor)
        ));
        // Every slot gets its own ephemeral key and KEK.
        let (e2, kek_c) = wrap_for(&p).unwrap();
        assert_ne!(e, e2);
        assert_ne!(kek_a.as_ref(), kek_c.as_ref());
        // Garbage is not a public key.
        assert!(wrap_for(&[0u8; 33]).is_err());
    }
}
