//! CTAP2 PIN/UV auth protocols 1 and 2 (shared secret via P-256 ECDH).
//!
//! Used for two things:
//! - encrypting the hmac-secret salts and decrypting its output,
//! - obtaining a PIN token without sending the PIN in clear.
//!
//! Protocol 1: shared = SHA-256(Z.x); encrypt = AES-256-CBC, IV 0;
//!             authenticate = first 16 bytes of HMAC-SHA-256.
//! Protocol 2: shared = HKDF(Z.x, "CTAP2 HMAC key") ‖ HKDF(Z.x, "CTAP2 AES key");
//!             encrypt = random IV ‖ AES-256-CBC; authenticate = full HMAC-SHA-256.

use aes::Aes256;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray};
use hmac::{Hmac, Mac};
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p256::{NonZeroScalar, PublicKey, Sec1Point};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::Error;
use crate::cbor::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    V1,
    V2,
}

impl Protocol {
    pub fn number(self) -> i64 {
        match self {
            Protocol::V1 => 1,
            Protocol::V2 => 2,
        }
    }
}

/// Our ephemeral P-256 key pair for one key agreement.
pub struct PlatformKey {
    secret: NonZeroScalar,
    public: PublicKey,
}

impl PlatformKey {
    pub fn generate() -> Self {
        loop {
            let mut b = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *b).expect("OS RNG");
            if let Some(secret) =
                Option::<NonZeroScalar>::from(NonZeroScalar::from_repr((*b).into()))
            {
                let public = PublicKey::from_secret_scalar(&secret);
                return Self { secret, public };
            }
        }
    }

    /// Our public key as a COSE_Key for the authenticator.
    pub fn cose(&self) -> Value {
        cose_from_point(&self.public)
    }

    /// Shared secret with the authenticator's key-agreement key.
    pub fn shared(&self, peer_cose: &Value, protocol: Protocol) -> Result<SharedSecret, Error> {
        let peer = point_from_cose(peer_cose)?;
        let z = p256::ecdh::diffie_hellman(self.secret, peer.as_affine());
        let x = Zeroizing::new(z.raw_secret_bytes().to_vec());
        Ok(SharedSecret::derive(&x, protocol))
    }
}

pub(crate) fn cose_from_point(p: &PublicKey) -> Value {
    let e = p.to_sec1_point(false);
    Value::Map(vec![
        (Value::Int(1), Value::Int(2)),   // kty: EC2
        (Value::Int(3), Value::Int(-25)), // alg: ECDH-ES + HKDF-256
        (Value::Int(-1), Value::Int(1)),  // crv: P-256
        (
            Value::Int(-2),
            Value::Bytes(e.x().expect("uncompressed").to_vec()),
        ),
        (
            Value::Int(-3),
            Value::Bytes(e.y().expect("uncompressed").to_vec()),
        ),
    ])
}

pub(crate) fn point_from_cose(v: &Value) -> Result<PublicKey, Error> {
    let x = v
        .get(-2)
        .and_then(Value::as_bytes)
        .ok_or(Error::Protocol("COSE key without x"))?;
    let y = v
        .get(-3)
        .and_then(Value::as_bytes)
        .ok_or(Error::Protocol("COSE key without y"))?;
    if x.len() != 32 || y.len() != 32 || v.get(-1).and_then(Value::as_int) != Some(1) {
        return Err(Error::Protocol("COSE key is not a P-256 point"));
    }
    let x: &p256::FieldBytes = x
        .try_into()
        .map_err(|_| Error::Protocol("COSE key is not a P-256 point"))?;
    let y: &p256::FieldBytes = y
        .try_into()
        .map_err(|_| Error::Protocol("COSE key is not a P-256 point"))?;
    let ep = Sec1Point::from_affine_coordinates(x, y, false);
    // Rejects points not on the curve and the identity.
    PublicKey::from_sec1_point(&ep)
        .into_option()
        .ok_or(Error::Protocol("COSE key not on the curve"))
}

/// The shared secret of one key agreement.
pub struct SharedSecret {
    protocol: Protocol,
    hmac_key: Zeroizing<[u8; 32]>,
    aes_key: Zeroizing<[u8; 32]>,
}

impl SharedSecret {
    pub(crate) fn derive(z_x: &[u8], protocol: Protocol) -> Self {
        let mut hmac_key = Zeroizing::new([0u8; 32]);
        let mut aes_key = Zeroizing::new([0u8; 32]);
        match protocol {
            Protocol::V1 => {
                let k: [u8; 32] = Sha256::digest(z_x).into();
                hmac_key.copy_from_slice(&k);
                aes_key.copy_from_slice(&k);
            }
            Protocol::V2 => {
                let hk = hkdf::Hkdf::<Sha256>::new(Some(&[0u8; 32]), z_x);
                hk.expand(b"CTAP2 HMAC key", &mut *hmac_key)
                    .expect("32 bytes");
                hk.expand(b"CTAP2 AES key", &mut *aes_key)
                    .expect("32 bytes");
            }
        }
        Self {
            protocol,
            hmac_key,
            aes_key,
        }
    }

    pub fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// Encrypt block-aligned `pt`.
    pub fn encrypt(&self, pt: &[u8]) -> Vec<u8> {
        assert_eq!(pt.len() % 16, 0, "CTAP encrypt needs block-aligned data");
        let mut iv = [0u8; 16];
        if self.protocol == Protocol::V2 {
            getrandom::fill(&mut iv).expect("OS RNG");
        }
        let ct = cbc256(&self.aes_key, &iv, pt, true);
        match self.protocol {
            Protocol::V1 => ct,
            Protocol::V2 => [iv.as_slice(), &ct].concat(),
        }
    }

    pub fn decrypt(&self, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let (iv, body) = match self.protocol {
            Protocol::V1 => ([0u8; 16], ct),
            Protocol::V2 => {
                if ct.len() < 16 {
                    return Err(Error::Protocol("ciphertext too short"));
                }
                (ct[..16].try_into().unwrap(), &ct[16..])
            }
        };
        if body.len() % 16 != 0 {
            return Err(Error::Protocol("ciphertext not block aligned"));
        }
        Ok(Zeroizing::new(cbc256(&self.aes_key, &iv, body, false)))
    }

    /// `authenticate(key, message)` of the protocol.
    pub fn authenticate(&self, msg: &[u8]) -> Vec<u8> {
        authenticate_with(self.protocol, &*self.hmac_key, msg)
    }
}

/// HMAC-SHA-256 truncated per protocol (also used with a PIN token as key).
pub fn authenticate_with(protocol: Protocol, key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any key length");
    m.update(msg);
    let full = m.finalize().into_bytes();
    match protocol {
        Protocol::V1 => full[..16].to_vec(),
        Protocol::V2 => full.to_vec(),
    }
}

fn cbc256(key: &[u8; 32], iv: &[u8; 16], data: &[u8], enc: bool) -> Vec<u8> {
    let c = Aes256::new(GenericArray::from_slice(key));
    let mut prev = *iv;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks_exact(16) {
        let mut b = GenericArray::clone_from_slice(chunk);
        if enc {
            for (x, p) in b.iter_mut().zip(prev.iter()) {
                *x ^= p;
            }
            c.encrypt_block(&mut b);
            prev.copy_from_slice(&b);
        } else {
            c.decrypt_block(&mut b);
            for (x, p) in b.iter_mut().zip(prev.iter()) {
                *x ^= p;
            }
            prev.copy_from_slice(chunk);
        }
        out.extend_from_slice(&b);
    }
    prev.zeroize();
    out
}

/// `LEFT(SHA-256(pin), 16)` as CTAP needs it.
pub fn pin_hash(pin: &str) -> Zeroizing<[u8; 16]> {
    let d = Zeroizing::new(Sha256::digest(pin.as_bytes()));
    let mut h = Zeroizing::new([0u8; 16]);
    h.copy_from_slice(&d[..16]);
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_agree() {
        for proto in [Protocol::V1, Protocol::V2] {
            let a = PlatformKey::generate();
            let b = PlatformKey::generate();
            let sa = a.shared(&b.cose(), proto).unwrap();
            let sb = b.shared(&a.cose(), proto).unwrap();
            let pt = [7u8; 32];
            let ct = sa.encrypt(&pt);
            assert_eq!(sb.decrypt(&ct).unwrap().as_slice(), &pt);
            assert_eq!(sa.authenticate(b"m"), sb.authenticate(b"m"));
            assert_eq!(
                sa.authenticate(b"m").len(),
                if proto == Protocol::V1 { 16 } else { 32 }
            );
        }
    }

    #[test]
    fn aes256_cbc_nist() {
        // NIST SP 800-38A F.2.5 CBC-AES256.Encrypt, block 1.
        let key: [u8; 32] = core::array::from_fn(|i| {
            [
                0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
                0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
                0x09, 0x14, 0xdf, 0xf4,
            ][i]
        });
        let iv: [u8; 16] = core::array::from_fn(|i| i as u8);
        let pt = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        let ct = cbc256(&key, &iv, &pt, true);
        assert_eq!(
            ct,
            [
                0xf5, 0x8c, 0x4c, 0x04, 0xd6, 0xe5, 0xf1, 0xba, 0x77, 0x9e, 0xab, 0xfb, 0x5f, 0x7b,
                0xfb, 0xd6
            ]
        );
        assert_eq!(cbc256(&key, &iv, &ct, false), pt);
    }

    #[test]
    fn rejects_off_curve_point() {
        let bad = Value::Map(vec![
            (Value::Int(1), Value::Int(2)),
            (Value::Int(-1), Value::Int(1)),
            (Value::Int(-2), Value::Bytes(vec![1; 32])),
            (Value::Int(-3), Value::Bytes(vec![2; 32])),
        ]);
        assert!(point_from_cose(&bad).is_err());
    }

    #[test]
    fn pin_hash_is_sha256_prefix() {
        // SHA-256("1234") = 03ac6742...
        assert_eq!(pin_hash("1234")[..4], [0x03, 0xac, 0x67, 0x42]);
    }
}
