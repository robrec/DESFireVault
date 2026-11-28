//! 2-of-n secret sharing (Shamir over GF(2^8), byte-wise) for vaults that
//! need two unlock methods.
//!
//! The polynomial per byte is `f(x) = dek ^ a·x`. Slot `i` wraps the share
//! `f(x_i)` with a public, non-zero `x_i`. One share says nothing about the
//! DEK (for every DEK there is an `a` that fits); two shares give the line,
//! i.e. both `dek` and `a`. Keeping `a` while unlocked lets new methods get a
//! share without presenting the others again.
//!
//! The multiplication is branch-free, so the secret operands do not change
//! the timing.

use crate::secmem::{Locked, getrandom_fill};

/// What the key slots protect: the DEK and, for a 2-of-n vault, the
/// coefficient `a`. Lives in locked memory.
pub struct Secret {
    dek: Locked,
    coef: Option<Locked>,
}

impl Secret {
    /// A vault where every method opens on its own.
    pub fn single(dek: &Locked) -> Self {
        Self {
            dek: Locked::from_slice(dek.as_ref()),
            coef: None,
        }
    }

    /// A 2-of-n vault for `dek` with a fresh random coefficient.
    pub fn two_of_n(dek: &Locked) -> Self {
        let mut coef = Locked::new(32);
        getrandom_fill(coef.as_mut());
        Self {
            dek: Locked::from_slice(dek.as_ref()),
            coef: Some(coef),
        }
    }

    /// A second copy (both in locked memory).
    pub fn duplicate(&self) -> Self {
        Self {
            dek: Locked::from_slice(self.dek.as_ref()),
            coef: self.coef.as_ref().map(|c| Locked::from_slice(c.as_ref())),
        }
    }

    pub fn dek(&self) -> &Locked {
        &self.dek
    }

    /// 1 or 2: how many methods are needed.
    pub fn threshold(&self) -> u8 {
        if self.coef.is_some() { 2 } else { 1 }
    }

    /// The payload for the slot with coordinate `x` (the DEK itself for a
    /// single-method vault).
    pub fn share(&self, x: u8) -> Locked {
        let mut out = Locked::from_slice(self.dek.as_ref());
        if let Some(a) = &self.coef {
            debug_assert_ne!(x, 0);
            for (o, &a) in out.as_mut().iter_mut().zip(a.as_ref()) {
                *o ^= mul(a, x);
            }
        }
        out
    }

    /// Rebuild DEK and coefficient from two shares with different `x`.
    pub fn combine(x1: u8, y1: &[u8], x2: u8, y2: &[u8]) -> Option<Self> {
        if x1 == x2 || x1 == 0 || x2 == 0 || y1.len() != 32 || y2.len() != 32 {
            return None;
        }
        let inv = inverse(x1 ^ x2);
        let mut coef = Locked::new(32);
        let mut dek = Locked::new(32);
        for i in 0..32 {
            let a = mul(y1[i] ^ y2[i], inv);
            coef.as_mut()[i] = a;
            dek.as_mut()[i] = y1[i] ^ mul(a, x1);
        }
        Some(Self {
            dek,
            coef: Some(coef),
        })
    }
}

/// Multiplication in GF(2^8) with the AES polynomial x^8+x^4+x^3+x+1.
fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        p ^= a & 0u8.wrapping_sub(b & 1);
        let hi = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1B & hi);
        b >>= 1;
    }
    p
}

/// `x^254 = x^-1` (x is public here, but this is branch-free anyway).
fn inverse(x: u8) -> u8 {
    let mut r = 1u8;
    let mut base = x;
    let mut e = 254u8;
    while e > 0 {
        if e & 1 == 1 {
            r = mul(r, base);
        }
        base = mul(base, base);
        e >>= 1;
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_arithmetic() {
        // FIPS-197 example: {57} * {83} = {c1}
        assert_eq!(mul(0x57, 0x83), 0xC1);
        for x in 1..=255u8 {
            assert_eq!(mul(x, inverse(x)), 1, "inverse of {x}");
        }
    }

    #[test]
    fn any_two_shares_rebuild_the_secret() {
        let dek = Locked::from_slice(&[0x5A; 32]);
        let s = Secret::two_of_n(&dek);
        let shares: Vec<(u8, Locked)> = [1u8, 2, 3, 200].iter().map(|&x| (x, s.share(x))).collect();
        for (i, (x1, y1)) in shares.iter().enumerate() {
            assert_ne!(y1.as_ref(), dek.as_ref(), "a share must not be the DEK");
            for (x2, y2) in &shares[i + 1..] {
                let r = Secret::combine(*x1, y1.as_ref(), *x2, y2.as_ref()).unwrap();
                assert_eq!(r.dek().as_ref(), dek.as_ref());
                // The rebuilt coefficient gives the same shares.
                assert_eq!(r.share(77).as_ref(), s.share(77).as_ref());
            }
        }
        assert!(Secret::combine(1, shares[0].1.as_ref(), 1, shares[0].1.as_ref()).is_none());
    }

    #[test]
    fn single_method_share_is_the_dek() {
        let dek = Locked::from_slice(&[7; 32]);
        let s = Secret::single(&dek);
        assert_eq!(s.threshold(), 1);
        assert_eq!(s.share(0).as_ref(), dek.as_ref());
    }
}
