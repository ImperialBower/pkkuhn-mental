//! Shared toy parameters, a reproducible RNG, and a non-cryptographic hash.
//!
//! Everything here is insecure on purpose: small enough to inspect by hand.

use rand_core::{RngCore, impls};

/// Safe prime `P = 2Q + 1`. Group elements live mod `P`.
pub const P: u64 = 467;
/// Prime order of the subgroup we work in. Exponents (scalars) live mod `Q`.
pub const Q: u64 = 233;
/// Generator of the order-`Q` subgroup (`2²`; module 1 checks it).
pub const G: u64 = 4;

/// A seeded LCG. Reproducible tests; never use it for real secrets.
///
/// It implements [`RngCore`], so the same code paths work with an OS RNG.
///
/// ```
/// use pkkuhn_mental::toy::ToyRng;
///
/// let mut a = ToyRng::seeded(7);
/// let mut b = ToyRng::seeded(7);
/// assert_eq!(a.scalar(), b.scalar());
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ToyRng(u64);

impl ToyRng {
    /// A generator from a seed. The same seed gives the same stream.
    ///
    /// ```
    /// use pkkuhn_mental::toy::ToyRng;
    ///
    /// assert_ne!(ToyRng::seeded(1), ToyRng::seeded(2));
    /// ```
    #[must_use]
    pub fn seeded(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    /// A non-zero scalar in `1..Q`: a valid secret key, nonce or mask.
    ///
    /// ```
    /// use pkkuhn_mental::toy::{Q, ToyRng};
    ///
    /// let scalar = ToyRng::seeded(3).scalar();
    /// assert!((1..Q).contains(&scalar));
    /// ```
    pub fn scalar(&mut self) -> u64 {
        Self::scalar_from(self)
    }

    /// A non-zero scalar in `1..Q` from any RNG.
    ///
    /// ```
    /// use pkkuhn_mental::toy::{Q, ToyRng};
    ///
    /// let scalar = ToyRng::scalar_from(&mut ToyRng::seeded(4));
    /// assert!((1..Q).contains(&scalar));
    /// ```
    pub fn scalar_from<R: RngCore>(rng: &mut R) -> u64 {
        1 + rng.next_u64() % (Q - 1)
    }
}

impl RngCore for ToyRng {
    fn next_u32(&mut self) -> u32 {
        let bits = self.next_u64() >> 32;
        u32::try_from(bits).unwrap_or(u32::MAX)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 11
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        impls::fill_bytes_via_next(self, dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

/// FNV-1a over a list of numbers, then a splitmix64 finalizer so every output
/// bit depends on every input bit. The *shape* of a Fiat–Shamir hash, not its
/// strength: real code uses SHA-2 or SHA-3 over a domain-separated transcript.
///
/// Without the finalizer, FNV's top bit barely changes between inputs that
/// differ only at the end, and module 7's challenge bits form a pattern a
/// cheater can exploit.
///
/// ```
/// use pkkuhn_mental::toy::ToyHash;
///
/// assert_eq!(ToyHash::of(&[1, 2]), ToyHash::of(&[1, 2]));
/// assert_ne!(ToyHash::of(&[1, 2]), ToyHash::of(&[2, 1]));
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ToyHash;

impl ToyHash {
    /// Hash the parts in order.
    ///
    /// ```
    /// use pkkuhn_mental::toy::ToyHash;
    ///
    /// assert_ne!(ToyHash::of(&[]), ToyHash::of(&[0]));
    /// ```
    #[must_use]
    pub fn of(parts: &[u64]) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for part in parts {
            for byte in part.to_le_bytes() {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x0100_0000_01b3);
            }
        }
        hash = (hash ^ (hash >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        hash = (hash ^ (hash >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        hash ^ (hash >> 31)
    }
}

#[cfg(test)]
#[allow(non_snake_case)]
mod toy__toy_tests {
    use super::*;

    #[test]
    fn safe_prime_relation_holds() {
        assert_eq!(P, 2 * Q + 1);
    }

    #[test]
    fn rng_is_reproducible_and_seed_sensitive() {
        let mut a = ToyRng::seeded(42);
        let mut b = ToyRng::seeded(42);
        let mut c = ToyRng::seeded(43);
        let first = a.next_u64();
        assert_eq!(first, b.next_u64());
        assert_ne!(first, c.next_u64());
    }

    #[test]
    fn scalars_are_never_zero() {
        let mut rng = ToyRng::seeded(9);
        assert!((0..1_000).all(|_| (1..Q).contains(&rng.scalar())));
    }

    #[test]
    fn fill_bytes_fills_every_byte_slot() {
        let mut rng = ToyRng::seeded(5);
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        assert!(bytes.iter().any(|&byte| byte != 0));
        assert!(rng.try_fill_bytes(&mut bytes).is_ok());
        let _ = rng.next_u32();
    }

    #[test]
    fn hash_is_order_sensitive() {
        assert_ne!(ToyHash::of(&[1, 2, 3]), ToyHash::of(&[3, 2, 1]));
    }
}
