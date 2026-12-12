//! Module 2 — Diffie–Hellman, and why the group must be big.
//!
//! Two players agree on a shared secret over a public channel: each publishes
//! `g^x`, and each raises the other's value to their own secret. It is safe
//! only while the discrete log (`x` from `g^x`) is hard. In our toy group it
//! takes at most `Q = 233` tries. On a 256-bit curve it takes about `2^128`.

use crate::exercise;
use crate::m1_groups::Group;
use crate::toy::Q;

/// Diffie–Hellman key exchange in the toy group.
///
/// ```
/// use pkkuhn_mental::m2_dh::DiffieHellman;
///
/// let alice = DiffieHellman::public_key(11);
/// let bob = DiffieHellman::public_key(29);
/// assert_eq!(DiffieHellman::shared_secret(bob, 11), DiffieHellman::shared_secret(alice, 29));
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DiffieHellman;

impl DiffieHellman {
    /// The public key for a secret scalar: `g^secret`.
    ///
    /// ```
    /// use pkkuhn_mental::m2_dh::DiffieHellman;
    ///
    /// assert_eq!(DiffieHellman::public_key(1), 4);
    /// ```
    #[must_use]
    pub fn public_key(secret: u64) -> u64 {
        exercise!("m2: g^secret", { Group::g_pow(secret) })
    }

    /// The shared secret: `their_public ^ my_secret`.
    ///
    /// ```
    /// use pkkuhn_mental::m2_dh::DiffieHellman;
    ///
    /// assert_eq!(DiffieHellman::shared_secret(4, 2), 16);
    /// ```
    #[must_use]
    pub fn shared_secret(their_public: u64, my_secret: u64) -> u64 {
        exercise!("m2: their_public^my_secret", {
            Group::pow(their_public, my_secret)
        })
    }

    /// Break it: find `x` in `0..Q` with `g^x = target`, by trying them all.
    /// Returns `None` if `target` is not in the subgroup.
    ///
    /// ```
    /// use pkkuhn_mental::m2_dh::DiffieHellman;
    ///
    /// assert_eq!(DiffieHellman::brute_force_log(64), Some(3));
    /// ```
    #[must_use]
    pub fn brute_force_log(target: u64) -> Option<u64> {
        exercise!(
            "m2: walk g^0, g^1, ... and return the first exponent that hits `target`",
            {
                let mut value = 1;
                for exponent in 0..Q {
                    if value == target {
                        return Some(exponent);
                    }
                    value = Group::mul(value, crate::toy::G);
                }
                None
            }
        )
    }
}

#[cfg(test)]
#[allow(non_snake_case)]
mod m2_dh__diffie_hellman_tests {
    use super::*;
    use crate::toy::ToyRng;

    #[test]
    fn both_sides_reach_the_same_secret() {
        let mut rng = ToyRng::seeded(11);
        for _ in 0..50 {
            let (alice, bob) = (rng.scalar(), rng.scalar());
            let from_alice = DiffieHellman::shared_secret(DiffieHellman::public_key(bob), alice);
            let from_bob = DiffieHellman::shared_secret(DiffieHellman::public_key(alice), bob);
            assert_eq!(from_alice, from_bob);
        }
    }

    /// The aha: an eavesdropper recovers every secret key in at most Q steps.
    #[test]
    fn small_groups_fall_to_brute_force() {
        let mut rng = ToyRng::seeded(12);
        for _ in 0..20 {
            let secret = rng.scalar();
            let public = DiffieHellman::public_key(secret);
            assert_eq!(DiffieHellman::brute_force_log(public), Some(secret));
        }
    }

    #[test]
    fn brute_force_finds_nothing_outside_the_subgroup() {
        // 2 generates the full group, so it is not in the order-Q subgroup.
        assert_eq!(DiffieHellman::brute_force_log(2), None);
    }
}
