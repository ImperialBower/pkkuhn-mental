//! Module 1 — modular arithmetic and the order-`Q` subgroup.
//!
//! Group elements are numbers mod `P = 467`. Scalars (secret keys, nonces,
//! masks) are numbers mod `Q = 233`. `G = 4` generates a subgroup of `Q`
//! elements, and every card, key and ciphertext lives in it.

use crate::exercise;
use crate::toy::{G, P, Q};

/// Arithmetic in the toy group (mod `P`) and on scalars (mod `Q`).
///
/// ```
/// use pkkuhn_mental::m1_groups::Group;
///
/// assert_eq!(Group::pow(2, 10), 1024 % 467);
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Group;

impl Group {
    /// `a · b mod P`.
    ///
    /// ```
    /// use pkkuhn_mental::m1_groups::Group;
    ///
    /// assert_eq!(Group::mul(466, 466), 1); // (−1)² = 1
    /// ```
    #[must_use]
    pub fn mul(a: u64, b: u64) -> u64 {
        (a % P) * (b % P) % P
    }

    /// `base ^ exponent mod P`, by square-and-multiply.
    ///
    /// ```
    /// use pkkuhn_mental::m1_groups::Group;
    ///
    /// assert_eq!(Group::pow(4, 0), 1);
    /// assert_eq!(Group::pow(4, 3), 64);
    /// ```
    #[must_use]
    pub fn pow(base: u64, exponent: u64) -> u64 {
        exercise!(
            "m1: square-and-multiply over the bits of `exponent`, mod P",
            {
                let mut result = 1;
                let mut square = base % P;
                let mut bits = exponent;
                while bits > 0 {
                    if bits & 1 == 1 {
                        result = Self::mul(result, square);
                    }
                    square = Self::mul(square, square);
                    bits >>= 1;
                }
                result
            }
        )
    }

    /// `g^x`: the generator raised to a scalar.
    ///
    /// ```
    /// use pkkuhn_mental::m1_groups::Group;
    ///
    /// assert_eq!(Group::g_pow(1), 4);
    /// ```
    #[must_use]
    pub fn g_pow(scalar: u64) -> u64 {
        Self::pow(G, scalar)
    }

    /// The inverse of a non-zero element: `a^(P−2)` by Fermat's little theorem.
    ///
    /// ```
    /// use pkkuhn_mental::m1_groups::Group;
    ///
    /// assert_eq!(Group::mul(5, Group::inverse(5)), 1);
    /// ```
    #[must_use]
    pub fn inverse(a: u64) -> u64 {
        exercise!("m1: a^(P-2) mod P", { Self::pow(a, P - 2) })
    }

    /// `a / b mod P`.
    ///
    /// ```
    /// use pkkuhn_mental::m1_groups::Group;
    ///
    /// assert_eq!(Group::div(Group::mul(7, 9), 9), 7);
    /// ```
    #[must_use]
    pub fn div(a: u64, b: u64) -> u64 {
        Self::mul(a, Self::inverse(b))
    }

    /// The order of `a`: the smallest `k ≥ 1` with `a^k = 1`.
    ///
    /// ```
    /// use pkkuhn_mental::m1_groups::Group;
    ///
    /// assert_eq!(Group::order(1), 1);
    /// ```
    #[must_use]
    pub fn order(a: u64) -> u64 {
        exercise!(
            "m1: multiply by `a` until you are back at 1, counting steps",
            {
                let mut value = a % P;
                let mut steps = 1;
                while value != 1 {
                    value = Self::mul(value, a);
                    steps += 1;
                }
                steps
            }
        )
    }

    /// Every element of the subgroup `{g^1, …, g^Q}`, in that order.
    ///
    /// ```
    /// use pkkuhn_mental::m1_groups::Group;
    ///
    /// assert_eq!(Group::subgroup().len(), 233);
    /// ```
    #[must_use]
    pub fn subgroup() -> Vec<u64> {
        (1..=Q).map(Self::g_pow).collect()
    }

    /// `a + b mod Q`, for scalars.
    ///
    /// ```
    /// use pkkuhn_mental::m1_groups::Group;
    ///
    /// assert_eq!(Group::scalar_add(232, 2), 1);
    /// ```
    #[must_use]
    pub fn scalar_add(a: u64, b: u64) -> u64 {
        (a % Q + b % Q) % Q
    }

    /// `a − b mod Q`, for scalars.
    ///
    /// ```
    /// use pkkuhn_mental::m1_groups::Group;
    ///
    /// assert_eq!(Group::scalar_sub(1, 2), 232);
    /// ```
    #[must_use]
    pub fn scalar_sub(a: u64, b: u64) -> u64 {
        (a % Q + Q - b % Q) % Q
    }

    /// `a · b mod Q`, for scalars.
    ///
    /// ```
    /// use pkkuhn_mental::m1_groups::Group;
    ///
    /// assert_eq!(Group::scalar_mul(117, 2), 1);
    /// ```
    #[must_use]
    pub fn scalar_mul(a: u64, b: u64) -> u64 {
        (a % Q) * (b % Q) % Q
    }

    /// The inverse of a non-zero scalar: `a^(Q−2) mod Q`.
    ///
    /// ```
    /// use pkkuhn_mental::m1_groups::Group;
    ///
    /// assert_eq!(Group::scalar_mul(10, Group::scalar_inverse(10)), 1);
    /// ```
    #[must_use]
    pub fn scalar_inverse(a: u64) -> u64 {
        let mut result = 1;
        let mut square = a % Q;
        let mut bits = Q - 2;
        while bits > 0 {
            if bits & 1 == 1 {
                result = Self::scalar_mul(result, square);
            }
            square = Self::scalar_mul(square, square);
            bits >>= 1;
        }
        result
    }
}

#[cfg(test)]
#[allow(non_snake_case)]
mod m1_groups__group_tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn pow_matches_repeated_multiplication() {
        let mut slow = 1;
        for exponent in 0..50 {
            assert_eq!(Group::pow(3, exponent), slow);
            slow = Group::mul(slow, 3);
        }
    }

    #[test]
    fn inverse_undoes_multiplication() {
        for a in 1..P {
            assert_eq!(Group::mul(a, Group::inverse(a)), 1);
        }
    }

    /// The aha: G really has prime order Q, so it never "wraps early".
    #[test]
    fn generator_has_order_q() {
        assert_eq!(Group::order(G), Q);
        assert_eq!(Group::g_pow(Q), 1);
    }

    #[test]
    fn two_generates_the_whole_group() {
        assert_eq!(Group::order(2), P - 1);
    }

    #[test]
    fn subgroup_has_q_distinct_elements() {
        let elements: HashSet<u64> = Group::subgroup().into_iter().collect();
        assert_eq!(elements.len(), usize::try_from(Q).unwrap());
    }

    #[test]
    fn scalar_arithmetic_wraps_mod_q() {
        assert_eq!(Group::scalar_add(Q - 1, 1), 0);
        assert_eq!(Group::scalar_sub(0, 1), Q - 1);
        for a in 1..Q {
            assert_eq!(Group::scalar_mul(a, Group::scalar_inverse(a)), 1);
        }
    }

    /// Exponents add mod Q: g^(a+b) = g^a · g^b, even when a+b ≥ Q.
    #[test]
    fn exponents_live_mod_q() {
        let (a, b) = (200, 100);
        assert_eq!(
            Group::g_pow(Group::scalar_add(a, b)),
            Group::mul(Group::g_pow(a), Group::g_pow(b))
        );
    }

    #[test]
    fn div_is_mul_by_inverse() {
        assert_eq!(Group::div(1, 2), Group::inverse(2));
    }
}
