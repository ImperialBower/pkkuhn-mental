//! Module 3 — ElGamal: the masked card.
//!
//! A card is a group element `m`. To mask it under public key `h = g^x`:
//!
//! ```text
//! mask:    (c1, c2) = (g^r, m · h^r)      fresh random r
//! remask:  (c1 · g^s, c2 · h^s)           same card, new look
//! unmask:  m = c2 / c1^x
//! ```
//!
//! Remask is the star. Without it, a shuffled deck is the same ciphertexts in
//! a new order, and anyone can follow each card by equality.

use pkcore::games::kuhn::KuhnCard;

use crate::MentalError;
use crate::exercise;
use crate::m0_trusted_dealer::KUHN_DECK;
use crate::m1_groups::Group;

/// An ElGamal ciphertext: one masked card.
///
/// ```
/// use pkkuhn_mental::m3_elgamal::Ciphertext;
///
/// let open = Ciphertext::open(16);
/// assert_eq!(open, Ciphertext { c1: 1, c2: 16 });
/// ```
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Ciphertext {
    /// `g^r`: the randomness, hidden in the exponent.
    pub c1: u64,
    /// `m · h^r`: the card, hidden behind the shared key.
    pub c2: u64,
}

impl Ciphertext {
    /// The trivial mask `(1, m)` with `r = 0`: anyone can read it. A deck
    /// starts like this, and the first shuffle remasks it.
    ///
    /// ```
    /// use pkkuhn_mental::m3_elgamal::Ciphertext;
    ///
    /// assert_eq!(Ciphertext::open(4).c1, 1);
    /// ```
    #[must_use]
    pub fn open(message: u64) -> Self {
        Self { c1: 1, c2: message }
    }
}

impl std::fmt::Display for Ciphertext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "({:>3}, {:>3})", self.c1, self.c2)
    }
}

/// ElGamal over the toy group, plus the card encoding.
///
/// ```
/// use pkcore::games::kuhn::KuhnCard;
/// use pkkuhn_mental::m3_elgamal::ElGamal;
///
/// let m = ElGamal::encode(KuhnCard::King);
/// assert_eq!(ElGamal::decode(m), Ok(KuhnCard::King));
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ElGamal;

impl ElGamal {
    /// J, Q, K as `g^1`, `g^2`, `g^3`. Toy only: the logs are known.
    ///
    /// ```
    /// use pkcore::games::kuhn::KuhnCard;
    /// use pkkuhn_mental::m3_elgamal::ElGamal;
    ///
    /// assert_eq!(ElGamal::encode(KuhnCard::Jack), 4);
    /// ```
    #[must_use]
    pub fn encode(card: KuhnCard) -> u64 {
        let index = match card {
            KuhnCard::Jack => 1,
            KuhnCard::Queen => 2,
            KuhnCard::King => 3,
        };
        Group::g_pow(index)
    }

    /// The card for a group element.
    ///
    /// # Errors
    ///
    /// [`MentalError::NotACard`] if `message` is not one of the three encodings.
    ///
    /// ```
    /// use pkkuhn_mental::{MentalError, m3_elgamal::ElGamal};
    ///
    /// assert_eq!(ElGamal::decode(5), Err(MentalError::NotACard));
    /// ```
    pub fn decode(message: u64) -> Result<KuhnCard, MentalError> {
        KUHN_DECK
            .into_iter()
            .find(|&card| Self::encode(card) == message)
            .ok_or(MentalError::NotACard)
    }

    /// Mask `message` under public key `h` with randomness `r`: `(g^r, m · h^r)`.
    ///
    /// ```
    /// use pkkuhn_mental::m3_elgamal::ElGamal;
    ///
    /// let h = 16; // g^2
    /// assert_eq!(ElGamal::unmask(ElGamal::mask(64, h, 5), 2), 64);
    /// ```
    #[must_use]
    pub fn mask(message: u64, h: u64, r: u64) -> Ciphertext {
        exercise!("m3: Ciphertext { c1: g^r, c2: message * h^r }", {
            Ciphertext {
                c1: Group::g_pow(r),
                c2: Group::mul(message, Group::pow(h, r)),
            }
        })
    }

    /// Re-randomize with `s`: `(c1 · g^s, c2 · h^s)`. Same card inside.
    ///
    /// ```
    /// use pkkuhn_mental::m3_elgamal::ElGamal;
    ///
    /// let ct = ElGamal::mask(64, 16, 5);
    /// assert_eq!(ElGamal::unmask(ElGamal::remask(ct, 16, 9), 2), 64);
    /// ```
    #[must_use]
    pub fn remask(ciphertext: Ciphertext, h: u64, s: u64) -> Ciphertext {
        exercise!("m3: Ciphertext { c1: c1 * g^s, c2: c2 * h^s }", {
            Ciphertext {
                c1: Group::mul(ciphertext.c1, Group::g_pow(s)),
                c2: Group::mul(ciphertext.c2, Group::pow(h, s)),
            }
        })
    }

    /// Unmask with the whole secret key `x`: `c2 / c1^x`.
    ///
    /// ```
    /// use pkkuhn_mental::m3_elgamal::{Ciphertext, ElGamal};
    ///
    /// assert_eq!(ElGamal::unmask(Ciphertext::open(64), 7), 64);
    /// ```
    #[must_use]
    pub fn unmask(ciphertext: Ciphertext, x: u64) -> u64 {
        exercise!("m3: c2 / c1^x  (Group::div)", {
            Group::div(ciphertext.c2, Group::pow(ciphertext.c1, x))
        })
    }
}

#[cfg(test)]
#[allow(non_snake_case)]
mod m3_elgamal__elgamal_tests {
    use super::*;
    use crate::toy::ToyRng;

    #[test]
    fn encode_decode_round_trips_every_card() {
        for card in KUHN_DECK {
            assert_eq!(ElGamal::decode(ElGamal::encode(card)), Ok(card));
        }
    }

    #[test]
    fn mask_then_unmask_returns_the_card() {
        let mut rng = ToyRng::seeded(31);
        let x = rng.scalar();
        let h = Group::g_pow(x);
        for card in KUHN_DECK {
            let ct = ElGamal::mask(ElGamal::encode(card), h, rng.scalar());
            assert_eq!(ElGamal::decode(ElGamal::unmask(ct, x)), Ok(card));
        }
    }

    #[test]
    fn remask_keeps_the_card_and_changes_the_look() {
        let mut rng = ToyRng::seeded(32);
        let x = rng.scalar();
        let h = Group::g_pow(x);
        let ct = ElGamal::mask(ElGamal::encode(KuhnCard::Queen), h, rng.scalar());
        let again = ElGamal::remask(ct, h, rng.scalar());
        assert_ne!(ct, again);
        assert_eq!(ElGamal::unmask(again, x), ElGamal::encode(KuhnCard::Queen));
    }

    #[test]
    fn open_ciphertext_is_readable_by_anyone() {
        let ct = Ciphertext::open(ElGamal::encode(KuhnCard::King));
        assert_eq!(ElGamal::decode(ct.c2), Ok(KuhnCard::King));
    }

    /// The aha: permuting without remasking hides nothing. An observer who saw
    /// the deck before the shuffle finds every card again by equality.
    #[test]
    fn permuting_without_remask_leaks_the_permutation() {
        let mut rng = ToyRng::seeded(33);
        let h = Group::g_pow(rng.scalar());
        let before: Vec<Ciphertext> = KUHN_DECK
            .iter()
            .map(|&card| ElGamal::mask(ElGamal::encode(card), h, rng.scalar()))
            .collect();
        let permutation = [2, 0, 1];
        let lazy: Vec<Ciphertext> = permutation.iter().map(|&i| before[i]).collect();
        let tracked: Vec<usize> = lazy
            .iter()
            .map(|ct| before.iter().position(|b| b == ct).unwrap())
            .collect();
        assert_eq!(tracked, permutation);

        let remasked: Vec<Ciphertext> = lazy
            .iter()
            .map(|&ct| ElGamal::remask(ct, h, rng.scalar()))
            .collect();
        assert!(remasked.iter().all(|ct| !before.contains(ct)));
    }

    #[test]
    fn display_shows_both_halves() {
        assert_eq!(Ciphertext { c1: 1, c2: 64 }.to_string(), "(  1,  64)");
    }
}
