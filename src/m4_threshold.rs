//! Module 4 — a joint key and reveal tokens.
//!
//! Each player `i` picks a secret `x_i` and publishes `h_i = g^x_i`. The joint
//! key is `h = h_0 · h_1 = g^(x_0 + x_1)`. Nobody knows `x_0 + x_1`, so nobody
//! can unmask alone.
//!
//! To open a card, each player publishes a *reveal token* `d_i = c1^x_i`, and
//! `m = c2 / (d_0 · d_1)`. To deal a card privately to player 0, player 1
//! sends only *their* token. Player 0 adds their own in private.
//!
//! The undealt Kuhn card gets no tokens at all, so it stays masked forever.

use crate::exercise;
use crate::m1_groups::Group;
use crate::m3_elgamal::Ciphertext;

/// The 2-of-2 threshold layer over ElGamal.
///
/// ```
/// use pkkuhn_mental::m4_threshold::Threshold;
///
/// assert_eq!(Threshold::joint_key(&[4, 16]), 64); // g^1 · g^2 = g^3
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Threshold;

impl Threshold {
    /// The joint public key: the product of every player's `h_i`.
    ///
    /// ```
    /// use pkkuhn_mental::m4_threshold::Threshold;
    ///
    /// assert_eq!(Threshold::joint_key(&[]), 1);
    /// ```
    #[must_use]
    pub fn joint_key(public_keys: &[u64]) -> u64 {
        exercise!("m4: multiply all public keys together (start at 1)", {
            public_keys.iter().fold(1, |acc, &key| Group::mul(acc, key))
        })
    }

    /// Player `i`'s reveal token for a card: `c1 ^ x_i`.
    ///
    /// ```
    /// use pkkuhn_mental::m3_elgamal::Ciphertext;
    /// use pkkuhn_mental::m4_threshold::Threshold;
    ///
    /// assert_eq!(Threshold::reveal_token(Ciphertext { c1: 4, c2: 1 }, 2), 16);
    /// ```
    #[must_use]
    pub fn reveal_token(ciphertext: Ciphertext, secret: u64) -> u64 {
        exercise!("m4: c1^secret", { Group::pow(ciphertext.c1, secret) })
    }

    /// Open a card with tokens: `c2 / (d_0 · d_1 · …)`. With every token this
    /// is the card. With any token missing it is noise.
    ///
    /// ```
    /// use pkkuhn_mental::m3_elgamal::Ciphertext;
    /// use pkkuhn_mental::m4_threshold::Threshold;
    ///
    /// assert_eq!(Threshold::unmask_with(Ciphertext::open(64), &[]), 64);
    /// ```
    #[must_use]
    pub fn unmask_with(ciphertext: Ciphertext, tokens: &[u64]) -> u64 {
        exercise!("m4: c2 / (product of tokens)", {
            let product = tokens.iter().fold(1, |acc, &token| Group::mul(acc, token));
            Group::div(ciphertext.c2, product)
        })
    }
}

#[cfg(test)]
#[allow(non_snake_case)]
mod m4_threshold__threshold_tests {
    use super::*;
    use crate::m0_trusted_dealer::KUHN_DECK;
    use crate::m3_elgamal::ElGamal;
    use crate::toy::ToyRng;
    use pkcore::games::kuhn::KuhnCard;

    struct Table {
        secrets: [u64; 2],
        joint: u64,
        deck: Vec<Ciphertext>,
    }

    impl Table {
        fn new(seed: u64) -> Self {
            let mut rng = ToyRng::seeded(seed);
            let secrets = [rng.scalar(), rng.scalar()];
            let joint = Threshold::joint_key(&[Group::g_pow(secrets[0]), Group::g_pow(secrets[1])]);
            let deck = KUHN_DECK
                .iter()
                .map(|&card| ElGamal::mask(ElGamal::encode(card), joint, rng.scalar()))
                .collect();
            Self {
                secrets,
                joint,
                deck,
            }
        }
    }

    #[test]
    fn joint_key_is_g_to_the_sum_of_secrets() {
        let table = Table::new(41);
        let sum = Group::scalar_add(table.secrets[0], table.secrets[1]);
        assert_eq!(table.joint, Group::g_pow(sum));
    }

    #[test]
    fn both_tokens_open_the_card() {
        let table = Table::new(42);
        for (slot, &card) in KUHN_DECK.iter().enumerate() {
            let tokens = table
                .secrets
                .map(|x| Threshold::reveal_token(table.deck[slot], x));
            assert_eq!(
                ElGamal::decode(Threshold::unmask_with(table.deck[slot], &tokens)),
                Ok(card)
            );
        }
    }

    /// Private deal: player 1 hands over a token; player 0 adds their own.
    #[test]
    fn private_deal_needs_the_opponents_token_plus_your_own() {
        let table = Table::new(43);
        let card = table.deck[0];
        let from_player_1 = Threshold::reveal_token(card, table.secrets[1]);
        let own = Threshold::reveal_token(card, table.secrets[0]);
        let seen = Threshold::unmask_with(card, &[from_player_1, own]);
        assert_eq!(ElGamal::decode(seen), Ok(KuhnCard::Jack));
    }

    /// The aha: one token is not enough. Player 1's token alone shows nothing.
    #[test]
    fn one_token_alone_is_noise() {
        let table = Table::new(44);
        let card = table.deck[0];
        let only_one =
            Threshold::unmask_with(card, &[Threshold::reveal_token(card, table.secrets[1])]);
        assert_ne!(only_one, ElGamal::encode(KuhnCard::Jack));
    }

    /// The aha: the undealt card (slot 2) gets no tokens, so it is never opened.
    #[test]
    fn the_undealt_card_stays_masked() {
        let table = Table::new(45);
        assert_ne!(
            Threshold::unmask_with(table.deck[2], &[]),
            ElGamal::encode(KuhnCard::King)
        );
    }

    #[test]
    fn joint_key_of_one_player_is_their_key() {
        assert_eq!(Threshold::joint_key(&[Group::g_pow(7)]), Group::g_pow(7));
    }
}
