//! Module 0 — Kuhn poker with a trusted dealer.
//!
//! This is the problem mental poker solves. A dealer shuffles, deals one card
//! to each player, and keeps the third. It works only if the dealer is honest:
//! the dealer sees every card and can stack the deck.
//!
//! The engine is pkcore's [`KuhnState`]. Notice that it needs *both* cards up
//! front. That is fine with a dealer. With no dealer, nobody knows both cards
//! until showdown, so module 8 keeps the betting separate from the cards.

use pkcore::games::kuhn::{KuhnAction, KuhnCard, KuhnState};
use rand_core::RngCore;

use crate::MentalError;
use crate::exercise;

/// The three Kuhn cards, in a fixed order.
pub const KUHN_DECK: [KuhnCard; 3] = [KuhnCard::Jack, KuhnCard::Queen, KuhnCard::King];

/// A dealer holding an ordered deck: slot 0 to player 0, slot 1 to player 1,
/// slot 2 is never dealt.
///
/// ```
/// use pkkuhn_mental::m0_trusted_dealer::{TrustedDealer, KUHN_DECK};
///
/// let dealer = TrustedDealer::stacked(KUHN_DECK);
/// assert_eq!(dealer.undealt(), pkcore::games::kuhn::KuhnCard::King);
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrustedDealer {
    deck: [KuhnCard; 3],
}

impl TrustedDealer {
    /// A dealer with a deck in exactly this order (a stacked deck).
    ///
    /// ```
    /// use pkkuhn_mental::m0_trusted_dealer::{TrustedDealer, KUHN_DECK};
    ///
    /// assert_eq!(TrustedDealer::stacked(KUHN_DECK).deck(), KUHN_DECK);
    /// ```
    #[must_use]
    pub fn stacked(deck: [KuhnCard; 3]) -> Self {
        Self { deck }
    }

    /// A dealer that shuffles honestly (Fisher–Yates).
    ///
    /// ```
    /// use pkkuhn_mental::m0_trusted_dealer::TrustedDealer;
    /// use pkkuhn_mental::toy::ToyRng;
    ///
    /// let dealer = TrustedDealer::shuffled(&mut ToyRng::seeded(1));
    /// let mut cards = dealer.deck();
    /// cards.sort();
    /// assert_eq!(cards, pkkuhn_mental::m0_trusted_dealer::KUHN_DECK);
    /// ```
    pub fn shuffled<R: RngCore>(rng: &mut R) -> Self {
        let mut deck = KUHN_DECK;
        for i in (1..deck.len()).rev() {
            let bound = u64::try_from(i + 1).unwrap_or(1);
            let j = usize::try_from(rng.next_u64() % bound).unwrap_or(0);
            deck.swap(i, j);
        }
        Self { deck }
    }

    /// The whole deck. Only a dealer can see this.
    ///
    /// ```
    /// use pkkuhn_mental::m0_trusted_dealer::{TrustedDealer, KUHN_DECK};
    ///
    /// assert_eq!(TrustedDealer::stacked(KUHN_DECK).deck()[0], KUHN_DECK[0]);
    /// ```
    #[must_use]
    pub fn deck(&self) -> [KuhnCard; 3] {
        self.deck
    }

    /// The card nobody is dealt. The dealer knows it; the players never do.
    ///
    /// ```
    /// use pkkuhn_mental::m0_trusted_dealer::{TrustedDealer, KUHN_DECK};
    ///
    /// assert_eq!(TrustedDealer::stacked(KUHN_DECK).undealt(), KUHN_DECK[2]);
    /// ```
    #[must_use]
    pub fn undealt(&self) -> KuhnCard {
        self.deck[2]
    }

    /// Deal slot 0 to player 0 and slot 1 to player 1, as a fresh pkcore hand.
    ///
    /// # Errors
    ///
    /// [`MentalError::Engine`] if pkcore rejects the cards (a duplicate).
    ///
    /// ```
    /// use pkkuhn_mental::m0_trusted_dealer::{TrustedDealer, KUHN_DECK};
    ///
    /// let hand = TrustedDealer::stacked(KUHN_DECK).deal().unwrap();
    /// assert_eq!(hand.card(1), KUHN_DECK[1]);
    /// ```
    pub fn deal(&self) -> Result<KuhnState, MentalError> {
        exercise!(
            "m0: KuhnState::new(deck[0], deck[1]), mapping the error with `?`",
            { Ok(KuhnState::new(self.deck[0], self.deck[1])?) }
        )
    }

    /// Play `actions` from `hand` and return the payoff `[player 0, player 1]`.
    ///
    /// # Errors
    ///
    /// [`MentalError::Engine`] if an action is illegal or the hand is not over.
    ///
    /// ```
    /// use pkcore::games::kuhn::KuhnAction;
    /// use pkkuhn_mental::m0_trusted_dealer::{TrustedDealer, KUHN_DECK};
    ///
    /// let hand = TrustedDealer::stacked(KUHN_DECK).deal().unwrap();
    /// let payoff = TrustedDealer::play(&hand, &[KuhnAction::Check, KuhnAction::Check]).unwrap();
    /// assert_eq!(payoff, [-1, 1]); // Q beats J
    /// ```
    pub fn play(hand: &KuhnState, actions: &[KuhnAction]) -> Result<[i32; 2], MentalError> {
        exercise!("m0: fold `apply` over the actions, then call `payoff`", {
            let mut state = hand.clone();
            for &action in actions {
                state = state.apply(action)?;
            }
            Ok(state.payoff()?)
        })
    }
}

#[cfg(test)]
#[allow(non_snake_case)]
mod m0_trusted_dealer__trusted_dealer_tests {
    use super::*;
    use crate::toy::ToyRng;
    use pkcore::games::kuhn::KuhnAction::{Bet, Call, Check, Fold};

    #[test]
    fn deal_gives_slots_zero_and_one() {
        let hand = TrustedDealer::stacked(KUHN_DECK).deal().unwrap();
        assert_eq!(hand.card(0), KuhnCard::Jack);
        assert_eq!(hand.card(1), KuhnCard::Queen);
    }

    #[test]
    fn shuffled_is_a_permutation_of_the_deck() {
        for seed in 0..20 {
            let mut cards = TrustedDealer::shuffled(&mut ToyRng::seeded(seed)).deck();
            cards.sort();
            assert_eq!(cards, KUHN_DECK);
        }
    }

    #[test]
    fn play_scores_every_terminal_line() {
        let hand = TrustedDealer::stacked(KUHN_DECK).deal().unwrap(); // P0 J, P1 Q
        assert_eq!(
            TrustedDealer::play(&hand, &[Check, Check]).unwrap(),
            [-1, 1]
        );
        assert_eq!(TrustedDealer::play(&hand, &[Bet, Fold]).unwrap(), [1, -1]);
        assert_eq!(TrustedDealer::play(&hand, &[Bet, Call]).unwrap(), [-2, 2]);
        assert_eq!(
            TrustedDealer::play(&hand, &[Check, Bet, Fold]).unwrap(),
            [-1, 1]
        );
    }

    #[test]
    fn play_rejects_an_unfinished_hand() {
        let hand = TrustedDealer::stacked(KUHN_DECK).deal().unwrap();
        assert_eq!(
            TrustedDealer::play(&hand, &[Check]),
            Err(MentalError::Engine)
        );
    }

    /// The aha: a dishonest dealer who plays seat 1 always gives itself the King.
    #[test]
    fn a_dishonest_dealer_never_loses_a_showdown() {
        let stacked = [KuhnCard::Jack, KuhnCard::King, KuhnCard::Queen];
        let hand = TrustedDealer::stacked(stacked).deal().unwrap();
        assert_eq!(TrustedDealer::play(&hand, &[Bet, Call]).unwrap(), [-2, 2]);
        assert_eq!(
            TrustedDealer::play(&hand, &[Check, Check]).unwrap(),
            [-1, 1]
        );
    }

    /// The dealer also knows the card the players never see.
    #[test]
    fn the_dealer_knows_the_undealt_card() {
        let dealer = TrustedDealer::shuffled(&mut ToyRng::seeded(3));
        let hand = dealer.deal().unwrap();
        let undealt = dealer.undealt();
        assert_ne!(undealt, hand.card(0));
        assert_ne!(undealt, hand.card(1));
    }
}
