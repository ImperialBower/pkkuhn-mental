//! Module 8 — a full hand of Kuhn poker with no dealer.
//!
//! Every piece from modules 3–7, behind one trait, [`KuhnCrypto`]:
//!
//! 1. **Keys.** Each seat makes a key and proves it (Schnorr). Joint key.
//! 2. **Shuffle.** The open deck `J Q K` is shuffled by seat 0, then seat 1.
//!    Each shuffle carries a proof the other seat checks.
//! 3. **Deal.** Slot 0 goes to seat 0, slot 1 to seat 1. For your slot, the
//!    other seat sends a reveal token with a proof; you add your own token in
//!    private. Slot 2 gets no tokens: nobody ever learns it.
//! 4. **Bet.** Plain Kuhn betting. The cards play no part in it.
//! 5. **Settle.** A fold settles with no cards shown. A showdown publishes
//!    both seats' own tokens, so everyone opens both cards, and pkcore's
//!    [`KuhnState`] scores the hand.
//!
//! pkcore's `KuhnState` needs both cards when it is made. With no dealer,
//! nobody knows both cards until showdown, so [`KuhnBetting`] tracks the
//! betting alone and `KuhnState` is made only at showdown.
//!
//! This is the in-process topology: one function plays both seats. A real
//! table runs each seat on its own machine and sends the same events.

use std::fmt;

use pkcore::games::kuhn::{KuhnAction, KuhnCard, KuhnHistory, KuhnState};
use rand_core::RngCore;

use crate::MentalError;
use crate::exercise;
use crate::m0_trusted_dealer::KUHN_DECK;
use crate::m3_elgamal::{Ciphertext, ElGamal};
use crate::m4_threshold::Threshold;
use crate::m6_fiat_shamir::{HedgedNonce, SchnorrProof, TokenProof};
use crate::m7_shuffle::{Shuffle, ShuffleProof, ShuffleWitness};
use crate::toy::ToyHash;

/// The card layer a Kuhn table needs. A mini version of pkmental's `CardCrypto`.
///
/// Every `context` is a number that binds a proof to one table, hand, step
/// and slot, so a proof cannot be replayed somewhere else.
pub trait KuhnCrypto {
    /// A seat's secret key share.
    type Secret: Clone;
    /// A public key (one seat's, or the joint key).
    type Public: Clone + fmt::Debug + PartialEq;
    /// A proof that a seat knows its secret key.
    type KeyProof: Clone + fmt::Debug;
    /// One masked card.
    type Masked: Clone + fmt::Debug + PartialEq;
    /// A proof that a shuffle is honest.
    type ShuffleProof: Clone + fmt::Debug;
    /// A reveal token: one seat's share of an unmask.
    type Token: Clone + fmt::Debug;
    /// A proof that a reveal token is honest.
    type TokenProof: Clone + fmt::Debug;

    /// Make a key share and its proof.
    fn keygen<R: RngCore>(
        &self,
        rng: &mut R,
        context: u64,
    ) -> (Self::Secret, Self::Public, Self::KeyProof);

    /// Check a key proof (the rogue-key gate).
    ///
    /// # Errors
    ///
    /// [`MentalError::BadKeyProof`] if the proof fails.
    fn verify_key(
        &self,
        public: &Self::Public,
        proof: &Self::KeyProof,
        context: u64,
    ) -> Result<(), MentalError>;

    /// Combine every seat's key into the joint key.
    fn joint_key(&self, publics: &[Self::Public]) -> Self::Public;

    /// The open deck `J Q K`, masked with no randomness.
    fn open_deck(&self) -> Vec<Self::Masked>;

    /// Shuffle and remask under the joint key, with a proof.
    ///
    /// # Errors
    ///
    /// [`MentalError::Malformed`] if the deck has the wrong shape.
    fn shuffle<R: RngCore>(
        &self,
        joint: &Self::Public,
        deck: &[Self::Masked],
        rng: &mut R,
        context: u64,
    ) -> Result<(Vec<Self::Masked>, Self::ShuffleProof), MentalError>;

    /// Check a shuffle proof.
    ///
    /// # Errors
    ///
    /// [`MentalError::BadShuffle`] if the output is not a shuffle of the input.
    fn verify_shuffle(
        &self,
        joint: &Self::Public,
        input: &[Self::Masked],
        output: &[Self::Masked],
        proof: &Self::ShuffleProof,
        context: u64,
    ) -> Result<(), MentalError>;

    /// Make this seat's reveal token for a card, with a proof.
    fn reveal_token<R: RngCore>(
        &self,
        secret: &Self::Secret,
        card: &Self::Masked,
        rng: &mut R,
        context: u64,
    ) -> (Self::Token, Self::TokenProof);

    /// Check a reveal token against the seat's public key.
    ///
    /// # Errors
    ///
    /// [`MentalError::BadTokenProof`] if the proof fails.
    fn verify_token(
        &self,
        public: &Self::Public,
        card: &Self::Masked,
        token: &Self::Token,
        proof: &Self::TokenProof,
        context: u64,
    ) -> Result<(), MentalError>;

    /// Open a card with every seat's token.
    ///
    /// # Errors
    ///
    /// [`MentalError::NotACard`] if the tokens do not open it to J, Q or K.
    fn open(&self, card: &Self::Masked, tokens: &[Self::Token]) -> Result<KuhnCard, MentalError>;
}

/// [`KuhnCrypto`] on the toy group, built from modules 3–7.
///
/// ```
/// use pkkuhn_mental::m8_kuhn_hand::{KuhnCrypto, ToyKuhnCrypto};
///
/// assert_eq!(ToyKuhnCrypto.open_deck().len(), 3);
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ToyKuhnCrypto;

impl KuhnCrypto for ToyKuhnCrypto {
    type Secret = u64;
    type Public = u64;
    type KeyProof = SchnorrProof;
    type Masked = Ciphertext;
    type ShuffleProof = ShuffleProof;
    type Token = u64;
    type TokenProof = TokenProof;

    fn keygen<R: RngCore>(&self, rng: &mut R, context: u64) -> (u64, u64, SchnorrProof) {
        let secret = crate::toy::ToyRng::scalar_from(rng);
        let nonce = HedgedNonce::draw(secret, context, rng);
        (
            secret,
            crate::m1_groups::Group::g_pow(secret),
            SchnorrProof::prove(secret, nonce, context),
        )
    }

    fn verify_key(
        &self,
        public: &u64,
        proof: &SchnorrProof,
        context: u64,
    ) -> Result<(), MentalError> {
        if proof.verify(*public, context) {
            Ok(())
        } else {
            Err(MentalError::BadKeyProof)
        }
    }

    fn joint_key(&self, publics: &[u64]) -> u64 {
        Threshold::joint_key(publics)
    }

    fn open_deck(&self) -> Vec<Ciphertext> {
        KUHN_DECK
            .iter()
            .map(|&card| Ciphertext::open(ElGamal::encode(card)))
            .collect()
    }

    fn shuffle<R: RngCore>(
        &self,
        joint: &u64,
        deck: &[Ciphertext],
        rng: &mut R,
        context: u64,
    ) -> Result<(Vec<Ciphertext>, ShuffleProof), MentalError> {
        let witness = ShuffleWitness::random(deck.len(), rng);
        let output = Shuffle::apply(deck, *joint, &witness)?;
        let proof = Shuffle::prove(
            deck,
            &output,
            *joint,
            &witness,
            Shuffle::ROUNDS,
            context,
            rng,
        )?;
        Ok((output, proof))
    }

    fn verify_shuffle(
        &self,
        joint: &u64,
        input: &[Ciphertext],
        output: &[Ciphertext],
        proof: &ShuffleProof,
        context: u64,
    ) -> Result<(), MentalError> {
        Shuffle::verify(input, output, *joint, proof, Shuffle::ROUNDS, context)
    }

    fn reveal_token<R: RngCore>(
        &self,
        secret: &u64,
        card: &Ciphertext,
        rng: &mut R,
        context: u64,
    ) -> (u64, TokenProof) {
        let nonce = HedgedNonce::draw(*secret, context, rng);
        (
            Threshold::reveal_token(*card, *secret),
            TokenProof::prove(*secret, card.c1, nonce, context),
        )
    }

    fn verify_token(
        &self,
        public: &u64,
        card: &Ciphertext,
        token: &u64,
        proof: &TokenProof,
        context: u64,
    ) -> Result<(), MentalError> {
        if proof.verify(*public, card.c1, *token, context) {
            Ok(())
        } else {
            Err(MentalError::BadTokenProof)
        }
    }

    fn open(&self, card: &Ciphertext, tokens: &[u64]) -> Result<KuhnCard, MentalError> {
        ElGamal::decode(Threshold::unmask_with(*card, tokens))
    }
}

/// Kuhn betting without cards: who acts, what is legal, how a fold settles.
///
/// ```
/// use pkcore::games::kuhn::KuhnAction;
/// use pkkuhn_mental::m8_kuhn_hand::KuhnBetting;
///
/// let betting = KuhnBetting::default().apply(KuhnAction::Bet).unwrap().apply(KuhnAction::Fold).unwrap();
/// assert_eq!(betting.fold_payoff(), Some([1, -1]));
/// ```
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct KuhnBetting {
    history: KuhnHistory,
}

impl KuhnBetting {
    /// The actions taken so far.
    ///
    /// ```
    /// use pkkuhn_mental::m8_kuhn_hand::KuhnBetting;
    ///
    /// assert!(KuhnBetting::default().history().is_empty());
    /// ```
    #[must_use]
    pub fn history(&self) -> &KuhnHistory {
        &self.history
    }

    /// The legal actions now; empty once the hand is over.
    ///
    /// ```
    /// use pkcore::games::kuhn::KuhnAction;
    /// use pkkuhn_mental::m8_kuhn_hand::KuhnBetting;
    ///
    /// assert_eq!(KuhnBetting::default().legal_actions(), vec![KuhnAction::Check, KuhnAction::Bet]);
    /// ```
    #[must_use]
    pub fn legal_actions(&self) -> Vec<KuhnAction> {
        use KuhnAction::{Bet, Call, Check, Fold};
        match self.history.as_slice() {
            [] | [Check] => vec![Check, Bet],
            [Bet] | [Check, Bet] => vec![Fold, Call],
            _ => vec![],
        }
    }

    /// The seat to act, or `None` when the hand is over.
    ///
    /// ```
    /// use pkkuhn_mental::m8_kuhn_hand::KuhnBetting;
    ///
    /// assert_eq!(KuhnBetting::default().current_seat(), Some(0));
    /// ```
    #[must_use]
    pub fn current_seat(&self) -> Option<usize> {
        if self.legal_actions().is_empty() {
            None
        } else {
            Some(self.history.len() % 2)
        }
    }

    /// Take an action.
    ///
    /// # Errors
    ///
    /// [`MentalError::IllegalAction`] if the action is not legal now.
    ///
    /// ```
    /// use pkcore::games::kuhn::KuhnAction;
    /// use pkkuhn_mental::m8_kuhn_hand::KuhnBetting;
    ///
    /// assert!(KuhnBetting::default().apply(KuhnAction::Call).is_err());
    /// ```
    pub fn apply(&self, action: KuhnAction) -> Result<Self, MentalError> {
        if self.legal_actions().contains(&action) {
            Ok(Self {
                history: self.history.push(action),
            })
        } else {
            Err(MentalError::IllegalAction)
        }
    }

    /// True once no one can act.
    ///
    /// ```
    /// use pkkuhn_mental::m8_kuhn_hand::KuhnBetting;
    ///
    /// assert!(!KuhnBetting::default().is_over());
    /// ```
    #[must_use]
    pub fn is_over(&self) -> bool {
        self.current_seat().is_none()
    }

    /// The payoff if the hand ended in a fold. No cards are needed.
    ///
    /// ```
    /// use pkcore::games::kuhn::KuhnAction;
    /// use pkkuhn_mental::m8_kuhn_hand::KuhnBetting;
    ///
    /// let check_check = KuhnBetting::default().apply(KuhnAction::Check).unwrap().apply(KuhnAction::Check).unwrap();
    /// assert_eq!(check_check.fold_payoff(), None); // a showdown
    /// ```
    #[must_use]
    pub fn fold_payoff(&self) -> Option<[i32; 2]> {
        use KuhnAction::{Bet, Check, Fold};
        match self.history.as_slice() {
            [Bet, Fold] => Some([1, -1]),
            [Check, Bet, Fold] => Some([-1, 1]),
            _ => None,
        }
    }
}

/// One public step of a hand, for the log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    /// A seat published its key and a proof; the other seat checked it.
    KeyShare {
        /// The seat.
        seat: usize,
    },
    /// A seat shuffled the deck with a proof; the other seat checked it.
    Shuffle {
        /// The seat.
        seat: usize,
    },
    /// A seat sent its token for another seat's card, with a proof.
    DealToken {
        /// Who sent the token.
        from: usize,
        /// Whose card it opens.
        to: usize,
    },
    /// A betting action.
    Action {
        /// The seat.
        seat: usize,
        /// The action.
        action: KuhnAction,
    },
    /// At showdown, a seat published its own token for its own card.
    ShowdownToken {
        /// The seat.
        seat: usize,
    },
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyShare { seat } => write!(f, "seat {seat}: key + Schnorr proof"),
            Self::Shuffle { seat } => write!(f, "seat {seat}: shuffle + proof"),
            Self::DealToken { from, to } => {
                write!(f, "seat {from}: token for seat {to}'s card + proof")
            }
            Self::Action { seat, action } => write!(f, "seat {seat}: {action}"),
            Self::ShowdownToken { seat } => {
                write!(f, "seat {seat}: shows own card (token + proof)")
            }
        }
    }
}

/// What a finished hand produced.
#[derive(Clone, Debug)]
pub struct HandRecord<C: KuhnCrypto> {
    /// Every public step, in order.
    pub log: Vec<Event>,
    /// The card each seat saw in private.
    pub private: [KuhnCard; 2],
    /// What everyone saw: both cards at a showdown, nothing after a fold.
    pub public_cards: [Option<KuhnCard>; 2],
    /// Chips won, `[seat 0, seat 1]`.
    pub payoff: [i32; 2],
    /// The final masked deck. Slot 2 was never opened.
    pub deck: Vec<C::Masked>,
}

/// The keys of both seats in an in-process game.
#[derive(Clone, Debug)]
pub struct Seats<C: KuhnCrypto> {
    /// Each seat's secret share.
    pub secrets: [C::Secret; 2],
    /// Each seat's public key.
    pub publics: [C::Public; 2],
}

/// Plays a hand of mental Kuhn poker end to end.
///
/// ```
/// use pkcore::games::kuhn::KuhnAction;
/// use pkkuhn_mental::m8_kuhn_hand::{MentalKuhn, ToyKuhnCrypto};
/// use pkkuhn_mental::toy::ToyRng;
///
/// let record = MentalKuhn::play_hand(&ToyKuhnCrypto, &mut ToyRng::seeded(1), 1, &[KuhnAction::Bet, KuhnAction::Fold]).unwrap();
/// assert_eq!(record.payoff, [1, -1]);
/// assert_eq!(record.public_cards, [None, None]); // a fold shows nothing
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MentalKuhn;

impl MentalKuhn {
    const STEP_KEY: u64 = 1;
    const STEP_SHUFFLE: u64 = 2;
    const STEP_DEAL: u64 = 3;
    const STEP_OWN: u64 = 4;
    const STEP_SHOWDOWN: u64 = 5;

    /// A context number that binds a proof to `(hand, step, seat, slot)`.
    ///
    /// ```
    /// use pkkuhn_mental::m8_kuhn_hand::MentalKuhn;
    ///
    /// assert_ne!(MentalKuhn::context(1, 3, 0, 0), MentalKuhn::context(2, 3, 0, 0));
    /// ```
    #[must_use]
    pub fn context(hand: u64, step: u64, seat: usize, slot: usize) -> u64 {
        let seat = u64::try_from(seat).unwrap_or(u64::MAX);
        let slot = u64::try_from(slot).unwrap_or(u64::MAX);
        ToyHash::of(&[hand, step, seat, slot])
    }

    /// Step 1: both seats make keys; each checks the other's proof.
    ///
    /// # Errors
    ///
    /// [`MentalError::BadKeyProof`] if a key proof fails.
    ///
    /// ```
    /// use pkkuhn_mental::m8_kuhn_hand::{MentalKuhn, ToyKuhnCrypto};
    /// use pkkuhn_mental::toy::ToyRng;
    ///
    /// let seats = MentalKuhn::make_seats(&ToyKuhnCrypto, &mut ToyRng::seeded(1), 1).unwrap();
    /// assert_ne!(seats.publics[0], seats.publics[1]);
    /// ```
    pub fn make_seats<C: KuhnCrypto, R: RngCore>(
        crypto: &C,
        rng: &mut R,
        hand: u64,
    ) -> Result<Seats<C>, MentalError> {
        let context_0 = Self::context(hand, Self::STEP_KEY, 0, 0);
        let context_1 = Self::context(hand, Self::STEP_KEY, 1, 0);
        let (secret_0, public_0, proof_0) = crypto.keygen(rng, context_0);
        let (secret_1, public_1, proof_1) = crypto.keygen(rng, context_1);
        crypto.verify_key(&public_0, &proof_0, context_0)?;
        crypto.verify_key(&public_1, &proof_1, context_1)?;
        Ok(Seats {
            secrets: [secret_0, secret_1],
            publics: [public_0, public_1],
        })
    }

    /// Step 3, for one seat: the other seat sends its token for `seat`'s card
    /// with a proof; `seat` checks it, adds its own token in private, and
    /// opens the card. Only `seat` learns it.
    ///
    /// # Errors
    ///
    /// [`MentalError::BadTokenProof`] if the other seat's token fails its
    /// proof, or [`MentalError::NotACard`] if the card does not open.
    ///
    /// ```
    /// use pkkuhn_mental::m8_kuhn_hand::{KuhnCrypto, MentalKuhn, ToyKuhnCrypto};
    /// use pkkuhn_mental::toy::ToyRng;
    ///
    /// let mut rng = ToyRng::seeded(1);
    /// let crypto = ToyKuhnCrypto;
    /// let seats = MentalKuhn::make_seats(&crypto, &mut rng, 1).unwrap();
    /// let joint = crypto.joint_key(&seats.publics);
    /// let (deck, _) = crypto.shuffle(&joint, &crypto.open_deck(), &mut rng, 0).unwrap();
    /// let card_0 = MentalKuhn::deal_private(&crypto, &mut rng, 1, &deck, 0, &seats).unwrap();
    /// let card_1 = MentalKuhn::deal_private(&crypto, &mut rng, 1, &deck, 1, &seats).unwrap();
    /// assert_ne!(card_0, card_1);
    /// ```
    pub fn deal_private<C: KuhnCrypto, R: RngCore>(
        crypto: &C,
        rng: &mut R,
        hand: u64,
        deck: &[C::Masked],
        seat: usize,
        seats: &Seats<C>,
    ) -> Result<KuhnCard, MentalError> {
        exercise!(
            "m8: other = 1 - seat; other's token + verify_token; own token; crypto.open(card, [theirs, own])",
            {
                let other = 1 - seat;
                let card = deck.get(seat).ok_or(MentalError::Malformed)?;
                let context = Self::context(hand, Self::STEP_DEAL, other, seat);
                let (theirs, proof) =
                    crypto.reveal_token(&seats.secrets[other], card, rng, context);
                crypto.verify_token(&seats.publics[other], card, &theirs, &proof, context)?;
                let (own, _) = crypto.reveal_token(
                    &seats.secrets[seat],
                    card,
                    rng,
                    Self::context(hand, Self::STEP_OWN, seat, seat),
                );
                crypto.open(card, &[theirs, own])
            }
        )
    }

    /// Step 5 at a showdown: every seat publishes both tokens for each dealt
    /// card, with proofs, and everyone opens both cards.
    ///
    /// # Errors
    ///
    /// [`MentalError::BadTokenProof`] or [`MentalError::NotACard`].
    ///
    /// ```
    /// use pkkuhn_mental::m8_kuhn_hand::{KuhnCrypto, MentalKuhn, ToyKuhnCrypto};
    /// use pkkuhn_mental::toy::ToyRng;
    ///
    /// let mut rng = ToyRng::seeded(1);
    /// let crypto = ToyKuhnCrypto;
    /// let seats = MentalKuhn::make_seats(&crypto, &mut rng, 1).unwrap();
    /// let deck = crypto.open_deck(); // unshuffled: J, Q
    /// let cards = MentalKuhn::showdown(&crypto, &mut rng, 1, &deck, &seats).unwrap();
    /// assert_eq!(cards.map(|c| c.to_string()), ["J", "Q"]);
    /// ```
    pub fn showdown<C: KuhnCrypto, R: RngCore>(
        crypto: &C,
        rng: &mut R,
        hand: u64,
        deck: &[C::Masked],
        seats: &Seats<C>,
    ) -> Result<[KuhnCard; 2], MentalError> {
        let mut cards = [KuhnCard::Jack; 2];
        for (slot, card_out) in cards.iter_mut().enumerate() {
            let card = deck.get(slot).ok_or(MentalError::Malformed)?;
            let mut tokens = Vec::with_capacity(2);
            for seat in 0..2 {
                let context = Self::context(hand, Self::STEP_SHOWDOWN, seat, slot);
                let (token, proof) = crypto.reveal_token(&seats.secrets[seat], card, rng, context);
                crypto.verify_token(&seats.publics[seat], card, &token, &proof, context)?;
                tokens.push(token);
            }
            *card_out = crypto.open(card, &tokens)?;
        }
        Ok(cards)
    }

    /// Play a whole hand: keys, two proven shuffles, private deal, betting,
    /// then a fold or a showdown scored by pkcore.
    ///
    /// # Errors
    ///
    /// [`MentalError::IllegalAction`] if `actions` is not a legal, finished
    /// Kuhn hand; any proof failure from the steps above.
    ///
    /// ```
    /// use pkcore::games::kuhn::KuhnAction;
    /// use pkkuhn_mental::m8_kuhn_hand::{MentalKuhn, ToyKuhnCrypto};
    /// use pkkuhn_mental::toy::ToyRng;
    ///
    /// let record = MentalKuhn::play_hand(&ToyKuhnCrypto, &mut ToyRng::seeded(2), 2, &[KuhnAction::Check, KuhnAction::Check]).unwrap();
    /// assert_eq!(record.public_cards[0], Some(record.private[0]));
    /// ```
    pub fn play_hand<C: KuhnCrypto, R: RngCore>(
        crypto: &C,
        rng: &mut R,
        hand: u64,
        actions: &[KuhnAction],
    ) -> Result<HandRecord<C>, MentalError> {
        let mut log = Vec::new();

        let seats = Self::make_seats(crypto, rng, hand)?;
        log.extend([Event::KeyShare { seat: 0 }, Event::KeyShare { seat: 1 }]);
        let joint = crypto.joint_key(&seats.publics);

        let mut deck = crypto.open_deck();
        for seat in 0..2 {
            let context = Self::context(hand, Self::STEP_SHUFFLE, seat, 0);
            let (shuffled, proof) = crypto.shuffle(&joint, &deck, rng, context)?;
            crypto.verify_shuffle(&joint, &deck, &shuffled, &proof, context)?;
            deck = shuffled;
            log.push(Event::Shuffle { seat });
        }

        let private = [
            Self::deal_private(crypto, rng, hand, &deck, 0, &seats)?,
            Self::deal_private(crypto, rng, hand, &deck, 1, &seats)?,
        ];
        log.extend([
            Event::DealToken { from: 1, to: 0 },
            Event::DealToken { from: 0, to: 1 },
        ]);

        let mut betting = KuhnBetting::default();
        for &action in actions {
            let seat = betting.current_seat().ok_or(MentalError::IllegalAction)?;
            betting = betting.apply(action)?;
            log.push(Event::Action { seat, action });
        }
        if !betting.is_over() {
            return Err(MentalError::IllegalAction);
        }

        let (payoff, public_cards) = if let Some(payoff) = betting.fold_payoff() {
            (payoff, [None, None])
        } else {
            let cards = Self::showdown(crypto, rng, hand, &deck, &seats)?;
            log.extend([
                Event::ShowdownToken { seat: 0 },
                Event::ShowdownToken { seat: 1 },
            ]);
            let mut state = KuhnState::new(cards[0], cards[1])?;
            for &action in actions {
                state = state.apply(action)?;
            }
            (state.payoff()?, [Some(cards[0]), Some(cards[1])])
        };

        Ok(HandRecord {
            log,
            private,
            public_cards,
            payoff,
            deck,
        })
    }
}

#[cfg(test)]
#[allow(non_snake_case)]
mod m8_kuhn_hand__mental_kuhn_tests {
    use super::*;
    use crate::toy::ToyRng;
    use KuhnAction::{Bet, Call, Check, Fold};

    #[test]
    fn showdown_reveals_the_privately_dealt_cards() {
        for hand in 0..10 {
            let record = MentalKuhn::play_hand(
                &ToyKuhnCrypto,
                &mut ToyRng::seeded(hand),
                hand,
                &[Bet, Call],
            )
            .unwrap();
            assert_eq!(
                record.public_cards,
                [Some(record.private[0]), Some(record.private[1])]
            );
            assert_ne!(record.private[0], record.private[1]);
            let winner_is_0 = record.private[0] > record.private[1];
            assert_eq!(record.payoff, if winner_is_0 { [2, -2] } else { [-2, 2] });
        }
    }

    /// The aha: a fold settles with nothing shown.
    #[test]
    fn a_fold_reveals_nothing() {
        let record = MentalKuhn::play_hand(
            &ToyKuhnCrypto,
            &mut ToyRng::seeded(81),
            81,
            &[Check, Bet, Fold],
        )
        .unwrap();
        assert_eq!(record.payoff, [-1, 1]);
        assert_eq!(record.public_cards, [None, None]);
        assert!(
            !record
                .log
                .iter()
                .any(|event| matches!(event, Event::ShowdownToken { .. }))
        );
    }

    /// The aha: slot 2 is the third card, but only someone holding *both*
    /// secrets could open it. In a real game nobody does.
    #[test]
    fn the_undealt_card_is_the_third_card_and_stays_masked() {
        let crypto = ToyKuhnCrypto;
        let mut rng = ToyRng::seeded(82);
        let seats = MentalKuhn::make_seats(&crypto, &mut rng, 82).unwrap();
        let joint = crypto.joint_key(&seats.publics);
        let (deck, _) = crypto
            .shuffle(&joint, &crypto.open_deck(), &mut rng, 0)
            .unwrap();
        let dealt = [0, 1].map(|seat| {
            MentalKuhn::deal_private(&crypto, &mut rng, 82, &deck, seat, &seats).unwrap()
        });
        let god_view = [0, 1].map(|seat| {
            crypto
                .reveal_token(&seats.secrets[seat], &deck[2], &mut rng, 0)
                .0
        });
        let undealt = crypto.open(&deck[2], &god_view).unwrap();
        assert!(!dealt.contains(&undealt));
        assert_ne!(crypto.open(&deck[2], &[]), Ok(undealt));
        assert_ne!(crypto.open(&deck[2], &god_view[..1]), Ok(undealt));
    }

    #[test]
    fn deals_vary_across_hands() {
        let mut seen = std::collections::HashSet::new();
        for hand in 0..30 {
            let record = MentalKuhn::play_hand(
                &ToyKuhnCrypto,
                &mut ToyRng::seeded(100 + hand),
                hand,
                &[Bet, Fold],
            )
            .unwrap();
            seen.insert(record.private);
        }
        assert_eq!(seen.len(), 6, "all 6 deals of 2 cards from 3 should appear");
    }

    #[test]
    fn illegal_or_unfinished_betting_is_rejected() {
        let mut rng = ToyRng::seeded(83);
        assert_eq!(
            MentalKuhn::play_hand(&ToyKuhnCrypto, &mut rng, 1, &[Call]).err(),
            Some(MentalError::IllegalAction)
        );
        assert_eq!(
            MentalKuhn::play_hand(&ToyKuhnCrypto, &mut rng, 1, &[Check]).err(),
            Some(MentalError::IllegalAction)
        );
        assert_eq!(
            MentalKuhn::play_hand(&ToyKuhnCrypto, &mut rng, 1, &[Bet, Fold, Check]).err(),
            Some(MentalError::IllegalAction)
        );
    }

    #[test]
    fn a_shuffle_proof_does_not_transfer_to_another_hand() {
        let crypto = ToyKuhnCrypto;
        let mut rng = ToyRng::seeded(84);
        let seats = MentalKuhn::make_seats(&crypto, &mut rng, 1).unwrap();
        let joint = crypto.joint_key(&seats.publics);
        let input = crypto.open_deck();
        let context = MentalKuhn::context(1, 2, 0, 0);
        let (output, proof) = crypto.shuffle(&joint, &input, &mut rng, context).unwrap();
        assert!(
            crypto
                .verify_shuffle(&joint, &input, &output, &proof, context)
                .is_ok()
        );
        let other_hand = MentalKuhn::context(2, 2, 0, 0);
        assert_eq!(
            crypto.verify_shuffle(&joint, &input, &output, &proof, other_hand),
            Err(MentalError::BadShuffle)
        );
    }

    #[test]
    fn a_key_proof_does_not_transfer_to_another_seat() {
        let crypto = ToyKuhnCrypto;
        let (_, public, proof) = crypto.keygen(&mut ToyRng::seeded(85), 10);
        assert!(crypto.verify_key(&public, &proof, 10).is_ok());
        assert_eq!(
            crypto.verify_key(&public, &proof, 11),
            Err(MentalError::BadKeyProof)
        );
    }

    #[test]
    fn betting_tracks_seats_and_settles_folds() {
        let betting = KuhnBetting::default().apply(Check).unwrap();
        assert_eq!(betting.current_seat(), Some(1));
        let betting = betting.apply(Bet).unwrap();
        assert_eq!(betting.current_seat(), Some(0));
        assert_eq!(betting.legal_actions(), vec![Fold, Call]);
        let over = betting.apply(Fold).unwrap();
        assert!(over.is_over());
        assert_eq!(over.fold_payoff(), Some([-1, 1]));
        assert_eq!(over.history().len(), 3);
    }

    #[test]
    fn event_display_reads_like_a_log() {
        assert_eq!(
            Event::Action {
                seat: 1,
                action: Call
            }
            .to_string(),
            "seat 1: Call"
        );
        assert_eq!(
            Event::Shuffle { seat: 0 }.to_string(),
            "seat 0: shuffle + proof"
        );
    }
}
