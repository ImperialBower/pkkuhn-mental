//! Module 7 — a verifiable shuffle (cut-and-choose).
//!
//! Each player shuffles in turn: permute the 3 masked cards and remask each
//! one. Nobody can see which card went where. But then a cheater could also
//! swap the Jack for a second King, and nobody could see that either.
//!
//! The fix is a proof that the output is *some* permutation-and-remask of the
//! input, without saying which. This module uses the simplest sound one,
//! Sako–Kilian cut-and-choose (pkmental uses the same idea):
//!
//! 1. For each round, the prover makes an extra shuffle `E` of the input.
//! 2. A hash of everything picks one bit per round.
//! 3. Bit 0: show how `E` comes from the input. Bit 1: show how the output
//!    comes from `E`.
//!
//! An honest prover can answer both. A cheater can prepare for only one, so
//! each round catches them half the time. 40 rounds leave `2^-40`.
//!
//! Real systems use Bayer–Groth instead: one round, far smaller proofs.

use rand_core::RngCore;

use crate::MentalError;
use crate::exercise;
use crate::m1_groups::Group;
use crate::m3_elgamal::{Ciphertext, ElGamal};
use crate::toy::{ToyHash, ToyRng};

const DOMAIN_SHUFFLE: u64 = 0x5348;

/// How one deck becomes another: `to[i] = remask(from[permutation[i]], masks[i])`.
///
/// ```
/// use pkkuhn_mental::m7_shuffle::ShuffleWitness;
///
/// let identity = ShuffleWitness { permutation: vec![0, 1, 2], masks: vec![0, 0, 0] };
/// assert!(identity.is_well_formed(3));
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShuffleWitness {
    /// Output slot `i` takes input card `permutation[i]`.
    pub permutation: Vec<usize>,
    /// The remask scalar for each output slot.
    pub masks: Vec<u64>,
}

impl ShuffleWitness {
    /// A uniformly random permutation (Fisher–Yates) with random masks.
    ///
    /// ```
    /// use pkkuhn_mental::m7_shuffle::ShuffleWitness;
    /// use pkkuhn_mental::toy::ToyRng;
    ///
    /// assert!(ShuffleWitness::random(3, &mut ToyRng::seeded(1)).is_well_formed(3));
    /// ```
    pub fn random<R: RngCore>(size: usize, rng: &mut R) -> Self {
        let mut permutation: Vec<usize> = (0..size).collect();
        for i in (1..size).rev() {
            let bound = u64::try_from(i + 1).unwrap_or(1);
            let j = usize::try_from(rng.next_u64() % bound).unwrap_or(0);
            permutation.swap(i, j);
        }
        let masks = (0..size).map(|_| ToyRng::scalar_from(rng)).collect();
        Self { permutation, masks }
    }

    /// True when `permutation` really is a permutation of `0..size` and there
    /// is one mask per slot. A verifier that skips this check can be fooled
    /// into accepting a duplicated card.
    ///
    /// ```
    /// use pkkuhn_mental::m7_shuffle::ShuffleWitness;
    ///
    /// let duplicate = ShuffleWitness { permutation: vec![0, 0, 2], masks: vec![1, 1, 1] };
    /// assert!(!duplicate.is_well_formed(3));
    /// ```
    #[must_use]
    pub fn is_well_formed(&self, size: usize) -> bool {
        let mut seen = vec![false; size];
        self.permutation.len() == size
            && self.masks.len() == size
            && self
                .permutation
                .iter()
                .all(|&index| index < size && !std::mem::replace(&mut seen[index], true))
    }
}

/// A cut-and-choose shuffle proof: one extra shuffle and one opened link per round.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShuffleProof {
    /// The extra shuffle `E` for each round.
    pub intermediates: Vec<Vec<Ciphertext>>,
    /// The link revealed for each round (input→E or E→output).
    pub openings: Vec<ShuffleWitness>,
}

/// The shuffle, its proof, and its verifier.
///
/// ```
/// use pkkuhn_mental::m3_elgamal::{Ciphertext, ElGamal};
/// use pkkuhn_mental::m7_shuffle::{Shuffle, ShuffleWitness};
/// use pkkuhn_mental::toy::ToyRng;
///
/// let mut rng = ToyRng::seeded(1);
/// let h = 64;
/// let deck: Vec<Ciphertext> = [4, 16, 64].map(Ciphertext::open).to_vec();
/// let witness = ShuffleWitness::random(3, &mut rng);
/// let shuffled = Shuffle::apply(&deck, h, &witness).unwrap();
/// let proof = Shuffle::prove(&deck, &shuffled, h, &witness, Shuffle::ROUNDS, 7, &mut rng).unwrap();
/// assert!(Shuffle::verify(&deck, &shuffled, h, &proof, Shuffle::ROUNDS, 7).is_ok());
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Shuffle;

impl Shuffle {
    /// Rounds for real use: soundness error `2^-40`.
    pub const ROUNDS: usize = 40;

    /// Permute and remask: `out[i] = remask(deck[permutation[i]], h, masks[i])`.
    ///
    /// # Errors
    ///
    /// [`MentalError::Malformed`] if the witness is not a permutation of the
    /// deck's slots with one mask each.
    ///
    /// ```
    /// use pkkuhn_mental::m3_elgamal::Ciphertext;
    /// use pkkuhn_mental::m7_shuffle::{Shuffle, ShuffleWitness};
    ///
    /// let deck = [4, 16, 64].map(Ciphertext::open);
    /// let reverse = ShuffleWitness { permutation: vec![2, 1, 0], masks: vec![0, 0, 0] };
    /// assert_eq!(Shuffle::apply(&deck, 64, &reverse).unwrap()[0], deck[2]);
    /// ```
    pub fn apply(
        deck: &[Ciphertext],
        h: u64,
        witness: &ShuffleWitness,
    ) -> Result<Vec<Ciphertext>, MentalError> {
        exercise!(
            "m7: check is_well_formed, then map each slot i to remask(deck[perm[i]], h, masks[i])",
            {
                if !witness.is_well_formed(deck.len()) {
                    return Err(MentalError::Malformed);
                }
                Ok(witness
                    .permutation
                    .iter()
                    .zip(&witness.masks)
                    .map(|(&from, &mask)| ElGamal::remask(deck[from], h, mask))
                    .collect())
            }
        )
    }

    /// Compose links. `inner` takes the input to `E`; `outer` takes the input
    /// to the output. Return the link that takes `E` to the output:
    /// slot `i` comes from the `E` slot holding input card `outer.permutation[i]`,
    /// with mask `outer.masks[i] − inner.masks[that slot]`.
    ///
    /// ```
    /// use pkkuhn_mental::m7_shuffle::{Shuffle, ShuffleWitness};
    ///
    /// let same = ShuffleWitness { permutation: vec![1, 2, 0], masks: vec![5, 6, 7] };
    /// let link = Shuffle::link(&same, &same);
    /// assert_eq!(link.permutation, vec![0, 1, 2]);
    /// assert_eq!(link.masks, vec![0, 0, 0]);
    /// ```
    #[must_use]
    pub fn link(outer: &ShuffleWitness, inner: &ShuffleWitness) -> ShuffleWitness {
        exercise!(
            "m7: for each i find k with inner.perm[k] == outer.perm[i]; mask = outer.masks[i] - inner.masks[k] mod Q",
            {
                let mut permutation = Vec::with_capacity(outer.permutation.len());
                let mut masks = Vec::with_capacity(outer.permutation.len());
                for (&card, &outer_mask) in outer.permutation.iter().zip(&outer.masks) {
                    let slot = inner
                        .permutation
                        .iter()
                        .position(|&from| from == card)
                        .unwrap_or(0);
                    permutation.push(slot);
                    masks.push(Group::scalar_sub(
                        outer_mask,
                        inner.masks.get(slot).copied().unwrap_or(0),
                    ));
                }
                ShuffleWitness { permutation, masks }
            }
        )
    }

    /// Check one round: bit 0 means `opening` takes `input` to `intermediate`;
    /// bit 1 means it takes `intermediate` to `output`.
    ///
    /// ```
    /// use pkkuhn_mental::m3_elgamal::Ciphertext;
    /// use pkkuhn_mental::m7_shuffle::{Shuffle, ShuffleWitness};
    ///
    /// let deck = [4, 16, 64].map(Ciphertext::open).to_vec();
    /// let identity = ShuffleWitness { permutation: vec![0, 1, 2], masks: vec![0, 0, 0] };
    /// assert!(Shuffle::check_round(&deck, &deck, 64, &deck, false, &identity));
    /// ```
    #[must_use]
    pub fn check_round(
        input: &[Ciphertext],
        output: &[Ciphertext],
        h: u64,
        intermediate: &[Ciphertext],
        bit: bool,
        opening: &ShuffleWitness,
    ) -> bool {
        exercise!(
            "m7: pick (from, to) by the bit, then Shuffle::apply(from, h, opening) == Ok(to)",
            {
                let (from, to) = if bit {
                    (intermediate, output)
                } else {
                    (input, intermediate)
                };
                Self::apply(from, h, opening).is_ok_and(|moved| moved == to)
            }
        )
    }

    /// One challenge bit per round, from a hash of the whole statement.
    ///
    /// ```
    /// use pkkuhn_mental::m3_elgamal::Ciphertext;
    /// use pkkuhn_mental::m7_shuffle::Shuffle;
    ///
    /// let deck = [4, 16, 64].map(Ciphertext::open).to_vec();
    /// assert_eq!(Shuffle::challenge_bits(&deck, &deck, 64, &[deck.clone()], 1).len(), 1);
    /// ```
    #[must_use]
    pub fn challenge_bits(
        input: &[Ciphertext],
        output: &[Ciphertext],
        h: u64,
        intermediates: &[Vec<Ciphertext>],
        context: u64,
    ) -> Vec<bool> {
        let mut parts = vec![DOMAIN_SHUFFLE, context, h];
        for deck in std::iter::once(input).chain(std::iter::once(output)) {
            parts.extend(deck.iter().flat_map(|ct| [ct.c1, ct.c2]));
        }
        for deck in intermediates {
            parts.extend(deck.iter().flat_map(|ct| [ct.c1, ct.c2]));
        }
        let seed = ToyHash::of(&parts);
        (0..intermediates.len())
            .map(|round| ToyHash::of(&[seed, u64::try_from(round).unwrap_or(0)]) >> 63 == 1)
            .collect()
    }

    /// Prove `output = apply(input, h, witness)` in `rounds` rounds.
    ///
    /// # Errors
    ///
    /// [`MentalError::Malformed`] if the witness does not fit the deck.
    ///
    /// ```
    /// use pkkuhn_mental::m3_elgamal::Ciphertext;
    /// use pkkuhn_mental::m7_shuffle::{Shuffle, ShuffleWitness};
    /// use pkkuhn_mental::toy::ToyRng;
    ///
    /// let mut rng = ToyRng::seeded(2);
    /// let deck = [4, 16, 64].map(Ciphertext::open).to_vec();
    /// let witness = ShuffleWitness::random(3, &mut rng);
    /// let out = Shuffle::apply(&deck, 64, &witness).unwrap();
    /// let proof = Shuffle::prove(&deck, &out, 64, &witness, 5, 0, &mut rng).unwrap();
    /// assert_eq!(proof.openings.len(), 5);
    /// ```
    pub fn prove<R: RngCore>(
        input: &[Ciphertext],
        output: &[Ciphertext],
        h: u64,
        witness: &ShuffleWitness,
        rounds: usize,
        context: u64,
        rng: &mut R,
    ) -> Result<ShuffleProof, MentalError> {
        let mut inner_witnesses = Vec::with_capacity(rounds);
        let mut intermediates = Vec::with_capacity(rounds);
        for _ in 0..rounds {
            let inner = ShuffleWitness::random(input.len(), rng);
            intermediates.push(Self::apply(input, h, &inner)?);
            inner_witnesses.push(inner);
        }
        let bits = Self::challenge_bits(input, output, h, &intermediates, context);
        let openings = inner_witnesses
            .into_iter()
            .zip(bits)
            .map(|(inner, bit)| {
                if bit {
                    Self::link(witness, &inner)
                } else {
                    inner
                }
            })
            .collect();
        Ok(ShuffleProof {
            intermediates,
            openings,
        })
    }

    /// Verify a shuffle proof. The verifier fixes `rounds`; a proof with any
    /// other count is rejected, or a cheater would just send one round.
    ///
    /// # Errors
    ///
    /// [`MentalError::BadShuffle`] if the round count is wrong or any round fails.
    ///
    /// ```
    /// use pkkuhn_mental::m3_elgamal::Ciphertext;
    /// use pkkuhn_mental::m7_shuffle::{Shuffle, ShuffleProof};
    ///
    /// let deck = [4, 16, 64].map(Ciphertext::open).to_vec();
    /// let empty = ShuffleProof { intermediates: vec![], openings: vec![] };
    /// assert!(Shuffle::verify(&deck, &deck, 64, &empty, Shuffle::ROUNDS, 0).is_err());
    /// ```
    pub fn verify(
        input: &[Ciphertext],
        output: &[Ciphertext],
        h: u64,
        proof: &ShuffleProof,
        rounds: usize,
        context: u64,
    ) -> Result<(), MentalError> {
        if proof.intermediates.len() != rounds || proof.openings.len() != rounds {
            return Err(MentalError::BadShuffle);
        }
        let bits = Self::challenge_bits(input, output, h, &proof.intermediates, context);
        let all_hold = proof
            .intermediates
            .iter()
            .zip(&proof.openings)
            .zip(bits)
            .all(|((intermediate, opening), bit)| {
                Self::check_round(input, output, h, intermediate, bit, opening)
            });
        if all_hold {
            Ok(())
        } else {
            Err(MentalError::BadShuffle)
        }
    }
}

/// A cheater who tries to prove a fake shuffle by guessing each round's bit.
///
/// ```
/// use pkkuhn_mental::m3_elgamal::Ciphertext;
/// use pkkuhn_mental::m7_shuffle::{Shuffle, ShuffleCheater};
/// use pkkuhn_mental::toy::ToyRng;
///
/// let deck = [4, 16, 64].map(Ciphertext::open).to_vec();
/// let fake = [64, 16, 64].map(Ciphertext::open).to_vec(); // Jack became a King
/// let proof = ShuffleCheater::attempt(&deck, &fake, 64, Shuffle::ROUNDS, &mut ToyRng::seeded(1));
/// assert!(Shuffle::verify(&deck, &fake, 64, &proof, Shuffle::ROUNDS, 0).is_err());
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ShuffleCheater;

impl ShuffleCheater {
    /// Build a proof for `fake_output`. For each round, guess the bit: for 0,
    /// make `E` from the input; for 1, make `E` so that `fake_output` comes
    /// from it. A wrong guess leaves a link the cheater cannot show.
    ///
    /// ```
    /// use pkkuhn_mental::m3_elgamal::Ciphertext;
    /// use pkkuhn_mental::m7_shuffle::ShuffleCheater;
    /// use pkkuhn_mental::toy::ToyRng;
    ///
    /// let deck = [4, 16, 64].map(Ciphertext::open).to_vec();
    /// let proof = ShuffleCheater::attempt(&deck, &deck, 64, 3, &mut ToyRng::seeded(1));
    /// assert_eq!(proof.intermediates.len(), 3);
    /// ```
    pub fn attempt<R: RngCore>(
        input: &[Ciphertext],
        fake_output: &[Ciphertext],
        h: u64,
        rounds: usize,
        rng: &mut R,
    ) -> ShuffleProof {
        let mut intermediates = Vec::with_capacity(rounds);
        let mut prepared = Vec::with_capacity(rounds);
        for _ in 0..rounds {
            let guess_one = rng.next_u64() >> 63 == 1;
            let witness = ShuffleWitness::random(input.len(), rng);
            if guess_one {
                // E[k] = remask(fake[perm[k]], m[k])  ⇒  fake[i] = remask(E[perm⁻¹[i]], −m[perm⁻¹[i]])
                let intermediate: Vec<Ciphertext> = witness
                    .permutation
                    .iter()
                    .zip(&witness.masks)
                    .map(|(&from, &mask)| ElGamal::remask(fake_output[from], h, mask))
                    .collect();
                let mut inverse = vec![0; input.len()];
                for (slot, &from) in witness.permutation.iter().enumerate() {
                    inverse[from] = slot;
                }
                let masks = inverse
                    .iter()
                    .map(|&slot| Group::scalar_sub(0, witness.masks[slot]))
                    .collect();
                intermediates.push(intermediate);
                prepared.push(ShuffleWitness {
                    permutation: inverse,
                    masks,
                });
            } else {
                let intermediate = witness
                    .permutation
                    .iter()
                    .zip(&witness.masks)
                    .map(|(&from, &mask)| ElGamal::remask(input[from], h, mask))
                    .collect();
                intermediates.push(intermediate);
                prepared.push(witness);
            }
        }
        ShuffleProof {
            intermediates,
            openings: prepared,
        }
    }
}

#[cfg(test)]
#[allow(non_snake_case)]
mod m7_shuffle__shuffle_tests {
    use super::*;
    use crate::m0_trusted_dealer::KUHN_DECK;
    use crate::m4_threshold::Threshold;
    use pkcore::games::kuhn::KuhnCard;

    struct Setup {
        x: u64,
        h: u64,
        deck: Vec<Ciphertext>,
    }

    impl Setup {
        fn new(rng: &mut ToyRng) -> Self {
            let x = rng.scalar();
            let h = Group::g_pow(x);
            let deck = KUHN_DECK
                .iter()
                .map(|&card| Ciphertext::open(ElGamal::encode(card)))
                .collect();
            Self { x, h, deck }
        }

        fn jack_becomes_king(&self, rng: &mut ToyRng) -> Vec<Ciphertext> {
            let king = ElGamal::encode(KuhnCard::King);
            let queen = ElGamal::encode(KuhnCard::Queen);
            [king, queen, king]
                .iter()
                .map(|&m| ElGamal::mask(m, self.h, rng.scalar()))
                .collect()
        }
    }

    #[test]
    fn apply_keeps_the_same_three_cards() {
        let mut rng = ToyRng::seeded(71);
        let setup = Setup::new(&mut rng);
        let witness = ShuffleWitness::random(3, &mut rng);
        let out = Shuffle::apply(&setup.deck, setup.h, &witness).unwrap();
        let mut cards: Vec<KuhnCard> = out
            .iter()
            .map(|&ct| {
                ElGamal::decode(Threshold::unmask_with(
                    ct,
                    &[Threshold::reveal_token(ct, setup.x)],
                ))
                .unwrap()
            })
            .collect();
        cards.sort();
        assert_eq!(cards, KUHN_DECK);
    }

    #[test]
    fn apply_rejects_a_duplicating_witness() {
        let setup = Setup::new(&mut ToyRng::seeded(72));
        let duplicate = ShuffleWitness {
            permutation: vec![2, 2, 1],
            masks: vec![1, 1, 1],
        };
        assert_eq!(
            Shuffle::apply(&setup.deck, setup.h, &duplicate),
            Err(MentalError::Malformed)
        );
    }

    #[test]
    fn honest_proofs_verify() {
        let mut rng = ToyRng::seeded(73);
        let setup = Setup::new(&mut rng);
        for context in 0..10 {
            let witness = ShuffleWitness::random(3, &mut rng);
            let out = Shuffle::apply(&setup.deck, setup.h, &witness).unwrap();
            let proof = Shuffle::prove(
                &setup.deck,
                &out,
                setup.h,
                &witness,
                Shuffle::ROUNDS,
                context,
                &mut rng,
            )
            .unwrap();
            assert_eq!(
                Shuffle::verify(&setup.deck, &out, setup.h, &proof, Shuffle::ROUNDS, context),
                Ok(())
            );
            assert!(
                Shuffle::verify(
                    &setup.deck,
                    &out,
                    setup.h,
                    &proof,
                    Shuffle::ROUNDS,
                    context + 1
                )
                .is_err()
            );
        }
    }

    #[test]
    fn link_composes_correctly() {
        let mut rng = ToyRng::seeded(74);
        let setup = Setup::new(&mut rng);
        let outer = ShuffleWitness::random(3, &mut rng);
        let inner = ShuffleWitness::random(3, &mut rng);
        let output = Shuffle::apply(&setup.deck, setup.h, &outer).unwrap();
        let intermediate = Shuffle::apply(&setup.deck, setup.h, &inner).unwrap();
        let link = Shuffle::link(&outer, &inner);
        assert_eq!(
            Shuffle::apply(&intermediate, setup.h, &link).unwrap(),
            output
        );
    }

    /// The aha: with one round, a cheater gets through about half the time.
    #[test]
    fn one_round_lets_a_cheater_through_half_the_time() {
        let mut rng = ToyRng::seeded(75);
        let setup = Setup::new(&mut rng);
        let fake = setup.jack_becomes_king(&mut rng);
        let wins = (0..400)
            .filter(|&context| {
                let proof = ShuffleCheater::attempt(&setup.deck, &fake, setup.h, 1, &mut rng);
                Shuffle::verify(&setup.deck, &fake, setup.h, &proof, 1, context).is_ok()
            })
            .count();
        assert!((140..=260).contains(&wins), "cheater won {wins} of 400");
    }

    /// With 40 rounds the same cheater never gets through.
    #[test]
    fn forty_rounds_stop_the_cheater() {
        let mut rng = ToyRng::seeded(76);
        let setup = Setup::new(&mut rng);
        let fake = setup.jack_becomes_king(&mut rng);
        let wins = (0..400)
            .filter(|&context| {
                let proof =
                    ShuffleCheater::attempt(&setup.deck, &fake, setup.h, Shuffle::ROUNDS, &mut rng);
                Shuffle::verify(
                    &setup.deck,
                    &fake,
                    setup.h,
                    &proof,
                    Shuffle::ROUNDS,
                    context,
                )
                .is_ok()
            })
            .count();
        assert_eq!(wins, 0);
    }

    /// Fiat–Shamir makes grinding possible: a cheater can retry offline until
    /// the hash agrees with every guess. 8 rounds fall in a few hundred tries.
    #[test]
    fn few_rounds_can_be_ground_offline() {
        let mut rng = ToyRng::seeded(77);
        let setup = Setup::new(&mut rng);
        let fake = setup.jack_becomes_king(&mut rng);
        let tries = (1..=5_000).find(|_| {
            let proof = ShuffleCheater::attempt(&setup.deck, &fake, setup.h, 8, &mut rng);
            Shuffle::verify(&setup.deck, &fake, setup.h, &proof, 8, 0).is_ok()
        });
        assert!(tries.is_some());
    }

    /// The verifier sets the round count, not the prover.
    #[test]
    fn verifier_rejects_a_short_proof() {
        let mut rng = ToyRng::seeded(78);
        let setup = Setup::new(&mut rng);
        let witness = ShuffleWitness::random(3, &mut rng);
        let out = Shuffle::apply(&setup.deck, setup.h, &witness).unwrap();
        let proof = Shuffle::prove(&setup.deck, &out, setup.h, &witness, 1, 0, &mut rng).unwrap();
        assert_eq!(
            Shuffle::verify(&setup.deck, &out, setup.h, &proof, Shuffle::ROUNDS, 0),
            Err(MentalError::BadShuffle)
        );
    }

    #[test]
    fn well_formed_rejects_wrong_lengths() {
        let short = ShuffleWitness {
            permutation: vec![0, 1],
            masks: vec![0, 0],
        };
        assert!(!short.is_well_formed(3));
        let out_of_range = ShuffleWitness {
            permutation: vec![0, 1, 3],
            masks: vec![0, 0, 0],
        };
        assert!(!out_of_range.is_well_formed(3));
    }
}
