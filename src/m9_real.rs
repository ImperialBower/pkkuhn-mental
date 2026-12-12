//! Module 9 — the same table on a real curve (Pallas, arkworks 0.6).
//!
//! Every algorithm from modules 3–7 carries over unchanged; only the group
//! changes. Write it additively: `g^x` becomes `G·x`, `a·b` becomes `a + b`,
//! and `a / b` becomes `a − b`. Scalars live in `Fr`, a 255-bit field, so the
//! brute force of module 2 would take about `2^127` steps instead of 233.
//!
//! The hash is SHA-512 over a labelled transcript, not the toy FNV. Read this
//! module side by side with pkmental's `crypto/{elgamal,sigma,shuffle}.rs`.
//!
//! Still a study crate: card points have known logs (`G·1`, `G·2`, `G·3`),
//! nothing is constant time, and nobody has reviewed it. Not for real stakes.

use ark_ec::PrimeGroup;
use ark_ff::{PrimeField, Zero};
use ark_pallas::{Fr, Projective};
use ark_serialize::CanonicalSerialize;
use ark_std::UniformRand;
use pkcore::games::kuhn::KuhnCard;
use rand_core::RngCore;
use sha2::{Digest, Sha512};

use crate::MentalError;
use crate::exercise;
use crate::m0_trusted_dealer::KUHN_DECK;
use crate::m7_shuffle::Shuffle;
use crate::m8_kuhn_hand::KuhnCrypto;

/// A labelled SHA-512 transcript for Fiat–Shamir.
struct Transcript(Sha512);

impl Transcript {
    fn new(label: &[u8], context: u64) -> Self {
        let mut hasher = Sha512::new();
        hasher.update(u64::try_from(label.len()).unwrap_or(u64::MAX).to_le_bytes());
        hasher.update(label);
        hasher.update(context.to_le_bytes());
        Self(hasher)
    }

    fn point(mut self, point: &Projective) -> Self {
        let mut bytes = Vec::new();
        // Writing into a Vec cannot fail.
        let _ = point.serialize_compressed(&mut bytes);
        self.0.update(&bytes);
        self
    }

    fn masked(self, card: &PallasCiphertext) -> Self {
        self.point(&card.c1).point(&card.c2)
    }

    fn challenge(self) -> Fr {
        Fr::from_le_bytes_mod_order(&self.0.finalize())
    }

    fn bits(self, rounds: usize) -> Vec<bool> {
        let seed = self.0.finalize();
        (0..rounds)
            .map(|round| {
                let mut hasher = Sha512::new();
                hasher.update(seed);
                hasher.update(u64::try_from(round).unwrap_or(u64::MAX).to_le_bytes());
                hasher.finalize()[0] & 1 == 1
            })
            .collect()
    }
}

/// An ElGamal ciphertext on Pallas: `(G·r, M + H·r)`.
///
/// ```
/// use pkkuhn_mental::m9_real::PallasCiphertext;
///
/// let open = PallasCiphertext::open(PallasCiphertext::encode(pkcore::games::kuhn::KuhnCard::Queen));
/// assert_eq!(PallasCiphertext::decode(&open.c2), Ok(pkcore::games::kuhn::KuhnCard::Queen));
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PallasCiphertext {
    /// `G·r`.
    pub c1: Projective,
    /// `M + H·r`.
    pub c2: Projective,
}

impl PallasCiphertext {
    /// J, Q, K as `G·1`, `G·2`, `G·3`.
    ///
    /// ```
    /// use ark_ec::PrimeGroup;
    /// use pkcore::games::kuhn::KuhnCard;
    /// use pkkuhn_mental::m9_real::PallasCiphertext;
    ///
    /// assert_eq!(PallasCiphertext::encode(KuhnCard::Jack), ark_pallas::Projective::generator());
    /// ```
    pub fn encode(card: KuhnCard) -> Projective {
        let index: u64 = match card {
            KuhnCard::Jack => 1,
            KuhnCard::Queen => 2,
            KuhnCard::King => 3,
        };
        Projective::generator() * Fr::from(index)
    }

    /// The card for a point.
    ///
    /// # Errors
    ///
    /// [`MentalError::NotACard`] if the point is not one of the three encodings.
    ///
    /// ```
    /// use ark_ff::Zero;
    /// use pkkuhn_mental::{MentalError, m9_real::PallasCiphertext};
    ///
    /// assert_eq!(PallasCiphertext::decode(&ark_pallas::Projective::zero()), Err(MentalError::NotACard));
    /// ```
    pub fn decode(point: &Projective) -> Result<KuhnCard, MentalError> {
        KUHN_DECK
            .into_iter()
            .find(|&card| Self::encode(card) == *point)
            .ok_or(MentalError::NotACard)
    }

    /// The open mask `(0, M)`: anyone can read it.
    ///
    /// ```
    /// use ark_ff::Zero;
    /// use pkkuhn_mental::m9_real::PallasCiphertext;
    ///
    /// assert!(PallasCiphertext::open(ark_pallas::Projective::zero()).c1.is_zero());
    /// ```
    #[must_use]
    pub fn open(message: Projective) -> Self {
        Self {
            c1: Projective::zero(),
            c2: message,
        }
    }

    /// Remask with `s`: `(c1 + G·s, c2 + H·s)`.
    ///
    /// ```
    /// use ark_ec::PrimeGroup;
    /// use pkkuhn_mental::m9_real::PallasCiphertext;
    ///
    /// let g = ark_pallas::Projective::generator();
    /// let ct = PallasCiphertext::open(g);
    /// assert_ne!(ct.remask(&g, &ark_pallas::Fr::from(5u64)), ct);
    /// ```
    #[must_use]
    pub fn remask(&self, h: &Projective, s: &Fr) -> Self {
        exercise!(
            "m9: module 3's remask, written additively: (c1 + G*s, c2 + H*s)",
            {
                Self {
                    c1: self.c1 + Projective::generator() * s,
                    c2: self.c2 + *h * s,
                }
            }
        )
    }
}

/// A Schnorr proof of key knowledge on Pallas.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PallasSchnorr {
    /// `T = G·k`.
    pub commitment: Projective,
    /// `s = k + c·x`.
    pub response: Fr,
}

impl PallasSchnorr {
    fn challenge(public: &Projective, commitment: &Projective, context: u64) -> Fr {
        Transcript::new(b"pkkuhn-mental/schnorr", context)
            .point(&Projective::generator())
            .point(public)
            .point(commitment)
            .challenge()
    }

    /// Verify against `public` and `context`.
    ///
    /// ```
    /// use pkkuhn_mental::m8_kuhn_hand::KuhnCrypto;
    /// use pkkuhn_mental::m9_real::PallasCrypto;
    /// use pkkuhn_mental::toy::ToyRng;
    ///
    /// let (_, public, proof) = PallasCrypto.keygen(&mut ToyRng::seeded(1), 7);
    /// assert!(proof.verify(&public, 7));
    /// ```
    #[must_use]
    pub fn verify(&self, public: &Projective, context: u64) -> bool {
        exercise!("m9: module 6's verify, additively: G*s == T + H*c", {
            let challenge = Self::challenge(public, &self.commitment, context);
            Projective::generator() * self.response == self.commitment + *public * challenge
        })
    }
}

/// A Chaum–Pedersen proof on a reveal token, on Pallas.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PallasTokenProof {
    /// `(G·k, c1·k)`.
    pub commitment: (Projective, Projective),
    /// `s = k + c·x`.
    pub response: Fr,
}

impl PallasTokenProof {
    fn challenge(
        public: &Projective,
        base: &Projective,
        token: &Projective,
        commitment: &(Projective, Projective),
        context: u64,
    ) -> Fr {
        Transcript::new(b"pkkuhn-mental/token", context)
            .point(&Projective::generator())
            .point(public)
            .point(base)
            .point(token)
            .point(&commitment.0)
            .point(&commitment.1)
            .challenge()
    }

    /// Verify `token = base·x` for the key `public = G·x`.
    ///
    /// ```
    /// use pkkuhn_mental::m8_kuhn_hand::KuhnCrypto;
    /// use pkkuhn_mental::m9_real::PallasCrypto;
    /// use pkkuhn_mental::toy::ToyRng;
    ///
    /// let mut rng = ToyRng::seeded(1);
    /// let (secret, public, _) = PallasCrypto.keygen(&mut rng, 0);
    /// let card = PallasCrypto.open_deck()[0];
    /// let (token, proof) = PallasCrypto.reveal_token(&secret, &card, &mut rng, 3);
    /// assert!(proof.verify(&public, &card.c1, &token, 3));
    /// ```
    #[must_use]
    pub fn verify(
        &self,
        public: &Projective,
        base: &Projective,
        token: &Projective,
        context: u64,
    ) -> bool {
        exercise!(
            "m9: module 5's two checks, additively: G*s == T1 + H*c and base*s == T2 + token*c",
            {
                let challenge = Self::challenge(public, base, token, &self.commitment, context);
                let first = Projective::generator() * self.response
                    == self.commitment.0 + *public * challenge;
                let second = *base * self.response == self.commitment.1 + *token * challenge;
                first && second
            }
        )
    }
}

/// How one Pallas deck becomes another (see module 7's `ShuffleWitness`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PallasWitness {
    /// Output slot `i` takes input card `permutation[i]`.
    pub permutation: Vec<usize>,
    /// The remask scalar for each output slot.
    pub masks: Vec<Fr>,
}

impl PallasWitness {
    fn random<R: RngCore>(size: usize, rng: &mut R) -> Self {
        let toy = crate::m7_shuffle::ShuffleWitness::random(size, rng);
        let masks = (0..size).map(|_| Fr::rand(rng)).collect();
        Self {
            permutation: toy.permutation,
            masks,
        }
    }

    fn is_well_formed(&self, size: usize) -> bool {
        let shape = crate::m7_shuffle::ShuffleWitness {
            permutation: self.permutation.clone(),
            masks: vec![0; self.masks.len()],
        };
        shape.is_well_formed(size)
    }
}

/// A cut-and-choose shuffle proof on Pallas (see module 7).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PallasShuffleProof {
    /// The extra shuffle for each round.
    pub intermediates: Vec<Vec<PallasCiphertext>>,
    /// The link revealed for each round.
    pub openings: Vec<PallasWitness>,
}

/// [`KuhnCrypto`] on the Pallas curve.
///
/// ```
/// use pkcore::games::kuhn::KuhnAction;
/// use pkkuhn_mental::m8_kuhn_hand::MentalKuhn;
/// use pkkuhn_mental::m9_real::PallasCrypto;
/// use pkkuhn_mental::toy::ToyRng;
///
/// let record = MentalKuhn::play_hand(&PallasCrypto, &mut ToyRng::seeded(1), 1, &[KuhnAction::Bet, KuhnAction::Call]).unwrap();
/// assert_eq!(record.public_cards[1], Some(record.private[1]));
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PallasCrypto;

impl PallasCrypto {
    fn apply(
        deck: &[PallasCiphertext],
        h: &Projective,
        witness: &PallasWitness,
    ) -> Result<Vec<PallasCiphertext>, MentalError> {
        if !witness.is_well_formed(deck.len()) {
            return Err(MentalError::Malformed);
        }
        Ok(witness
            .permutation
            .iter()
            .zip(&witness.masks)
            .map(|(&from, mask)| deck[from].remask(h, mask))
            .collect())
    }

    fn link(outer: &PallasWitness, inner: &PallasWitness) -> PallasWitness {
        let mut permutation = Vec::with_capacity(outer.permutation.len());
        let mut masks = Vec::with_capacity(outer.permutation.len());
        for (&card, outer_mask) in outer.permutation.iter().zip(&outer.masks) {
            let slot = inner
                .permutation
                .iter()
                .position(|&from| from == card)
                .unwrap_or(0);
            permutation.push(slot);
            masks.push(*outer_mask - inner.masks.get(slot).copied().unwrap_or_default());
        }
        PallasWitness { permutation, masks }
    }

    fn shuffle_bits(
        h: &Projective,
        input: &[PallasCiphertext],
        output: &[PallasCiphertext],
        intermediates: &[Vec<PallasCiphertext>],
        context: u64,
    ) -> Vec<bool> {
        let mut transcript = Transcript::new(b"pkkuhn-mental/shuffle", context).point(h);
        for card in input
            .iter()
            .chain(output)
            .chain(intermediates.iter().flatten())
        {
            transcript = transcript.masked(card);
        }
        transcript.bits(intermediates.len())
    }
}

impl KuhnCrypto for PallasCrypto {
    type Secret = Fr;
    type Public = Projective;
    type KeyProof = PallasSchnorr;
    type Masked = PallasCiphertext;
    type ShuffleProof = PallasShuffleProof;
    type Token = Projective;
    type TokenProof = PallasTokenProof;

    fn keygen<R: RngCore>(&self, rng: &mut R, context: u64) -> (Fr, Projective, PallasSchnorr) {
        let secret = Fr::rand(rng);
        let public = Projective::generator() * secret;
        let nonce = Fr::rand(rng);
        let commitment = Projective::generator() * nonce;
        let challenge = PallasSchnorr::challenge(&public, &commitment, context);
        (
            secret,
            public,
            PallasSchnorr {
                commitment,
                response: nonce + challenge * secret,
            },
        )
    }

    fn verify_key(
        &self,
        public: &Projective,
        proof: &PallasSchnorr,
        context: u64,
    ) -> Result<(), MentalError> {
        if proof.verify(public, context) {
            Ok(())
        } else {
            Err(MentalError::BadKeyProof)
        }
    }

    fn joint_key(&self, publics: &[Projective]) -> Projective {
        publics.iter().copied().sum()
    }

    fn open_deck(&self) -> Vec<PallasCiphertext> {
        KUHN_DECK
            .iter()
            .map(|&card| PallasCiphertext::open(PallasCiphertext::encode(card)))
            .collect()
    }

    fn shuffle<R: RngCore>(
        &self,
        joint: &Projective,
        deck: &[PallasCiphertext],
        rng: &mut R,
        context: u64,
    ) -> Result<(Vec<PallasCiphertext>, PallasShuffleProof), MentalError> {
        let witness = PallasWitness::random(deck.len(), rng);
        let output = Self::apply(deck, joint, &witness)?;
        let mut inners = Vec::with_capacity(Shuffle::ROUNDS);
        let mut intermediates = Vec::with_capacity(Shuffle::ROUNDS);
        for _ in 0..Shuffle::ROUNDS {
            let inner = PallasWitness::random(deck.len(), rng);
            intermediates.push(Self::apply(deck, joint, &inner)?);
            inners.push(inner);
        }
        let bits = Self::shuffle_bits(joint, deck, &output, &intermediates, context);
        let openings = inners
            .into_iter()
            .zip(bits)
            .map(|(inner, bit)| {
                if bit {
                    Self::link(&witness, &inner)
                } else {
                    inner
                }
            })
            .collect();
        Ok((
            output,
            PallasShuffleProof {
                intermediates,
                openings,
            },
        ))
    }

    fn verify_shuffle(
        &self,
        joint: &Projective,
        input: &[PallasCiphertext],
        output: &[PallasCiphertext],
        proof: &PallasShuffleProof,
        context: u64,
    ) -> Result<(), MentalError> {
        let rounds = Shuffle::ROUNDS;
        if proof.intermediates.len() != rounds || proof.openings.len() != rounds {
            return Err(MentalError::BadShuffle);
        }
        let bits = Self::shuffle_bits(joint, input, output, &proof.intermediates, context);
        let all_hold = proof
            .intermediates
            .iter()
            .zip(&proof.openings)
            .zip(bits)
            .all(|((intermediate, opening), bit)| {
                let (from, to) = if bit {
                    (intermediate.as_slice(), output)
                } else {
                    (input, intermediate.as_slice())
                };
                Self::apply(from, joint, opening).is_ok_and(|moved| moved == to)
            });
        if all_hold {
            Ok(())
        } else {
            Err(MentalError::BadShuffle)
        }
    }

    fn reveal_token<R: RngCore>(
        &self,
        secret: &Fr,
        card: &PallasCiphertext,
        rng: &mut R,
        context: u64,
    ) -> (Projective, PallasTokenProof) {
        let public = Projective::generator() * secret;
        let token = card.c1 * secret;
        let nonce = Fr::rand(rng);
        let commitment = (Projective::generator() * nonce, card.c1 * nonce);
        let challenge =
            PallasTokenProof::challenge(&public, &card.c1, &token, &commitment, context);
        (
            token,
            PallasTokenProof {
                commitment,
                response: nonce + challenge * secret,
            },
        )
    }

    fn verify_token(
        &self,
        public: &Projective,
        card: &PallasCiphertext,
        token: &Projective,
        proof: &PallasTokenProof,
        context: u64,
    ) -> Result<(), MentalError> {
        if proof.verify(public, &card.c1, token, context) {
            Ok(())
        } else {
            Err(MentalError::BadTokenProof)
        }
    }

    fn open(
        &self,
        card: &PallasCiphertext,
        tokens: &[Projective],
    ) -> Result<KuhnCard, MentalError> {
        exercise!(
            "m9: module 4's unmask, additively: c2 - (sum of tokens), then decode",
            {
                let total: Projective = tokens.iter().copied().sum();
                PallasCiphertext::decode(&(card.c2 - total))
            }
        )
    }
}

#[cfg(test)]
#[allow(non_snake_case)]
mod m9_real__pallas_crypto_tests {
    use super::*;
    use crate::m8_kuhn_hand::MentalKuhn;
    use crate::toy::ToyRng;
    use pkcore::games::kuhn::KuhnAction::{Bet, Call, Check, Fold};

    /// The module-8 hand, unchanged, on the real curve.
    #[test]
    fn the_module_8_hand_runs_on_pallas() {
        for hand in 0..3 {
            let record = MentalKuhn::play_hand(
                &PallasCrypto,
                &mut ToyRng::seeded(hand),
                hand,
                &[Check, Check],
            )
            .unwrap();
            assert_eq!(
                record.public_cards,
                [Some(record.private[0]), Some(record.private[1])]
            );
            assert_ne!(record.private[0], record.private[1]);
        }
    }

    #[test]
    fn a_fold_on_pallas_reveals_nothing() {
        let record =
            MentalKuhn::play_hand(&PallasCrypto, &mut ToyRng::seeded(9), 9, &[Bet, Fold]).unwrap();
        assert_eq!(record.public_cards, [None, None]);
        assert_eq!(record.payoff, [1, -1]);
    }

    #[test]
    fn a_fake_shuffle_is_rejected() {
        let crypto = PallasCrypto;
        let mut rng = ToyRng::seeded(10);
        let (_, public, _) = crypto.keygen(&mut rng, 0);
        let input = crypto.open_deck();
        let (mut output, proof) = crypto.shuffle(&public, &input, &mut rng, 1).unwrap();
        output[0] = PallasCiphertext::open(PallasCiphertext::encode(KuhnCard::King))
            .remask(&public, &Fr::from(7u64));
        assert_eq!(
            crypto.verify_shuffle(&public, &input, &output, &proof, 1),
            Err(MentalError::BadShuffle)
        );
    }

    #[test]
    fn a_lying_token_is_rejected() {
        let crypto = PallasCrypto;
        let mut rng = ToyRng::seeded(11);
        let (secret, public, _) = crypto.keygen(&mut rng, 0);
        let card = crypto.open_deck()[1].remask(&public, &Fr::from(3u64));
        let (token, proof) = crypto.reveal_token(&secret, &card, &mut rng, 2);
        let lie = token + Projective::generator();
        assert_eq!(
            crypto.verify_token(&public, &card, &lie, &proof, 2),
            Err(MentalError::BadTokenProof)
        );
        assert!(
            crypto
                .verify_token(&public, &card, &token, &proof, 2)
                .is_ok()
        );
    }

    #[test]
    fn key_proofs_are_bound_to_their_context() {
        let (_, public, proof) = PallasCrypto.keygen(&mut ToyRng::seeded(12), 5);
        assert!(PallasCrypto.verify_key(&public, &proof, 5).is_ok());
        assert_eq!(
            PallasCrypto.verify_key(&public, &proof, 6),
            Err(MentalError::BadKeyProof)
        );
    }

    #[test]
    fn one_token_does_not_open_a_card() {
        let crypto = PallasCrypto;
        let mut rng = ToyRng::seeded(13);
        let (secret_0, public_0, _) = crypto.keygen(&mut rng, 0);
        let (secret_1, public_1, _) = crypto.keygen(&mut rng, 1);
        let joint = crypto.joint_key(&[public_0, public_1]);
        let card = crypto.open_deck()[2].remask(&joint, &Fr::from(99u64));
        let (token_0, _) = crypto.reveal_token(&secret_0, &card, &mut rng, 0);
        let (token_1, _) = crypto.reveal_token(&secret_1, &card, &mut rng, 0);
        assert_eq!(crypto.open(&card, &[token_0]), Err(MentalError::NotACard));
        assert_eq!(crypto.open(&card, &[token_0, token_1]), Ok(KuhnCard::King));
    }

    #[test]
    fn showdown_payoff_matches_cards_on_pallas() {
        let record =
            MentalKuhn::play_hand(&PallasCrypto, &mut ToyRng::seeded(14), 14, &[Bet, Call])
                .unwrap();
        let expected = if record.private[0] > record.private[1] {
            [2, -2]
        } else {
            [-2, 2]
        };
        assert_eq!(record.payoff, expected);
    }
}
