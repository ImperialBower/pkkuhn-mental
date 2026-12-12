//! Module 6 — Fiat–Shamir: no verifier in the loop.
//!
//! In a game log there is no live verifier to send a challenge. Fiat–Shamir
//! replaces it with a hash of the transcript: `c = H(everything public so far)`.
//! Two rules make that safe, and this module breaks each one:
//!
//! 1. **Hash the whole statement.** Leave out part of it (here: the reveal
//!    token) and a cheater picks that part *after* seeing the challenge. This
//!    is the "Frozen Heart" bug class (Trail of Bits, 2022).
//! 2. **Never reuse a nonce.** Two proofs with the same `k` give away `x`.
//!    A restored VM or wasm snapshot can replay the RNG and do exactly this.
//!    The fix is a *hedged* nonce: hash fresh randomness with the secret and
//!    the context, so a replayed RNG still gives a new nonce.

use rand_core::RngCore;

use crate::exercise;
use crate::m1_groups::Group;
use crate::m5_sigma::{ChaumPedersen, Schnorr};
use crate::toy::{G, Q, ToyHash, ToyRng};

const DOMAIN_SCHNORR: u64 = 0x5343;
const DOMAIN_TOKEN: u64 = 0x4350;
const DOMAIN_NONCE: u64 = 0x4e4f;

/// The Fiat–Shamir challenge: a hash of the parts, as a scalar in `1..Q`.
///
/// ```
/// use pkkuhn_mental::m6_fiat_shamir::FiatShamir;
/// use pkkuhn_mental::toy::Q;
///
/// assert!((1..Q).contains(&FiatShamir::challenge(&[1, 2, 3])));
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FiatShamir;

impl FiatShamir {
    /// Hash `parts` to a non-zero scalar.
    ///
    /// ```
    /// use pkkuhn_mental::m6_fiat_shamir::FiatShamir;
    ///
    /// assert_eq!(FiatShamir::challenge(&[9]), FiatShamir::challenge(&[9]));
    /// ```
    #[must_use]
    pub fn challenge(parts: &[u64]) -> u64 {
        1 + ToyHash::of(parts) % (Q - 1)
    }
}

/// A non-interactive Schnorr proof: the commitment and the response.
///
/// ```
/// use pkkuhn_mental::m1_groups::Group;
/// use pkkuhn_mental::m6_fiat_shamir::SchnorrProof;
///
/// let proof = SchnorrProof::prove(13, 77, 1);
/// assert!(proof.verify(Group::g_pow(13), 1));
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SchnorrProof {
    /// `t = g^k`.
    pub commitment: u64,
    /// `s = k + c·x`.
    pub response: u64,
}

impl SchnorrProof {
    /// Prove knowledge of `secret`, bound to `context` (table, hand, seat…).
    ///
    /// ```
    /// use pkkuhn_mental::m6_fiat_shamir::SchnorrProof;
    ///
    /// assert_eq!(SchnorrProof::prove(13, 77, 1).commitment, pkkuhn_mental::m5_sigma::Schnorr::commit(77));
    /// ```
    #[must_use]
    pub fn prove(secret: u64, nonce: u64, context: u64) -> Self {
        exercise!(
            "m6: t = g^k; c = Self::challenge(context, g^x, t); s = Schnorr::respond(x, k, c)",
            {
                let commitment = Schnorr::commit(nonce);
                let challenge = Self::challenge(context, Group::g_pow(secret), commitment);
                Self {
                    commitment,
                    response: Schnorr::respond(secret, nonce, challenge),
                }
            }
        )
    }

    /// Verify against `public` and the same `context`.
    ///
    /// ```
    /// use pkkuhn_mental::m1_groups::Group;
    /// use pkkuhn_mental::m6_fiat_shamir::SchnorrProof;
    ///
    /// assert!(!SchnorrProof::prove(13, 77, 1).verify(Group::g_pow(13), 2));
    /// ```
    #[must_use]
    pub fn verify(&self, public: u64, context: u64) -> bool {
        exercise!(
            "m6: recompute c from (context, public, commitment), then Schnorr::verify",
            {
                let challenge = Self::challenge(context, public, self.commitment);
                Schnorr::verify(public, self.commitment, challenge, self.response)
            }
        )
    }

    /// The challenge this proof uses: domain tag, context, `g`, `h`, `t`.
    ///
    /// ```
    /// use pkkuhn_mental::m6_fiat_shamir::SchnorrProof;
    ///
    /// assert_ne!(SchnorrProof::challenge(1, 16, 4), SchnorrProof::challenge(2, 16, 4));
    /// ```
    #[must_use]
    pub fn challenge(context: u64, public: u64, commitment: u64) -> u64 {
        FiatShamir::challenge(&[DOMAIN_SCHNORR, context, G, public, commitment])
    }
}

/// A Chaum–Pedersen proof that a reveal token is honest.
///
/// ```
/// use pkkuhn_mental::m1_groups::Group;
/// use pkkuhn_mental::m6_fiat_shamir::TokenProof;
///
/// let (x, base) = (13, 64);
/// let proof = TokenProof::prove(x, base, 77, 1);
/// assert!(proof.verify(Group::g_pow(x), base, Group::pow(base, x), 1));
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TokenProof {
    /// `(g^k, base^k)`.
    pub commitment: (u64, u64),
    /// `s = k + c·x`.
    pub response: u64,
}

impl TokenProof {
    /// Prove `token = base^secret` for the key `g^secret`. The challenge
    /// hashes the full statement, *token included*.
    ///
    /// ```
    /// use pkkuhn_mental::m6_fiat_shamir::TokenProof;
    ///
    /// use pkkuhn_mental::m1_groups::Group;
    ///
    /// assert_eq!(TokenProof::prove(13, 64, 77, 1).commitment, (Group::g_pow(77), Group::pow(64, 77)));
    /// ```
    #[must_use]
    pub fn prove(secret: u64, base: u64, nonce: u64, context: u64) -> Self {
        let commitment = ChaumPedersen::commit(base, nonce);
        let token = Group::pow(base, secret);
        let challenge = Self::challenge(context, Group::g_pow(secret), base, token, commitment);
        Self {
            commitment,
            response: Schnorr::respond(secret, nonce, challenge),
        }
    }

    /// Verify the token against the player's key, the card's `c1`, and `context`.
    ///
    /// ```
    /// use pkkuhn_mental::m1_groups::Group;
    /// use pkkuhn_mental::m6_fiat_shamir::TokenProof;
    ///
    /// let proof = TokenProof::prove(13, 64, 77, 1);
    /// assert!(!proof.verify(Group::g_pow(13), 64, 5, 1));
    /// ```
    #[must_use]
    pub fn verify(&self, public: u64, base: u64, token: u64, context: u64) -> bool {
        let challenge = Self::challenge(context, public, base, token, self.commitment);
        ChaumPedersen::verify(
            public,
            base,
            token,
            self.commitment,
            challenge,
            self.response,
        )
    }

    /// The **weak** prover: the challenge hashes only the commitment. Do not
    /// copy this; it exists to be broken.
    ///
    /// ```
    /// use pkkuhn_mental::m1_groups::Group;
    /// use pkkuhn_mental::m6_fiat_shamir::TokenProof;
    ///
    /// let proof = TokenProof::prove_weak(13, 64, 77);
    /// assert!(proof.verify_weak(Group::g_pow(13), 64, Group::pow(64, 13)));
    /// ```
    #[must_use]
    pub fn prove_weak(secret: u64, base: u64, nonce: u64) -> Self {
        let commitment = ChaumPedersen::commit(base, nonce);
        let challenge = Self::weak_challenge(commitment);
        Self {
            commitment,
            response: Schnorr::respond(secret, nonce, challenge),
        }
    }

    /// The **weak** verifier, matching [`TokenProof::prove_weak`].
    ///
    /// ```
    /// use pkkuhn_mental::m1_groups::Group;
    /// use pkkuhn_mental::m6_fiat_shamir::TokenProof;
    ///
    /// assert!(!TokenProof::prove_weak(13, 64, 77).verify_weak(Group::g_pow(13), 64, 5));
    /// ```
    #[must_use]
    pub fn verify_weak(&self, public: u64, base: u64, token: u64) -> bool {
        let challenge = Self::weak_challenge(self.commitment);
        ChaumPedersen::verify(
            public,
            base,
            token,
            self.commitment,
            challenge,
            self.response,
        )
    }

    /// The full-statement challenge.
    ///
    /// ```
    /// use pkkuhn_mental::m6_fiat_shamir::TokenProof;
    ///
    /// assert_ne!(TokenProof::challenge(1, 16, 64, 5, (4, 64)), TokenProof::challenge(1, 16, 64, 6, (4, 64)));
    /// ```
    #[must_use]
    pub fn challenge(
        context: u64,
        public: u64,
        base: u64,
        token: u64,
        commitment: (u64, u64),
    ) -> u64 {
        FiatShamir::challenge(&[
            DOMAIN_TOKEN,
            context,
            G,
            public,
            base,
            token,
            commitment.0,
            commitment.1,
        ])
    }

    /// The weak challenge: the commitment only.
    ///
    /// ```
    /// use pkkuhn_mental::m6_fiat_shamir::TokenProof;
    ///
    /// assert_eq!(TokenProof::weak_challenge((4, 64)), TokenProof::weak_challenge((4, 64)));
    /// ```
    #[must_use]
    pub fn weak_challenge(commitment: (u64, u64)) -> u64 {
        FiatShamir::challenge(&[commitment.0, commitment.1])
    }
}

/// The Frozen Heart attack on the weak token proof.
///
/// ```
/// use pkkuhn_mental::m1_groups::Group;
/// use pkkuhn_mental::m6_fiat_shamir::FrozenHeart;
/// use pkkuhn_mental::toy::ToyRng;
///
/// let (x, base) = (13, 64);
/// let (fake, proof) = FrozenHeart::forge_weak_token(x, base, &mut ToyRng::seeded(1));
/// assert_ne!(fake, Group::pow(base, x));
/// assert!(proof.verify_weak(Group::g_pow(x), base, fake));
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FrozenHeart;

impl FrozenHeart {
    /// Forge a *false* token with a proof the weak verifier accepts.
    ///
    /// Pick `t1 = g^k` honestly but `t2` at random. Hash to get `c`. Set
    /// `s = k + c·x`, which passes the first check. Then *choose the token*
    /// to pass the second: `d = (base^s / t2)^(1/c)`. The hash never saw `d`.
    ///
    /// ```
    /// use pkkuhn_mental::m1_groups::Group;
    /// use pkkuhn_mental::m6_fiat_shamir::FrozenHeart;
    /// use pkkuhn_mental::toy::ToyRng;
    ///
    /// let (fake, proof) = FrozenHeart::forge_weak_token(13, 64, &mut ToyRng::seeded(2));
    /// assert!(proof.verify_weak(Group::g_pow(13), 64, fake));
    /// ```
    #[must_use]
    pub fn forge_weak_token(secret: u64, base: u64, rng: &mut ToyRng) -> (u64, TokenProof) {
        exercise!(
            "m6: t1=g^k, t2=g^r (random), c=weak_challenge, s=k+c*x, d=(base^s/t2)^(c^-1 mod Q)",
            {
                let nonce = rng.scalar();
                let commitment = (Group::g_pow(nonce), Group::g_pow(rng.scalar()));
                let challenge = TokenProof::weak_challenge(commitment);
                let response = Schnorr::respond(secret, nonce, challenge);
                let ratio = Group::div(Group::pow(base, response), commitment.1);
                let fake = Group::pow(ratio, Group::scalar_inverse(challenge));
                (
                    fake,
                    TokenProof {
                        commitment,
                        response,
                    },
                )
            }
        )
    }
}

/// Recovering a secret key from two proofs that share a nonce.
///
/// ```
/// use pkkuhn_mental::m1_groups::Group;
/// use pkkuhn_mental::m6_fiat_shamir::{NonceReuse, SchnorrProof};
///
/// let x = 13;
/// let first = (SchnorrProof::prove(x, 77, 1), 1);
/// let second = (SchnorrProof::prove(x, 77, 2), 2);
/// assert_eq!(NonceReuse::recover_secret(Group::g_pow(x), first, second), Some(x));
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NonceReuse;

impl NonceReuse {
    /// Given two `(proof, context)` pairs for one key, return the secret if
    /// they share a commitment (so a nonce) and have different challenges.
    ///
    /// `s1 − s2 = (c1 − c2)·x`, so `x = (s1 − s2) / (c1 − c2) mod Q`.
    ///
    /// ```
    /// use pkkuhn_mental::m1_groups::Group;
    /// use pkkuhn_mental::m6_fiat_shamir::{NonceReuse, SchnorrProof};
    ///
    /// let fresh = (SchnorrProof::prove(13, 77, 1), 1);
    /// let other = (SchnorrProof::prove(13, 78, 2), 2);
    /// assert_eq!(NonceReuse::recover_secret(Group::g_pow(13), fresh, other), None);
    /// ```
    #[must_use]
    pub fn recover_secret(
        public: u64,
        first: (SchnorrProof, u64),
        second: (SchnorrProof, u64),
    ) -> Option<u64> {
        exercise!(
            "m6: same commitment? then x = (s1 - s2) / (c1 - c2) mod Q",
            {
                let ((proof_a, context_a), (proof_b, context_b)) = (first, second);
                if proof_a.commitment != proof_b.commitment {
                    return None;
                }
                let challenge_a = SchnorrProof::challenge(context_a, public, proof_a.commitment);
                let challenge_b = SchnorrProof::challenge(context_b, public, proof_b.commitment);
                if challenge_a == challenge_b {
                    return None;
                }
                let numerator = Group::scalar_sub(proof_a.response, proof_b.response);
                let denominator = Group::scalar_sub(challenge_a, challenge_b);
                Some(Group::scalar_mul(
                    numerator,
                    Group::scalar_inverse(denominator),
                ))
            }
        )
    }
}

/// A hedged nonce: fresh randomness, the secret and the context, hashed.
///
/// ```
/// use pkkuhn_mental::m6_fiat_shamir::HedgedNonce;
///
/// assert_ne!(HedgedNonce::derive(13, 1, 99), HedgedNonce::derive(13, 2, 99));
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HedgedNonce;

impl HedgedNonce {
    /// `k = H(domain, secret, context, fresh)` as a scalar in `1..Q`. If the
    /// RNG replays, `fresh` repeats, but a new context still gives a new `k`.
    /// If the RNG is fine, `k` is unpredictable even to someone who knows the
    /// context.
    ///
    /// ```
    /// use pkkuhn_mental::m6_fiat_shamir::HedgedNonce;
    ///
    /// assert_eq!(HedgedNonce::derive(13, 1, 99), HedgedNonce::derive(13, 1, 99));
    /// ```
    #[must_use]
    pub fn derive(secret: u64, context: u64, fresh: u64) -> u64 {
        exercise!(
            "m6: FiatShamir::challenge over (DOMAIN_NONCE, secret, context, fresh)",
            { FiatShamir::challenge(&[DOMAIN_NONCE, secret, context, fresh]) }
        )
    }

    /// Draw `fresh` from `rng` and derive the hedged nonce.
    ///
    /// ```
    /// use pkkuhn_mental::m6_fiat_shamir::HedgedNonce;
    /// use pkkuhn_mental::toy::{Q, ToyRng};
    ///
    /// assert!((1..Q).contains(&HedgedNonce::draw(13, 1, &mut ToyRng::seeded(1))));
    /// ```
    pub fn draw<R: RngCore>(secret: u64, context: u64, rng: &mut R) -> u64 {
        Self::derive(secret, context, rng.next_u64())
    }
}

#[cfg(test)]
#[allow(non_snake_case)]
mod m6_fiat_shamir__fiat_shamir_tests {
    use super::*;

    #[test]
    fn honest_schnorr_proof_verifies_only_in_its_context() {
        let mut rng = ToyRng::seeded(61);
        for context in 0..50 {
            let (x, k) = (rng.scalar(), rng.scalar());
            let proof = SchnorrProof::prove(x, k, context);
            assert!(proof.verify(Group::g_pow(x), context));
            assert!(!proof.verify(Group::g_pow(x), context + 1000));
        }
    }

    #[test]
    fn honest_token_proof_verifies() {
        let mut rng = ToyRng::seeded(62);
        for context in 0..50 {
            let (x, k) = (rng.scalar(), rng.scalar());
            let base = Group::g_pow(rng.scalar());
            let proof = TokenProof::prove(x, base, k, context);
            assert!(proof.verify(Group::g_pow(x), base, Group::pow(base, x), context));
        }
    }

    /// The aha, part 1: with the token left out of the hash, a player forges a
    /// false token that the weak verifier accepts.
    #[test]
    fn frozen_heart_forges_a_false_token() {
        let mut rng = ToyRng::seeded(63);
        let mut lucky = 0;
        for _ in 0..500 {
            let (x, base) = (rng.scalar(), Group::g_pow(rng.scalar()));
            let (fake, proof) = FrozenHeart::forge_weak_token(x, base, &mut rng);
            assert!(proof.verify_weak(Group::g_pow(x), base, fake));
            if fake != Group::pow(base, x) && proof.verify(Group::g_pow(x), base, fake, 0) {
                lucky += 1;
            }
        }
        // The strong verifier lets a forgery through only when its challenge
        // happens to equal the weak one: about 1 in 232 here, 1 in 2^252 on Pallas.
        assert!(lucky <= 10, "{lucky} lucky forgeries of 500");
    }

    /// The fix: hash the full statement. Now the forged token fails.
    #[test]
    fn hashing_the_whole_statement_stops_the_forgery() {
        let mut rng = ToyRng::seeded(64);
        let (x, base) = (rng.scalar(), Group::g_pow(rng.scalar()));
        let (fake, proof) = FrozenHeart::forge_weak_token(x, base, &mut rng);
        assert_ne!(fake, Group::pow(base, x));
        assert!(!proof.verify(Group::g_pow(x), base, fake, 0));
    }

    /// The aha, part 2: one reused nonce, two contexts, and the key is gone.
    #[test]
    fn reused_nonce_leaks_the_secret() {
        let mut rng = ToyRng::seeded(65);
        let (x, k) = (rng.scalar(), rng.scalar());
        let first = (SchnorrProof::prove(x, k, 10), 10);
        let second = (SchnorrProof::prove(x, k, 11), 11);
        assert_eq!(
            NonceReuse::recover_secret(Group::g_pow(x), first, second),
            Some(x)
        );
    }

    /// The fix: a replayed RNG gives the same `fresh`, but a hedged nonce
    /// still differs per context, so nothing leaks.
    #[test]
    fn hedged_nonce_survives_a_replayed_rng() {
        let x = 13;
        let (mut run_a, mut run_b) = (ToyRng::seeded(66), ToyRng::seeded(66));
        let k_a = HedgedNonce::draw(x, 10, &mut run_a);
        let k_b = HedgedNonce::draw(x, 11, &mut run_b);
        assert_ne!(k_a, k_b);
        let first = (SchnorrProof::prove(x, k_a, 10), 10);
        let second = (SchnorrProof::prove(x, k_b, 11), 11);
        assert_eq!(
            NonceReuse::recover_secret(Group::g_pow(x), first, second),
            None
        );
    }

    #[test]
    fn challenge_is_never_zero() {
        assert!((0..1_000).all(|part| FiatShamir::challenge(&[part]) != 0));
    }
}
