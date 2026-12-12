//! Module 5 — sigma protocols: proving you play fair without showing secrets.
//!
//! A sigma protocol has three moves: the prover **commits** (`t = g^k` for a
//! fresh nonce `k`), the verifier sends a random **challenge** `c`, and the
//! prover **responds** `s = k + c·x mod Q`. The verifier checks `g^s = t · h^c`.
//!
//! - **Schnorr** proves "I know `x` with `h = g^x`". At key setup it blocks the
//!   rogue-key attack below.
//! - **Chaum–Pedersen** proves "my reveal token `d = c1^x` uses the *same* `x`
//!   as my public key `h = g^x`". It stops a player lying with a bad token.
//!
//! Here the challenge is an argument (interactive). Module 6 makes it a hash.

use crate::exercise;
use crate::m1_groups::Group;

/// Schnorr's proof of knowledge of a discrete log.
///
/// ```
/// use pkkuhn_mental::m1_groups::Group;
/// use pkkuhn_mental::m5_sigma::Schnorr;
///
/// let (x, k, c) = (13, 77, 5);
/// let t = Schnorr::commit(k);
/// let s = Schnorr::respond(x, k, c);
/// assert!(Schnorr::verify(Group::g_pow(x), t, c, s));
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Schnorr;

impl Schnorr {
    /// Move 1: commit to a fresh nonce, `t = g^k`.
    ///
    /// ```
    /// use pkkuhn_mental::m5_sigma::Schnorr;
    ///
    /// assert_eq!(Schnorr::commit(1), 4);
    /// ```
    #[must_use]
    pub fn commit(nonce: u64) -> u64 {
        Group::g_pow(nonce)
    }

    /// Move 3: respond to challenge `c` with `s = k + c·x mod Q`.
    ///
    /// ```
    /// use pkkuhn_mental::m5_sigma::Schnorr;
    ///
    /// assert_eq!(Schnorr::respond(2, 3, 4), 11);
    /// ```
    #[must_use]
    pub fn respond(secret: u64, nonce: u64, challenge: u64) -> u64 {
        exercise!("m5: k + c*x mod Q  (Group::scalar_add / scalar_mul)", {
            Group::scalar_add(nonce, Group::scalar_mul(challenge, secret))
        })
    }

    /// Verify: `g^s == t · h^c`.
    ///
    /// ```
    /// use pkkuhn_mental::m1_groups::Group;
    /// use pkkuhn_mental::m5_sigma::Schnorr;
    ///
    /// assert!(!Schnorr::verify(Group::g_pow(13), Schnorr::commit(77), 5, 0));
    /// ```
    #[must_use]
    pub fn verify(public: u64, commitment: u64, challenge: u64, response: u64) -> bool {
        exercise!("m5: g^s == t * h^c", {
            Group::g_pow(response) == Group::mul(commitment, Group::pow(public, challenge))
        })
    }
}

/// Chaum–Pedersen: two logs are equal, `log_g(h) = log_base(d)`.
///
/// For a reveal token, `base` is the card's `c1` and `d` is the token.
///
/// ```
/// use pkkuhn_mental::m1_groups::Group;
/// use pkkuhn_mental::m5_sigma::ChaumPedersen;
///
/// let (x, base, k, c) = (13, 64, 77, 5);
/// let (t1, t2) = ChaumPedersen::commit(base, k);
/// let s = pkkuhn_mental::m5_sigma::Schnorr::respond(x, k, c);
/// assert!(ChaumPedersen::verify(Group::g_pow(x), base, Group::pow(base, x), (t1, t2), c, s));
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ChaumPedersen;

impl ChaumPedersen {
    /// Move 1: commit with one nonce on both bases, `(g^k, base^k)`.
    ///
    /// ```
    /// use pkkuhn_mental::m5_sigma::ChaumPedersen;
    ///
    /// assert_eq!(ChaumPedersen::commit(16, 1), (4, 16));
    /// ```
    #[must_use]
    pub fn commit(base: u64, nonce: u64) -> (u64, u64) {
        (Group::g_pow(nonce), Group::pow(base, nonce))
    }

    /// Verify both equations: `g^s == t1 · h^c` and `base^s == t2 · d^c`.
    /// The response is computed exactly like Schnorr's.
    ///
    /// ```
    /// use pkkuhn_mental::m1_groups::Group;
    /// use pkkuhn_mental::m5_sigma::ChaumPedersen;
    ///
    /// let wrong_token = 5;
    /// assert!(!ChaumPedersen::verify(Group::g_pow(13), 64, wrong_token, ChaumPedersen::commit(64, 77), 5, 0));
    /// ```
    #[must_use]
    pub fn verify(
        public: u64,
        base: u64,
        token: u64,
        commitment: (u64, u64),
        challenge: u64,
        response: u64,
    ) -> bool {
        exercise!("m5: check both g^s == t1*h^c AND base^s == t2*d^c", {
            let first =
                Group::g_pow(response) == Group::mul(commitment.0, Group::pow(public, challenge));
            let second = Group::pow(base, response)
                == Group::mul(commitment.1, Group::pow(token, challenge));
            first && second
        })
    }
}

/// The rogue-key attack on a joint key.
///
/// Player 1 waits for player 0's key `h_0`, then publishes `h_1 = g^a / h_0`.
/// The joint key becomes `h_0 · h_1 = g^a`, and player 1 alone knows `a`.
///
/// ```
/// use pkkuhn_mental::m1_groups::Group;
/// use pkkuhn_mental::m5_sigma::RogueKey;
///
/// let honest = Group::g_pow(50);
/// let rogue = RogueKey::forge_public_key(honest, 9);
/// assert_eq!(Group::mul(honest, rogue), Group::g_pow(9));
/// ```
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RogueKey;

impl RogueKey {
    /// The rogue public key `g^attacker_secret / honest_public`.
    ///
    /// ```
    /// use pkkuhn_mental::m5_sigma::RogueKey;
    ///
    /// assert_eq!(RogueKey::forge_public_key(1, 1), 4);
    /// ```
    #[must_use]
    pub fn forge_public_key(honest_public: u64, attacker_secret: u64) -> u64 {
        exercise!("m5: g^a / honest_public", {
            Group::div(Group::g_pow(attacker_secret), honest_public)
        })
    }
}

#[cfg(test)]
#[allow(non_snake_case)]
mod m5_sigma__sigma_tests {
    use super::*;
    use crate::m3_elgamal::ElGamal;
    use crate::m4_threshold::Threshold;
    use crate::toy::{Q, ToyRng};
    use pkcore::games::kuhn::KuhnCard;

    #[test]
    fn honest_schnorr_always_verifies() {
        let mut rng = ToyRng::seeded(51);
        for _ in 0..100 {
            let (x, k, c) = (rng.scalar(), rng.scalar(), rng.scalar());
            assert!(Schnorr::verify(
                Group::g_pow(x),
                Schnorr::commit(k),
                c,
                Schnorr::respond(x, k, c)
            ));
        }
    }

    #[test]
    fn schnorr_with_the_wrong_secret_fails() {
        let (x, k, c) = (13, 77, 5);
        assert!(!Schnorr::verify(
            Group::g_pow(x),
            Schnorr::commit(k),
            c,
            Schnorr::respond(x + 1, k, c)
        ));
    }

    /// The aha: the rogue key lets one player open every card alone.
    #[test]
    fn rogue_key_attack_opens_cards_alone() {
        let mut rng = ToyRng::seeded(52);
        let honest_public = Group::g_pow(rng.scalar());
        let attacker_secret = rng.scalar();
        let rogue_public = RogueKey::forge_public_key(honest_public, attacker_secret);
        let joint = Threshold::joint_key(&[honest_public, rogue_public]);
        let masked = ElGamal::mask(ElGamal::encode(KuhnCard::King), joint, rng.scalar());
        assert_eq!(
            ElGamal::unmask(masked, attacker_secret),
            ElGamal::encode(KuhnCard::King)
        );
    }

    /// The fix: demand a Schnorr proof for each key. The attacker does not
    /// know the log of the rogue key, so every honest challenge catches them.
    #[test]
    fn schnorr_proof_blocks_the_rogue_key() {
        let mut rng = ToyRng::seeded(53);
        let honest_public = Group::g_pow(rng.scalar());
        let attacker_secret = rng.scalar();
        let rogue_public = RogueKey::forge_public_key(honest_public, attacker_secret);
        let nonce = rng.scalar();
        let caught = (1..Q)
            .filter(|&c| {
                let s = Schnorr::respond(attacker_secret, nonce, c);
                !Schnorr::verify(rogue_public, Schnorr::commit(nonce), c, s)
            })
            .count();
        assert_eq!(caught, usize::try_from(Q - 1).unwrap());
    }

    #[test]
    fn honest_chaum_pedersen_verifies() {
        let mut rng = ToyRng::seeded(54);
        for _ in 0..100 {
            let (x, k, c) = (rng.scalar(), rng.scalar(), rng.scalar());
            let base = Group::g_pow(rng.scalar());
            let token = Group::pow(base, x);
            let s = Schnorr::respond(x, k, c);
            assert!(ChaumPedersen::verify(
                Group::g_pow(x),
                base,
                token,
                ChaumPedersen::commit(base, k),
                c,
                s
            ));
        }
    }

    /// The aha: a lying reveal token makes the other player see the wrong
    /// card. Chaum–Pedersen catches the lie.
    #[test]
    fn a_lying_reveal_token_is_caught() {
        let mut rng = ToyRng::seeded(55);
        let (x0, x1) = (rng.scalar(), rng.scalar());
        let joint = Threshold::joint_key(&[Group::g_pow(x0), Group::g_pow(x1)]);
        let card = ElGamal::mask(ElGamal::encode(KuhnCard::King), joint, rng.scalar());

        let honest = Threshold::reveal_token(card, x1);
        let lie = Group::mul(honest, Group::g_pow(1));
        let seen = Threshold::unmask_with(card, &[lie, Threshold::reveal_token(card, x0)]);
        assert_ne!(seen, ElGamal::encode(KuhnCard::King));

        let (k, c) = (rng.scalar(), rng.scalar());
        let s = Schnorr::respond(x1, k, c);
        let commitment = ChaumPedersen::commit(card.c1, k);
        assert!(!ChaumPedersen::verify(
            Group::g_pow(x1),
            card.c1,
            lie,
            commitment,
            c,
            s
        ));
        assert!(ChaumPedersen::verify(
            Group::g_pow(x1),
            card.c1,
            honest,
            commitment,
            c,
            s
        ));
    }
}
