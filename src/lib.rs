//! # pkkuhn-mental — Kuhn poker with no trusted dealer
//!
//! A study crate. You build the cryptography of *mental poker* (Barnett–Smart)
//! one module at a time, and use it to deal and play a hand of
//! [Kuhn poker](https://en.wikipedia.org/wiki/Kuhn_poker): 3 cards (J, Q, K),
//! 2 players, 1 card each. The third card is never dealt and is never seen.
//!
//! Each module has functions whose bodies are `exercise!` blocks. Without the
//! `solutions` feature they hit `todo!()`; fill them in until the tests pass.
//!
//! ```text
//! cargo test m1_                           # just module 1, YOUR code
//! cargo test --features solutions          # every reference solution
//! cargo test --features solutions,real     # plus module 9 on the Pallas curve
//! ```
//!
//! | Module | Topic |
//! |---|---|
//! | [`m0_trusted_dealer`] | Kuhn with a dealer you must trust |
//! | [`m1_groups`] | modular arithmetic, the order-`Q` subgroup |
//! | [`m2_dh`] | Diffie–Hellman, and breaking it in a small group |
//! | [`m3_elgamal`] | masking cards; why remasking matters |
//! | [`m4_threshold`] | a joint key; reveal tokens; the card nobody can open |
//! | [`m5_sigma`] | Schnorr and Chaum–Pedersen; the rogue-key attack |
//! | [`m6_fiat_shamir`] | non-interactive proofs; Frozen Heart; nonce reuse |
//! | [`m7_shuffle`] | a cut-and-choose verifiable shuffle |
//! | [`m8_kuhn_hand`] | a full hand behind the `KuhnCrypto` trait |
//! | `m9_real` | the same trait on Pallas (`--features real`) |
//!
//! **Modules 0–8 are deliberately insecure.** The numbers are tiny so you can
//! check them by hand, the hash is not cryptographic, and nothing is constant
//! time. Never use any of it for real stakes.
//!
//! The lesson plan is `docs/LESSON_PLAN.md`.

// Without `solutions`, exercise stubs ignore their inputs. Silence only that.
#![cfg_attr(
    not(feature = "solutions"),
    allow(
        unused_variables,
        unused_imports,
        unused_mut,
        dead_code,
        unreachable_code,
        clippy::needless_pass_by_value,
        clippy::unused_self,
        clippy::trivially_copy_pass_by_ref
    )
)]

pub mod error;
pub mod m0_trusted_dealer;
pub mod m1_groups;
pub mod m2_dh;
pub mod m3_elgamal;
pub mod m4_threshold;
pub mod m5_sigma;
pub mod m6_fiat_shamir;
pub mod m7_shuffle;
pub mod m8_kuhn_hand;
#[cfg(feature = "real")]
pub mod m9_real;
pub mod toy;

pub use error::MentalError;

/// The exercise macro. With `--features solutions` the reference body runs;
/// otherwise you hit a `todo!` that tells you what to write.
///
/// Compiled, not run: whether it returns 42 or panics depends on the feature.
///
/// ```no_run
/// let answer: u64 = pkkuhn_mental::exercise!("return 42", { 42 });
/// # let _ = answer;
/// ```
#[macro_export]
macro_rules! exercise {
    ($hint:literal, $solution:block) => {{
        #[cfg(feature = "solutions")]
        {
            $solution
        }
        #[cfg(not(feature = "solutions"))]
        {
            todo!("{}", $hint)
        }
    }};
}
