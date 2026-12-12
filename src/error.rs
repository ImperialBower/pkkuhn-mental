//! The crate's one error type.

use std::fmt;

/// Everything that can go wrong in a mental-poker hand.
///
/// ```
/// use pkkuhn_mental::MentalError;
///
/// assert_eq!(MentalError::BadKeyProof.to_string(), "key proof failed");
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MentalError {
    /// A group element does not decode to J, Q or K.
    NotACard,
    /// A Schnorr proof of key knowledge failed (rogue-key gate).
    BadKeyProof,
    /// A Chaum–Pedersen proof on a reveal token failed.
    BadTokenProof,
    /// A shuffle proof failed: the output is not a shuffle of the input.
    BadShuffle,
    /// A deck, permutation or randomness list has the wrong length or shape.
    Malformed,
    /// A betting action is not legal here, or the hand is not over.
    IllegalAction,
    /// The poker engine (pkcore) rejected the hand.
    Engine,
}

impl fmt::Display for MentalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::NotACard => "not a card encoding",
            Self::BadKeyProof => "key proof failed",
            Self::BadTokenProof => "reveal-token proof failed",
            Self::BadShuffle => "shuffle proof failed",
            Self::Malformed => "malformed input",
            Self::IllegalAction => "illegal action",
            Self::Engine => "poker engine rejected the hand",
        };
        f.write_str(text)
    }
}

impl std::error::Error for MentalError {}

impl From<pkcore::PKError> for MentalError {
    fn from(_: pkcore::PKError) -> Self {
        Self::Engine
    }
}

#[cfg(test)]
#[allow(non_snake_case)]
mod error__mental_error_tests {
    use super::*;

    #[test]
    fn display_is_plain_text() {
        assert_eq!(MentalError::BadShuffle.to_string(), "shuffle proof failed");
        assert_eq!(MentalError::NotACard.to_string(), "not a card encoding");
    }

    #[test]
    fn is_std_error() {
        let error: Box<dyn std::error::Error> = Box::new(MentalError::Malformed);
        assert_eq!(error.to_string(), "malformed input");
    }

    #[test]
    fn pkcore_errors_map_to_engine() {
        assert_eq!(
            MentalError::from(pkcore::PKError::DuplicateCard),
            MentalError::Engine
        );
    }
}
