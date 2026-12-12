//! One hand of mental Kuhn poker on the toy group, every value printed.
//!
//! ```text
//! cargo run --example kuhn_hand --features solutions
//! ```

use pkcore::games::kuhn::{KuhnAction, KuhnState};
use pkkuhn_mental::m8_kuhn_hand::{KuhnBetting, KuhnCrypto, MentalKuhn, ToyKuhnCrypto};
use pkkuhn_mental::toy::{G, P, Q, ToyRng};

fn main() -> Result<(), pkkuhn_mental::MentalError> {
    let crypto = ToyKuhnCrypto;
    let mut rng = ToyRng::seeded(2026);
    let hand = 1;
    println!("Toy group: P = {P}, Q = {Q}, G = {G}.  J = G^1, Q = G^2, K = G^3.\n");

    println!("1. Keys (each proven with Schnorr)");
    let seats = MentalKuhn::make_seats(&crypto, &mut rng, hand)?;
    for seat in 0..2 {
        println!(
            "   seat {seat}: secret x = {:>3} (private)  public h = {:>3}",
            seats.secrets[seat], seats.publics[seat]
        );
    }
    let joint = crypto.joint_key(&seats.publics);
    println!("   joint key h = h0 · h1 = {joint}  (nobody knows its secret)\n");

    println!("2. Shuffle (each with a 40-round cut-and-choose proof)");
    let mut deck = crypto.open_deck();
    println!(
        "   open deck:      {}",
        deck.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    );
    for seat in 0..2 {
        let context = MentalKuhn::context(hand, 2, seat, 0);
        let (shuffled, proof) = crypto.shuffle(&joint, &deck, &mut rng, context)?;
        crypto.verify_shuffle(&joint, &deck, &shuffled, &proof, context)?;
        deck = shuffled;
        println!(
            "   after seat {seat}:   {}   proof ok",
            deck.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" ")
        );
    }

    println!("\n3. Deal (the other seat's token + proof, then your own token in private)");
    let private = [
        MentalKuhn::deal_private(&crypto, &mut rng, hand, &deck, 0, &seats)?,
        MentalKuhn::deal_private(&crypto, &mut rng, hand, &deck, 1, &seats)?,
    ];
    println!(
        "   seat 0 sees {}   seat 1 sees {}   slot 2 is never opened",
        private[0], private[1]
    );

    let actions = [KuhnAction::Check, KuhnAction::Bet, KuhnAction::Call];
    println!("\n4. Betting (no cards needed)");
    let mut betting = KuhnBetting::default();
    for action in actions {
        let seat = betting
            .current_seat()
            .ok_or(pkkuhn_mental::MentalError::IllegalAction)?;
        betting = betting.apply(action)?;
        println!("   seat {seat}: {action}");
    }

    println!("\n5. Showdown (both seats publish tokens + proofs)");
    let cards = MentalKuhn::showdown(&crypto, &mut rng, hand, &deck, &seats)?;
    let mut state = KuhnState::new(cards[0], cards[1])?;
    for action in actions {
        state = state.apply(action)?;
    }
    println!(
        "   everyone sees {} vs {}   payoff {:?}   (pkcore: {state})",
        cards[0],
        cards[1],
        state.payoff()?
    );
    Ok(())
}
