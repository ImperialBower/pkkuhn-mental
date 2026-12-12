# Lesson plan — mental poker through Kuhn poker

Work the modules in order. Each one builds on the last: module 1's `pow` is
used everywhere, so most tests fail until it is done.

```bash
cargo test m3_              # your code, one module
cargo test --features solutions m3_   # the reference, to check a test is sound
```

The deeper reading for each module is in pkcore's
[mental-poker lesson plan](https://github.com/ImperialBower/pkcore/blob/main/docs/LESSON_PLAN-mental_poker_crypto.md)
(cited below as "pkcore LP"). The design this crate shrinks down is
[EPIC-79](https://github.com/ImperialBower/pkcore/blob/main/docs/epics/EPIC-79_Mental_Poker.md).

**Why Kuhn poker:** 3 cards, so a shuffle has only 6 orders and every value
fits on a screen. 2 players, so the threshold key is 2-of-2, the same shape as
heads-up hold'em. One card is never dealt, so you can watch a card stay secret
forever. A fold shows nothing; a call shows both cards.

---

## Module 0 — the trusted dealer (`m0_trusted_dealer`)

**Build:** `TrustedDealer::deal`, `TrustedDealer::play`.
**Aha test:** `a_dishonest_dealer_never_loses_a_showdown`.
**Checkpoint:**
- What can a dealer do that a player cannot? Name two things.
- pkcore's `KuhnState::new` takes both cards. Why is that a problem with no dealer?

## Module 1 — groups (`m1_groups`) · pkcore LP module 1

**Build:** `Group::pow` (square-and-multiply), `Group::inverse`, `Group::order`.
**Aha test:** `generator_has_order_q`.
**Checkpoint:**
- Why do scalars live mod `Q = 233` but elements mod `P = 467`?
- Why must the subgroup's order be prime?

## Module 2 — Diffie–Hellman (`m2_dh`) · pkcore LP module 2

**Build:** `public_key`, `shared_secret`, `brute_force_log`.
**Aha test:** `small_groups_fall_to_brute_force`.
**Checkpoint:**
- How many steps would `brute_force_log` take on a 256-bit curve? (Hint:
  better algorithms take about the square root of the group size.)
- Which step of a quantum attack (Shor) replaces your brute force?

## Module 3 — ElGamal (`m3_elgamal`) · pkcore LP module 3

**Build:** `mask`, `remask`, `unmask`.
**Aha test:** `permuting_without_remask_leaks_the_permutation`.
**Checkpoint:**
- Why does `remask` not change the card inside?
- What does an observer learn from a shuffle with no remask?

## Module 4 — threshold keys (`m4_threshold`) · pkcore LP module 4

**Build:** `joint_key`, `reveal_token`, `unmask_with`.
**Aha tests:** `one_token_alone_is_noise`, `the_undealt_card_stays_masked`.
**Checkpoint:**
- To deal you a card privately, who sends a token to whom?
- What happens to a hand if one player refuses to send a token? (This is
  EPIC-79's drop-out problem.)

## Module 5 — sigma protocols (`m5_sigma`) · pkcore LP module 5

**Build:** `Schnorr::respond`, `Schnorr::verify`, `ChaumPedersen::verify`,
`RogueKey::forge_public_key`.
**Aha tests:** `rogue_key_attack_opens_cards_alone`,
`schnorr_proof_blocks_the_rogue_key`, `a_lying_reveal_token_is_caught`.
**Checkpoint:**
- Why can the rogue-key attacker not answer a Schnorr challenge?
- What would a lying reveal token do to the other player's card?

## Module 6 — Fiat–Shamir (`m6_fiat_shamir`) · pkcore LP module 6

**Build:** `SchnorrProof::prove` / `verify`, `FrozenHeart::forge_weak_token`,
`NonceReuse::recover_secret`, `HedgedNonce::derive`.
**Aha tests:** `frozen_heart_forges_a_false_token`, `reused_nonce_leaks_the_secret`,
`hedged_nonce_survives_a_replayed_rng`.
**Checkpoint:**
- Which value did the weak hash leave out, and why did that let you choose it last?
- Why does a restored VM snapshot put a signer at risk? How does a hedged nonce help?
- The toy forgery sometimes passes the *strong* verifier. Why? (Count the
  possible challenges.)

## Module 7 — verifiable shuffle (`m7_shuffle`) · pkcore LP module 7

**Build:** `Shuffle::apply`, `Shuffle::link`, `Shuffle::check_round`.
**Aha tests:** `one_round_lets_a_cheater_through_half_the_time`,
`forty_rounds_stop_the_cheater`, `few_rounds_can_be_ground_offline`.
**Checkpoint:**
- Why can an honest prover answer both bits but a cheater only one?
- Why must the *verifier* fix the number of rounds?
- Why is a 40-round Fiat–Shamir proof safe, when an 8-round one can be ground?
- Bayer–Groth does the same job in one round. What does it cost instead?

## Module 8 — a full hand (`m8_kuhn_hand`)

**Build:** `MentalKuhn::deal_private`.
**Aha tests:** `a_fold_reveals_nothing`,
`the_undealt_card_is_the_third_card_and_stays_masked`, `deals_vary_across_hands`.
**Then run:** `cargo run --example kuhn_hand --features solutions`.
**Checkpoint:**
- List every proof in one hand, and what each one stops.
- What does each `context` bind a proof to? What attack does that stop?
- `KuhnBetting` works with no cards. What would pkcore need so that
  `KuhnState` could do the same? (EPIC-79 "engine boundary".)

## Module 9 — the real curve (`m9_real`, `--features real`) · pkcore LP module 8

**Build:** `PallasCiphertext::remask`, `PallasSchnorr::verify`,
`PallasTokenProof::verify`, `PallasCrypto::open`.
**Aha test:** `the_module_8_hand_runs_on_pallas` — the same hand, unchanged.
**Then read:** pkmental's `src/crypto/{elgamal,sigma,shuffle}.rs` side by side.
**Checkpoint:**
- Translate `g^s == t · h^c` into Pallas's additive notation.
- What is still unsafe about this module? (Card encodings, constant time, review.)
- Which parts would a quantum computer break, and why does that matter less
  for a live hand than for a stored log? (EPIC-79 risk 4.)
