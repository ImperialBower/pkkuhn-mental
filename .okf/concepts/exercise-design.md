---
type: concept
title: Exercise design
description: How the modules, the exercise macro, the KuhnCrypto seam and the toy group fit together.
tags: [design, exercises, mental-poker]
timestamp: '2026-12-12T21:37:12Z'
---

# Exercise design

- **`exercise!(hint, { solution })`** compiles to the solution with `--features solutions` and to
  `todo!(hint)` without it. The `cfg` is evaluated in the calling crate.
- **Toy group:** `P = 467`, `Q = 233`, `G = 4`; J, Q, K are `G^1..G^3`. `ToyHash` is FNV-1a plus a
  splitmix64 finalizer. Without the finalizer the top bit was patterned and module 7's cut-and-choose
  cheater beat `2^-rounds` (measured 7612/20000 at 2 rounds instead of 5000).
- **`KuhnCrypto`** (module 8) is the seam: `ToyKuhnCrypto` (modules 3–7) and `PallasCrypto`
  (module 9) both implement it, and `MentalKuhn::play_hand` runs unchanged on both.
- **Engine boundary:** pkcore's `KuhnState::new` needs both cards, which no seat has before showdown.
  `KuhnBetting` tracks betting card-free; `KuhnState` is built only at showdown to score the hand.
- **Small-group artifacts are lessons:** with 232 possible challenges, a Frozen Heart forgery passes
  the strong verifier about 1 time in 232; the test counts this instead of hiding it.
