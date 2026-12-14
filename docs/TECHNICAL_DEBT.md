# Technical Debt

> Maintained by the `/backlog` skill. Items tagged 🤖 were proposed by automated
> review — review and edit them; they are suggestions, not facts.
>
> Measured against this repo's `CLAUDE.md`. Not debt: the `todo!()` inside
> `exercise!`, and the toy crypto in modules 0–8 (insecure by design).
> The EPIC-79d Phase 1 fixes are tracked in [`BACKLOG.md`](../BACKLOG.md), not here.

## Learner-impact tags

This is a study crate: the learner fills in every `exercise!` block. Each item
says what a fix does to the learner.

| Tag | Meaning |
|---|---|
| 🔧 **reference only** | Touches reference solutions, tests, docs, CI or non-exercise code. The learner's task stays the same. Agents may fix these. |
| 📝 **changes the exercise** | Changes a signature, a hint, or the behaviour the learner must build. Owner decides first. |
| 🎓 **lesson, keep** | Deliberate. Leave it, or turn it into a lesson. Do not silently fix. |

Aha-test names are cited in `docs/LESSON_PLAN.md`. Renaming one means
updating the lesson plan too.

## Tracked debt
<!-- Human-authored and code-comment-sourced items. -->
<!-- No TODO/FIXME/HACK/XXX/BUG comments found in source on 2026-12-13. -->

## 🤖 Automated review findings
<!-- Machine-proposed (first review 2026-12-13; learner-impact tags added the
     same day). Promote good ones up to "Tracked debt", delete the rest. -->

### 🔧 Reference only

- [ ] 🤖 🔧 **`ToyRng` is worse than "53 bits"** — `next_u32` yields at most
  21 bits (dead `unwrap_or(u32::MAX)`); `fill_bytes` leaves byte 7 of each
  word zero; `seeded`'s `| 1` merges seed pairs. m9 feeds this RNG to
  `Fr::rand`. The test at `toy.rs:157` checks only "some byte non-zero".
  Suggested: fold into the EPIC Phase 1 `ToyRng` fix; add distribution tests.
  `toy.rs` is not an exercise, but seeded outputs move, so check every seeded
  doc test and aha test after. (`src/toy.rs:38`, `:67-78`)
- [ ] 🤖 🔧 **Brittle statistical asserts** — `(140..=260).contains(&wins)`,
  `lucky <= 10`, exactly 6 deals in 30 hands are pinned to today's RNG/hash
  stream; the `ToyRng` fix will likely break them. These are learner-facing
  aha tests: keep their names and what they teach. Suggested: bounds from a
  binomial tail (~4σ). (`src/m7_shuffle.rs:561`, `src/m6_fiat_shamir.rs:461`,
  `src/m8_kuhn_hand.rs:769`)
- [ ] 🤖 🔧 **`Shuffle::prove` doc promises an error it never returns** — the
  `# Errors` section says `Malformed` when the witness does not fit; `prove`
  never checks. Low impact: a wrong witness gives a proof `verify` rejects,
  and soundness is the verifier's job. Suggested: fix the doc, or add the
  check. `prove` is not an exercise. (`src/m7_shuffle.rs:256`)
- [ ] 🤖 🔧 **m9 `Transcript::point` drops a `Result`** — `let _ =
  serialize_compressed(..)`; a failure would hash nothing. `unwrap_or(u64::MAX)`
  at `:35`, `:63` too. Suggested: propagate, or debug-assert non-empty output
  plus a test. (`src/m9_real.rs:44`)
- [ ] 🤖 🔧 **`Seats<C>` derives `Debug`** — prints both secret shares (`Fr`
  on m9). Suggested: hand-written redacting `Debug`, or a doc note.
  (`src/m8_kuhn_hand.rs:440`)
- [ ] 🤖 🔧 **Feature matrix gap** — only no-features and `--all-features` are
  built, linted and tested. `--features solutions` (the documented learner
  path) and `--features real` alone are never run. Suggested: add both sets to
  `build`/`lint`/`test` and CI. (`Makefile:11-18`, `.github/workflows/ci.yaml:31`)
- [ ] 🤖 🔧 **`make ayce` runs `cargo fmt`, CI runs `--check`** — local pass
  can differ from CI; unconditional `clean` forces a full arkworks rebuild.
  Suggested: `cargo fmt --check` in `ayce`; make `clean` opt-in. (`Makefile:9`, `:24`)
- [ ] 🤖 🔧 **`security.yaml` supply chain** — no `permissions:`, no timeout,
  unpinned `gh release download betterleaks` piped to `sudo tar`, floating
  action refs. Suggested: `permissions: contents: read`, pinned tag + sha256,
  SHA-pinned actions. (`.github/workflows/security.yaml`)
- [ ] 🤖 🔧 **Public fns with no direct unit test** — m6 `prove_weak`,
  `weak_challenge`, both `challenge` fns; m7 `challenge_bits`, `check_round`;
  m9 `PallasCiphertext::{encode,decode,open,remask}`, `PallasSchnorr::verify`,
  `PallasTokenProof::verify`, malformed `PallasWitness`; m9 lacks the
  short-proof and cross-context tests the toy path has (`m7:604`, `m8:790`).
  Note: `check_round`, m9 `remask`/`verify`/`open` are exercises, so a new
  test is a new check the learner must pass. Test the documented contract
  only. The weak fns are attack demos: test that they *are* weak.
- [ ] 🤖 🔧 **Test module naming** — modules cover several types and are not
  `<module>__<type>_tests` (e.g. `m5_sigma__sigma_tests`, `m5:166`); many
  test names are not `<fn>_<scenario>`. Suggested: split per type, rename —
  but keep aha-test names that `docs/LESSON_PLAN.md` cites.
- [ ] 🤖 🔧 **Public types with no usage example** — `ShuffleProof`, `Event`,
  `HandRecord`, `Seats`, `PallasSchnorr`, `PallasTokenProof`, `PallasWitness`,
  `PallasShuffleProof`, and the `KuhnCrypto` trait methods (`m8:41-138`).
- [ ] 🤖 🔧 **Magic numbers** — `MentalKuhn::STEP_*` are private, so the
  example and tests hardcode `2`; the scalar mapping `1 + x % (Q - 1)` lives
  twice; the example hardcodes "40-round". Suggested: `pub` STEP constants;
  one home for the mapping. (`src/m8_kuhn_hand.rs:463`,
  `examples/kuhn_hand.rs:28,38`, `src/toy.rs:62`, `src/m6_fiat_shamir.rs:47`)

### 📝 Changes the exercise (owner decides)

- [ ] 🤖 📝 **Division by zero returns 0** — `Group::inverse(0)` (an
  exercise), `div(a, 0)`, `scalar_inverse(0)` return 0, which flows into
  `ElGamal::unmask` and `Threshold::unmask_with`. Two ways: (a) 🔧 document
  the zero case and add a test — learner task unchanged; (b) 📝 return
  `Option` — the learner builds a different signature. (`src/m1_groups.rs:81-95`,
  `:176-188`)
- [ ] 🤖 📝 **`Shuffle::link` hides bad indices** — `.unwrap_or(0)` turns a
  missing slot into slot 0. `link` is an exercise; returning `Option` changes
  its signature and hint. Could also be a small lesson: "never default a
  lookup in a proof". (`src/m7_shuffle.rs:177-186`)
- [ ] 🤖 📝 **`deal_private` discards a computed proof** — `(own, _) =
  reveal_token(..)` builds a full Chaum–Pedersen proof and throws it away.
  A proof-free `KuhnCrypto::own_token` changes the trait and the exercise
  hint. Low value for a study crate. (`src/m8_kuhn_hand.rs:552`)

### 🎓 Lesson, keep

- [ ] 🤖 🎓 **`ShuffleCheater::attempt` can panic** — indexes `fake_output`
  by `input.len()`. It is an attack demo, not an API. At most add a
  `# Panics` line. (`src/m7_shuffle.rs:398`, `:406`, `:418`)
- [ ] 🤖 🎓 **m9 nonces are raw `Fr::rand`, not hedged** — differs from the
  m6 lesson and the toy path. EPIC-79d says m9 keeps its warning. Could
  become an m9 "spot the gap" checkpoint question. (`src/m9_real.rs:374-376`, `:492`)
- [ ] 🤖 🎓 **Shuffle-challenge transcript not length-delimited** — decks are
  flattened with no length prefix. Not exploitable today. Candidate lesson
  that extends m6's "hash the whole statement". (`src/m7_shuffle.rs:243-249`,
  `src/m9_real.rs:353-359`)
- [ ] 🤖 🎓 **m9 re-implements m7's shuffle; Fisher–Yates in m0 and m7** —
  each module is a standalone lesson, so the copies help the reader. Leave
  them. (`src/m9_real.rs:314-361`, `:413-481`; `src/m0_trusted_dealer.rs:58`;
  `src/m7_shuffle.rs:56`)
