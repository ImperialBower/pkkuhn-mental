# Backlog

> Refreshed by the `/backlog` skill on 2026-12-13. An index, not a plan: each
> item links to its source. Items tagged 🤖 were proposed by automation.
> Technical debt detail lives in [`docs/TECHNICAL_DEBT.md`](docs/TECHNICAL_DEBT.md).

Sources scanned: `docs/` (EPIC-79d, EPIC-79d-A, LESSON_PLAN), `.okf/`, code
comments (`TODO`/`FIXME`/`HACK`/`XXX`/`BUG`: none found), GitHub issues (none
open), changelog (none in repo).

## EPIC / Feature

### EPIC-79d Phase 1 — repair the specification (this crate) — not started

Source: [`docs/EPIC-79d_Adversarial_Kuhn.md:273`](docs/EPIC-79d_Adversarial_Kuhn.md).
The only EPIC-79d phase that lands here (CLAUDE.md). Acceptance: `make ayce`
green; each fix has a test that fails without it.

Learner-impact tags (defined in `docs/TECHNICAL_DEBT.md`): 🔧 reference
only, 📝 changes the exercise (owner decides first), 🎓 lesson, keep.

Suggested order (bugs first):

1. [ ] 📝 **Bug — `Group::order(0)` never returns.** `0^k` is never 1, so
   the loop spins forever (the EPIC calls it a panic; it is a hang). Same for
   any `a` with `a % P == 0`. `order` is an exercise returning `u64`: a fix
   picks a new contract (`Option<u64>`, or a documented sentinel) and the
   learner must build it. Update the hint. (`src/m1_groups.rs:105`)
2. [ ] 📝 **Bug — `MentalKuhn::deal_private` underflows for `seat ≥ 2`.**
   `1 - seat` panics in debug, wraps in release. It already returns
   `Result`, so the signature stays; but the hint says `other = 1 - seat`,
   and a new test makes the learner reject bad seats too. Update the hint.
   (`src/m8_kuhn_hand.rs:546`)
3. [ ] 🔧 **Bug — `ToyRng::next_u64` returns 53 bits, not 64.** `self.0 >> 11`.
   Add a test that both `ShuffleCheater` branches run. (`src/toy.rs:72`)
   - 🤖 Worse than described: `next_u32` gives 21 bits, `fill_bytes` leaves
     zero bytes, and m9 feeds it to `Fr::rand`. Expect the pinned statistical
     tests to move: those are learner aha tests, so keep their names and
     meaning. See `docs/TECHNICAL_DEBT.md`.
4. [ ] 🔧 **Docs — correct the "40 rounds is safe" claims.** 40 rounds is
   expensive to grind, not safe. (`src/m7_shuffle.rs:118`,
   `docs/LESSON_PLAN.md:95` — a learner checkpoint question)
5. [ ] 📝 **Lesson — subgroup check.** Aha test for the `token · (P − 1)`
   forgery, then the `x^Q == 1` check. New learner work by design: decide
   which function the learner writes and add it to `docs/LESSON_PLAN.md`. (`src/m5_sigma.rs`, `src/m6_fiat_shamir.rs`)
6. [ ] 📝 **Feature — `Event` payloads + toy `verify_log`.** The reference
   for `pkkuhn`'s real `verify_log`. Largest item. Decide if `verify_log` is a
   new `exercise!` or reference-only code; `Event` is public and the m8
   lesson reads it. (`src/m8_kuhn_hand.rs:376`)

### EPIC-79d Phases 0, 2–6 — out of scope for this repo

Phase 0 (threat model, `pkkuhn` repo) and Phases 3–6 go in the new `pkkuhn`
crate; Phase 2 goes in `pkmental`. Listed for context only. Open owner
decisions: Decision 5 (group/library, waits on EPIC-79a) and Decision 10
(external review). (`docs/EPIC-79d_Adversarial_Kuhn.md:148`, `:153`)

## Refactor / Tech debt

See [`docs/TECHNICAL_DEBT.md`](docs/TECHNICAL_DEBT.md).

## Docs / Note

- `rand_core` pinned to 0.6 until arkworks moves off it; lift the Dependabot
  ignore then. (`.github/dependabot.yml:11`, `.okf/log.md`)
- `EPIC-79d-A_Real_Money_Considerations.md` is parked reference, not work.
- EPIC-79d cites `pkkuhn-mental-evaluation.md` as the Phase 1 source; it is
  not in this repo.
