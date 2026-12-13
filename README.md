[![Build and Test](https://github.com/ImperialBower/pkkuhn-mental/actions/workflows/ci.yaml/badge.svg)](https://github.com/ImperialBower/pkkuhn-mental/actions/workflows/ci.yaml)
[![Contributor Covenant](https://img.shields.io/badge/Contributor%20Covenant-2.0-4baaaa.svg)](CODE_OF_CONDUCT.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE-MIT)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue?style=flat-square)](LICENSE-APACHE)
[![AI-BOM](https://img.shields.io/badge/AI--BOM-declared-8A2BE2?style=flat-square)](AI-BOM.md)

---

# pkkuhn-mental

A study crate for the cryptography of **mental poker**: playing a fair card
game with no trusted dealer. You build it yourself, one module at a time, and
use it to deal and play [Kuhn poker](https://en.wikipedia.org/wiki/Kuhn_poker)
(3 cards, 2 players) on top of [pkcore](https://github.com/ImperialBower/pkcore).
Each module is a set of `todo!()` exercises with tests; reference solutions
sit behind a feature flag. It is the hands-on companion to pkcore's
[EPIC-79](https://github.com/ImperialBower/pkcore/blob/main/docs/epics/EPIC-79_Mental_Poker.md)
and to [pkmental](https://github.com/ImperialBower/pkmental).

> **Deliberately insecure below module 9.** Tiny numbers, a toy hash, no
> constant time. Module 9 uses a real curve but is unreviewed. Never use any
> of it for real stakes.

## Roadmap

- [`docs/EPIC-79d_Adversarial_Kuhn.md`](docs/EPIC-79d_Adversarial_Kuhn.md):
  what must exist before two players who do not trust each other can play
  Kuhn for play money. This crate stays the study crate and becomes the test
  oracle. The adversarial code goes in a separate crate (working name
  `pkkuhn`). Phase 1 lists fixes to this crate.
- [`docs/EPIC-79d-A_Real_Money_Considerations.md`](docs/EPIC-79d-A_Real_Money_Considerations.md):
  parked, reference only. This crate family is play money only, permanently.

## How to use

```bash
git clone https://github.com/ImperialBower/pkkuhn-mental && cd pkkuhn-mental
make exercises                                    # tests against YOUR code (start here: all fail)
cargo test m1_                                    # one module at a time
cargo test --features solutions                   # the reference solutions
cargo run --example kuhn_hand --features solutions  # one full hand, every value printed
make ayce                                         # the full quality gate
```

Read [`docs/LESSON_PLAN.md`](docs/LESSON_PLAN.md) first. `make help` lists
every target; `make open` opens the repo on GitHub.

## What's in the box

- **Modules 0–9:** trusted dealer → groups → Diffie–Hellman → ElGamal →
  threshold keys → Schnorr / Chaum–Pedersen (with the rogue-key attack) →
  Fiat–Shamir (with Frozen Heart and nonce reuse) → verifiable shuffle → a full
  hand → the same hand on the Pallas curve.
- **Formatting:** rustfmt — see [toolchain decisions](.okf/decisions/toolchain.md)
- **Linting:** clippy (pedantic, run on stubs and solutions) + cargo-deny — see [toolchain decisions](.okf/decisions/toolchain.md)
- **Tests:** `cargo test --all-features`, unit and doc tests — see [toolchain decisions](.okf/decisions/toolchain.md)
- **Security scanning:** cargo-audit + cargo-deny advisories via `bin/security-scan` — see [toolchain decisions](.okf/decisions/toolchain.md)
- **Secrets scanning:** betterleaks via `make betterleaks`, with dated redacted
  reports in `docs/betterleaks/`; `make ayce`, `make security-scan` and the
  daily `security.yaml` workflow run it too.
- **Dependency updates:** Dependabot (`.github/dependabot.yml`) opens weekly
  PRs; `make security-scan` does not read Dependabot alerts.
