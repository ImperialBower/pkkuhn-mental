---
type: decision
title: Toolchain decisions
description: Each tool in the quality gate, its version, and why it was chosen.
tags: [toolchain, rust, quality-gate]
timestamp: '2026-12-12T21:37:12Z'
---

# Toolchain decisions

| Tool | Version | Why |
|---|---|---|
| rust | 1.100.1 (`.tool-versions`, `rust-version`, CI MSRV, devcontainer) | Current stable at scaffold time; edition 2024. |
| rustfmt | ships with rust | One formatting style, no debates. |
| clippy (pedantic) | ships with rust | Catches API-design and idiom issues `clippy::all` misses; run on stubs *and* solutions so both stay clean. |
| cargo-deny | installed via `cargo install` | One tool for licenses, bans, advisories and sources. Checks all features. |
| cargo-audit | installed via `cargo install` | Dedicated RustSec client; overlaps cargo-deny's advisory check on purpose. |
| cargo-watch | installed via `cargo install` | `make watch` rebuilds and retests your exercise code on save. |
| miri | not used | No `unsafe` code; miri would add cost for nothing. |
| docs warning-free | `RUSTDOCFLAGS="-D warnings"` | Keeps doc debt from piling up. |
| betterleaks | not pinned — installed outside `.tool-versions` | Secrets scan behind `make betterleaks`, also run first by `bin/security-scan`. |

## Crate-specific choices

- **`solutions` feature.** The gate (`make test`) runs `--all-features`, so it checks the reference
  solutions. Plain `cargo test` runs the learner's code and fails with `todo!` hints until each
  exercise is done. `make build` and `make lint` cover both modes.
- **`real` feature.** Module 9 pulls arkworks 0.6 (`ark-pallas`) and `sha2` only when asked,
  matching pkmental's versions so the two can be read side by side.
- **rand_core 0.6.** Matches arkworks 0.6's `rand` 0.8. pkcore itself uses `rand` 0.10; the two do not meet.
- **pkcore from crates.io**, not a path dependency, so CI works without a sibling checkout.
- **License allow-list** adds BSD-3-Clause (`sha1_smol` via `uuid` via pkcore) and Unicode-3.0
  (`unicode-ident`), the only non-MIT/Apache licenses in the tree.
