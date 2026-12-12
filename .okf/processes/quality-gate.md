---
type: process
title: Quality gate
description: What make ayce runs, what green means, and the scans around it.
tags: [quality-gate, ci, security]
timestamp: '2026-12-12T21:37:12Z'
---

# Quality gate

`make ayce` (the default target) runs, in order:

1. **clean** — `cargo clean`.
2. **fmt** — `cargo fmt`.
3. **build** — `cargo build` (exercise stubs) and `cargo build --all-features`.
4. **test** — `cargo test --all-features`: unit and doc tests against the reference solutions.
5. **lint** — clippy pedantic with `-D warnings` on stubs and on all features, then `cargo deny check`.
6. **security-scan** — `bin/security-scan`: betterleaks first, then `cargo audit` and
   `cargo deny check advisories`.
7. **docs** — `cargo doc --no-deps --all-features` with `RUSTDOCFLAGS="-D warnings"`.

**Green** means every step exits 0. A found secret or a missing betterleaks fails the gate.

- `make security-scan` runs step 6 alone; `.github/workflows/security.yaml` runs it daily.
- `make betterleaks` runs only the secrets scan and writes a dated, redacted report to
  `docs/betterleaks/`.
- `make exercises` runs the tests against the learner's code. It is *expected* to fail until the
  exercises are done, so it is not part of `ayce`.
- Dependabot (`.github/dependabot.yml`) opens weekly dependency-update PRs. Dependabot *alerts* are a
  separate GitHub repo setting, and `make security-scan` does not read them.
- `make open` opens the repo's `origin` page in the browser. It stays outside `ayce` and CI.
