---
type: decision
title: Adversarial play decisions
description: Owner decisions from EPIC-79d - play money only, separate pkkuhn crate, study modules stay toy.
tags: [roadmap, epic-79d, security, scope]
timestamp: '2026-12-12T23:00:00Z'
---

# Adversarial play decisions

Source: [EPIC-79d](../../docs/EPIC-79d_Adversarial_Kuhn.md), section 4.
The EPIC came from an external review on 2026-12-12.

| # | Decision | Status |
|---|---|---|
| 1 | Study modules never become adversarial-grade code. The production path may not import them. | Recommended |
| 2 | The production path is a new sibling crate (working name `pkkuhn`), not a feature in this crate. | **Decided** (owner) |
| 9 | Play money only, permanently. | **Decided** (owner) |
| 5 | Group and library choice, inherited from EPIC-79a Phase 0. | Pending |
| 10 | External review: not a gate; whether to commission one is open. | Pending |

## What this means for this crate

- It stays the study crate and becomes the executable specification and
  differential oracle for `pkkuhn` (dev-dependency only).
- No new feature flags; `default = []` stays.
- Modules 0–8 stay toy (see [exercise design](../concepts/exercise-design.md)).
- Only EPIC-79d Phase 1 lands here: full-width `ToyRng` output, honest
  40-round wording, a subgroup lesson, panic removal, and `Event` payloads for
  a toy `verify_log`.

## Real money

Parked in [EPIC-79d-A](../../docs/EPIC-79d-A_Real_Money_Considerations.md).
Reference only. Do not reopen it by accident: buying chips, cashing out,
prizes, a rake or a redeemable second currency each cross the line.
