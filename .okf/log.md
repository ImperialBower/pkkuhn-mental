# Update Log

## 2026-12-12
* **Creation**: Scaffolded the pkkuhn-mental bundle with `okf_init.py` — see [getting started](getting-started.md).
* **Scaffold**: Repository scaffolded by dev-playbook (rust); modules 0–9 with reference solutions, `KuhnCrypto` seam, `kuhn_hand` example — see [exercise design](concepts/exercise-design.md).
* **Roadmap**: Added EPIC-79d (adversarial play-money Kuhn) and EPIC-79d-A (real money, parked) to `docs/` from an external review; owner decisions recorded — see [adversarial play decisions](decisions/adversarial-play.md).

## 2026-12-13
* **Dependency pin**: `rand_core` stays on 0.6. Dependabot ignores its minor/major bumps because arkworks 0.6 (`ark-std` → `rand` 0.8) still needs `rand_core` 0.6, and module 9 passes our RNG into `Fr::rand`. Lift the ignore in `.github/dependabot.yml` when arkworks moves. PR #1 (0.10.1) was blocked by this.
