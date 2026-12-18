---
name: watchdog-governance
description: >-
  Run a focused read-only Governance Watchdog audit on Secure Token Service changes
  (Conventional Commits, plain PR titles, OpenSpec schema/drift contracts, >= 80%
  ASD-STE100 compliance, and artifact security gates). Use when auditing openspec/ or CI/PR hygiene.
---

# STS OpenSpec & Governance Watchdog Skill

1. Load the canonical audit checklist from [watchdog-governance.md](../../agents/watchdog-governance.md).
2. Run `python3 scripts/validate_openspec.py`, `python3 scripts/check_openspec_drift.py`, and `openspec validate --all --strict`.
3. Inspect the current diff (`git diff` / `git diff origin/main...HEAD`) across `openspec/`, `.github/`, `AGENTS.md`, and `rockcraft.yaml`.
4. Either run the audit via `invoke_subagent` with `TypeName: "watchdog-governance"` (read-only, `Model: "flash"`), or via `swarm` pinned to `gemini-4-hydrogen-high` when a swarm is active.
5. Return findings grouped by `blocker` / `concern` / `nit` anchored to exact `file:symbol` paths, or `CLEAN` when compliant.
