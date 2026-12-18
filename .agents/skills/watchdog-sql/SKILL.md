---
name: watchdog-sql
description: >-
  Run a focused read-only SQL & Migrations Performance Watchdog audit on Secure Token
  Service changes (PostgreSQL index alignment, zero-downtime Goose DDL migrations,
  and pgxpool/transaction hygiene). Use when auditing internal/db/ or migrations.
---

# STS SQL & Migrations Performance Watchdog Skill

1. Load the canonical audit checklist from [watchdog-sql.md](../../agents/watchdog-sql.md).
2. Inspect the current diff (`git diff` / `git diff origin/main...HEAD`) across `internal/db/`, `internal/db/migrations/`, and `docs/adr/003-postgresql-for-jwks.md`.
3. Either run the audit via `invoke_subagent` with `TypeName: "watchdog-sql"` (read-only, `Model: "pro"`), or via `swarm` pinned to `gemini-4-neon-high` when a swarm is active.
4. Return findings grouped by `blocker` / `concern` / `nit` anchored to exact `file:symbol` paths, or `CLEAN` when compliant.
