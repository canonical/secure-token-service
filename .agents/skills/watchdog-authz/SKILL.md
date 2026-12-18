---
name: watchdog-authz
description: >-
  Run a focused read-only Authorization & Access-Control Watchdog audit on Secure
  Token Service changes (session ownership/IDOR, CSRF protection, principal and
  tenant_id isolation, and mesh/gRPC boundaries). Use when auditing session or gRPC access control.
---

# STS Authorization Watchdog Skill

1. Load the canonical audit checklist from [watchdog-authz.md](../../agents/watchdog-authz.md).
2. Inspect the current diff (`git diff` / `git diff origin/main...HEAD`) across `internal/http/`, `internal/session/`, `internal/grpc/`, `api/proto/v1/`, and `k8s/`.
3. Either run the audit via `invoke_subagent` with `TypeName: "watchdog-authz"` (read-only, `Model: "pro"`), or via `swarm` pinned to `gemini-4-carbon-high` when a swarm is active.
4. Return findings grouped by `blocker` / `concern` / `nit` anchored to exact `file:symbol` paths, or `CLEAN` when compliant.
