---
name: watchdog-auth
description: >-
  Run a focused read-only Authentication Watchdog audit on Secure Token Service
  changes (TokenClaims/OIDC/OpenID 2.0 identity, CookieManager AEAD, ES256 minting,
  and Hydra M2M verification). Use when auditing auth, cookie, or token changes.
---

# STS Authentication Watchdog Skill

1. Load the canonical audit checklist from [watchdog-auth.md](../../agents/watchdog-auth.md).
2. Inspect the current diff (`git diff` / `git diff origin/main...HEAD`) across `internal/http/`, `internal/auth/`, `internal/cookie/`, `internal/grpc/`, `internal/keymanager/`, `api/proto/v1/token*`, and `cmd/sts/`.
3. Either run the audit via `invoke_subagent` with `TypeName: "watchdog-auth"` (read-only, `Model: "pro"`), or via `swarm` pinned to `claude-opus-5-5-high` when a swarm is active.
4. Return findings grouped by `blocker` / `concern` / `nit` anchored to exact `file:symbol` paths, or `CLEAN` when compliant.
