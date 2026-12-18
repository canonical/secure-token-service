---
name: watchdog-go-runtime
description: >-
  Run a focused read-only Go Runtime & Observability Watchdog audit on Secure Token
  Service changes (request contexts, timeouts, graceful shutdown, OpenTelemetry/zap
  accounting, and advisory trivy CVE checks). Use when auditing Go runtime or dependency changes.
---

# STS Go Runtime & Observability Watchdog Skill

1. Load the canonical audit checklist from [watchdog-go-runtime.md](../../agents/watchdog-go-runtime.md).
2. Inspect the current diff (`git diff` / `git diff origin/main...HEAD`) across `internal/`, `cmd/sts/`, `k8s/`, `go.mod`, and `go.sum`.
3. If `go.mod` or `go.sum` changed, run `trivy fs --scanners vuln --severity HIGH,CRITICAL .` as a non-blocking advisory check and verify `vendor/` alignment.
4. Either run the audit via `invoke_subagent` with `TypeName: "watchdog-go-runtime"` (read-only, `Model: "pro"`), or via `swarm` pinned to `claude-sonnet-5-5-high` when a swarm is active.
5. Return findings grouped by `blocker` / `concern` / `nit` anchored to exact `file:symbol` paths, or `CLEAN` when compliant.
