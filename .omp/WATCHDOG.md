# .omp/WATCHDOG.md
# Shared advisor-only baseline for Secure Token Service watchdogs

Review every transcript delta strictly against concrete evidence in the repository. Stay silent when a turn introduces no defect, boundary regression, or governance violation.

## Severity Bar
- `blocker`: Cryptographic or auth bypass, unverified-email identity fallback, cross-user session IDOR, cookie/AEAD downgrade, secret/opaque-session leak, direct commit/push to `main`/`master`, or broken OpenSpec schema that will fail CI.
- `concern`: Subtle TTL clamping drift, missing CSRF/security headers, unindexed hot-path SQL queries, N+1 query loops, table-rewriting/locking DDL migrations, unbounded request contexts (`context.Background()` in a request path instead of `WithTimeout`), new code paths without traces/logs/metrics, missing test coverage on changed auth/session error paths, OpenSpec `< 80%` ASD-STE100 (`AST-100`) compliance, unverified `openspec/` edits, or non-Conventional Commit message.
- `nit`: Minor clarity or idiomatic Go 1.27 cleanup when already touching the surrounding function.

## Cross-Cutting STS Traps
- Never edit generated protobuf (`api/proto/v1/*.pb.go`) or `mockgen` files by hand; regenerate via `make proto` / `make mocks` and keep `vendor/` consistent (`make vendor`) when `go.mod` changes.
- Every change affecting externally observable behavior in `internal/`, `api/proto/v1/sts.proto`, `rockcraft.yaml`, or `.github/workflows/` must stay aligned with `openspec/specs/` and `openspec/drift-checks.yaml`.
