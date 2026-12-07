# Secure Token Service — OMP Agent & OpenSpec Harness (`harness2`)

This repository uses **OpenSpec (`spec-driven` schema)** paired with **Google `harness2`** (Recursive Agent Harnessing) for specification-driven Go 1.26 engineering under `omp`.

## 1. Always-On Operational Protocol (`c1`)

1. **Inspect Before Editing**:
   - Check active OpenSpec changes in `openspec/changes/` and baseline specifications in `openspec/specs/`.
   - Read `openspec/config.yaml` for artifact rules (`proposal.md`, `specs/*/spec.md`, `design.md`, `tasks.md`).
2. **Execute Deterministic Verification (`c7`)**:
   - Always run both verification scripts before concluding any OpenSpec or code task:
     - `python3 scripts/validate_openspec.py`
     - `python3 scripts/check_openspec_drift.py`
   - Run `openspec validate --all --strict` to verify strict schema compliance with zero warnings.
3. **Preserve Strict OpenSpec Invariants (`c6`)**:
   - **Non-placeholder `## Purpose`**: Every main spec (`openspec/specs/*/spec.md`) and delta spec (`openspec/changes/*/specs/*/spec.md`) MUST start with a concise `## Purpose` section (never leave `TBD` or `TODO`).
   - **Strict Requirement Length (`<= 500` chars)**: Keep every `### Requirement:` body paragraph to 500 characters or fewer using `SHALL` / `MUST`; move edge cases and detailed branches into `#### Scenario:` (`- **WHEN**` / `- **THEN**`) blocks or split compound requirements.
   - **Valid Relative Links**: Every relative Markdown link in `proposal.md`, `design.md`, `tasks.md`, and `specs/*/spec.md` must resolve relative to that file's parent directory (`../../../` from `openspec/changes/<id>/*.md`, `../../../../../` from `openspec/changes/<id>/specs/<cap>/spec.md`).
   - **Structured `tasks.md`**: Include numbered checkbox items (`- [x] N.M ...`) in both `Verification Suite` and `Documentation & Rollout`, and replace template placeholders in `## Implementation Notes` with concrete architectural notes.

## 2. Domain Architecture Memory (`c3`)

- **Service**: Secure Token Service — Go 1.26 microservice implementing the Phantom Token Pattern (ADR-004).
- **Human Authentication (`internal/http`, `internal/cookie`, `internal/auth/openid`, `internal/session`)**:
  - `GET /auth/login?provider=oidc|openid` (default `oidc`, case-insensitive) routes to OIDC (`/auth/callback`) or Ubuntu One OpenID 2.0 (`/auth/openid/callback`, SREG 1.1 + AX 1.0 extracted strictly from `openid.signed`, stateless `check_authentication`, 5-minute `openid.response_nonce` replay protection).
  - `GET /auth/me` returns minimal public identity (`{authenticated, user{id, email?, u1_sso_id?, name?, tenant_id?}}`, where `id` matches JWT `sub`) with `Cache-Control: no-store`, `Vary: Cookie`, and `X-Content-Type-Options: nosniff`; `GET /auth/sessions`, `DELETE /auth/sessions/{session_id}`, and `DELETE /auth/sessions` (`?exclude_current=true`) provide cookie-authenticated self-service session CRUD (`Store.DeleteUserSession` via `SISMEMBER` + `DEL` + `SREM`), with `Session.ValidateIdentity()` enforced in `resolveCallerSession` and `http.NewCrossOriginProtection()` guarding `POST /auth/logout` and `DELETE /auth/sessions*`.
  - `normalizeOIDCClaims` extracts `sub`, verified `email`, `name` (composed from `given_name` + `family_name` when absent) + single `OIDC_TENANT_CLAIM` (default `tenant_id`) + `OIDC_GROUPS_CLAIM` (default `groups`) + `OIDC_U1_SSO_ID_CLAIM` (default `u1_sso_id`, validated via `session.IsValidU1SSOID`), ignores `email` when `email_verified` is present and not `true`/`"true"`, resolves OIDC `UserID` strictly from `sub` (requiring verified `email`) and OpenID 2.0 `UserID`/`sub` via deterministic UUIDv5 `session.DeriveSubUUID("openid", u1_sso_id)` from signed HTTPS `openid.claimed_id` (`/+id/<short_id>`, requiring signed `email`, no `openid.identity` fallback), and unifies `Session.ExpiresAt` to `SESSION_EXPIRY` (UTC).
  - `CookieManager` (`internal/cookie/cookie.go`) issues ChaCha20-Poly1305 AEAD cookies (`session_id`, `oauth_state`, `oauth_nonce`) with `HttpOnly: true`, `SameSite: Lax`, `Path: "/"`, and dynamic `Secure`.
- **Token Exchange (`internal/grpc`, `internal/auth/hydra.go`, `api/proto/v1/sts.proto`, `api/proto/v1/token.proto`)**:
  - `ExchangeSession` validates `Session.ValidateIdentity()` and mints ES256 internal JWTs conforming to `sts.v1.TokenClaims` (`ToMapClaims()` omits unset fields; OIDC: `sub`, `email`, optional `name`, single `tenant_id`, `groups`, short `u1_sso_id`; OpenID 2.0: derived UUIDv5 `sub`, `email`, short `u1_sso_id`, optional `name`; invalid/legacy sessions rejected with `Unauthenticated`; `MintToken` enforces registered `iss`/`sub`/`aud`/`iat`/`exp` precedence and deletes `sub` when subject is empty).
  - `ExchangeToken` verifies Ory Hydra OAuth2 Client Credentials JWTs against a preemptive JWKS cache (`HydraTokenVerifier`), rejects tokens `> 64 KB` (`InvalidArgument`) or `< 60s` remaining validity (`Unauthenticated`, 5s skew tolerance), clamps TTL to `min(configured_expiry, remaining_validity)`, and mints `sts.v1.TokenClaims` with `sub: <client_id>`, `client_id: <client_id>`, `email: <client_id>@serviceaccount.local`, and optional `scope` (from `scope` or `scp`).
- **Multi-Arch & Security Gate (`Makefile`, `rockcraft.yaml`, `.github/workflows/`)**:
  - Go binaries compile for 3 architectures (`amd64`, `arm64`, `riscv64` via `make build-all`); Rockcraft OCI images build, scan (Trivy), and promote (`skopeo copy --all`) for 2 architectures (`amd64`, `arm64`).

## 3. On-Demand Skills (`c6`) & Subagents (`c5`)

- When authoring, updating, or fixing OpenSpec proposals, designs, tasks, or spec deltas to satisfy `openspec validate --all --strict` and `openspec/config.yaml`, read `skill://openspec-strict-authoring` and follow it.
- When detecting drift between code changes, pull requests, or Go packages and OpenSpec specifications in `openspec/specs/` or `openspec/changes/`, read `skill://openspec-detect-drift` and follow it.
- When aligning OpenSpec artifacts with Secure Token Service Go 1.26 packages, JWT cryptography, Ubuntu One OpenID, CookieManager, or Rockcraft CI pipelines, read `skill://sts-go-domain` and follow it.
- Delegate deep specification audits to the `openspec_spec_auditor` agent (`sub_agents/openspec_spec_auditor/AGENT.md` / `.omp/agents/openspec_spec_auditor.md`) and security boundary reviews to the `sts_security_reviewer` agent (`sub_agents/sts_security_reviewer/AGENT.md` / `.omp/agents/sts_security_reviewer.md`).
