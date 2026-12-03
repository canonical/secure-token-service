# token-format Specification

## Purpose
Defines the canonical, minimal Protobuf-backed internal ES256 JWT claims contract ([`api/proto/v1/token.proto`](../../../api/proto/v1/token.proto), `sts.v1.TokenClaims`) shared across downstream services for human OIDC sessions, Ubuntu One OpenID 2.0 sessions, and machine-to-machine (`ExchangeToken`) exchanges.

## Requirements

### Requirement: Minimal Protobuf JWT claims schema and additive evolution
The system SHALL define the internal JWT payload schema in [`api/proto/v1/token.proto`](../../../api/proto/v1/token.proto) (`sts.v1.TokenClaims`) with registered claims (`iss`, `sub`, `aud`, `iat`, `exp`), `email`, `name`, single `tenant`, `groups`, `u1_sso_id`, and `client_id`. `iat` and `exp` SHALL serialize as RFC 7519 JSON numbers, and consumers SHALL decode with `DiscardUnknown: true` for additive evolution.

#### Scenario: OIDC JWT conforms to TokenClaims and unmarshals with DiscardUnknown
- **WHEN** `ExchangeSession` mints an internal JWT for an OIDC session with `sub`, `email`, `name`, `tenant`, `groups`, and optional `u1_sso_id`
- **THEN** the signed JWT payload contains snake_case JSON keys matching `sts.v1.TokenClaims` with numeric `iat` and `exp`
- **THEN** downstream services unmarshal the decoded JWT JSON payload into `sts.v1.TokenClaims` via `protojson.UnmarshalOptions{DiscardUnknown: true}`, tolerating future additive claims

#### Scenario: M2M JWT conforms to TokenClaims with client_id discriminator
- **WHEN** `ExchangeToken` exchanges a valid Ory Hydra client credentials token for `backup-worker-daemon`
- **THEN** the minted JWT conforms to `sts.v1.TokenClaims` with `sub: "backup-worker-daemon"`, `client_id: "backup-worker-daemon"`, and `email: "backup-worker-daemon@serviceaccount.local"` while omitting `name`, `tenant`, `groups`, and `u1_sso_id`

### Requirement: Strict omission of absent claims without synthesis
When minting an internal JWT via `ExchangeSession` or `ExchangeToken`, the system SHALL omit every unset string claim and empty `groups` list rather than synthesizing deterministic UUIDs or placeholder profile values. `sub` SHALL be omitted on OpenID 2.0 sessions; `u1_sso_id` SHALL be omitted when absent; `ExchangeToken` sets `email` to `<client_id>@serviceaccount.local` for downstream compatibility.

#### Scenario: Ubuntu One OpenID 2.0 JWT omits sub and unmapped attributes
- **WHEN** `ExchangeSession` mints a JWT for an Ubuntu One OpenID 2.0 session
- **THEN** the minted JWT omits `sub`, `tenant`, `groups`, `client_id`, and legacy `claimed_id`
- **THEN** the minted JWT populates `email`, short `u1_sso_id`, and optional `name`

#### Scenario: OIDC JWT without U1SSO identifier omits u1_sso_id
- **WHEN** `ExchangeSession` mints a JWT for an OIDC session whose ID token did not include `OIDC_U1_SSO_ID_CLAIM`
- **THEN** the minted JWT populates `sub` verbatim from the upstream OIDC `sub` claim and `email`
- **THEN** the `u1_sso_id` claim is omitted from the JWT payload

### Requirement: Single-tenant session binding and groups propagation
Each human session and minted internal JWT SHALL carry at most a single `tenant` string claim (never a multi-tenant list) and an optional `groups` string array extracted from `OIDC_GROUPS_CLAIM` (default `groups`). Empty or malformed `tenant` or `groups` values SHALL be omitted without failing authentication.

#### Scenario: Session bound to single tenant with groups
- **WHEN** an OIDC ID token contains `tenant: "canonical"` and `groups: ["admins", "platform"]`
- **THEN** the session and minted JWT include `tenant: "canonical"` and `groups: ["admins", "platform"]`

#### Scenario: Empty groups omitted from JWT
- **WHEN** an OIDC ID token omits `groups` or provides an empty `groups` array
- **THEN** the minted JWT omits the `groups` key rather than emitting an empty array

### Requirement: Unified human and machine token contract
Both `ExchangeSession` and `ExchangeToken` SHALL mint ES256 JWTs through `sts.v1.TokenClaims` with registered claim precedence enforced by `KeyManager.MintToken` (`client_id` present distinguishes M2M from human tokens). Breaking change: `given_name`, `family_name`, `nickname`, `preferred_username`, and `idp_provider` are omitted from normalized JWT claims, and invalid sessions fail closed with `Unauthenticated`.

#### Scenario: Registered claims cannot be overwritten by session claims
- **WHEN** `KeyManager.MintToken` mints a token with custom claims containing `iss`, `sub`, `aud`, `iat`, or `exp`
- **THEN** STS overwrites `iss`, `aud`, `iat`, and `exp` with STS values, sets `sub` when subject is non-empty, and deletes `sub` when subject is empty
