# claims-normalization Specification

## Purpose
Establishes a uniform claims extraction and normalization pipeline across upstream identity providers, mapping OIDC (`sub`, verified `email`, optional short `u1_sso_id`) and Ubuntu One OpenID 2.0 (derived deterministic UUIDv5 `sub`, short `u1_sso_id`, and signed `email`) into normalized session records and downstream internal ES256 JWTs.

For architectural diagrams and component details, see [Architecture Design: Claims Normalization and Mapping](../../changes/archive/2026-10-29-support-ubuntu-one-openid/design.md#claims-normalization-and-parity-strategy).

## Requirements

### Requirement: Upstream claims extraction and substitution
When authenticating via Ubuntu One OpenID, the system SHALL extract `email` and `name` (from `fullname`, `name`, or composed `first_name` + `last_name`) strictly from `openid.signed` SREG 1.1 and AX 1.0 fields and extract short `u1_sso_id` from signed HTTPS `openid.claimed_id` (`https://<host>/+id/<short_id>`). Legacy `claimed_id`, `openid.identity` fallback, `identifier_select`, and unsigned parameters SHALL be omitted.

#### Scenario: OpenID assertion contains full attributes
- **WHEN** Ubuntu One returns a signed assertion with `claimed_id` `https://login.ubuntu.com/+id/Xb6LTdm`, email `alice@canonical.com`, nickname `alice`, and fullname `Alice Smith` via SREG or AX
- **THEN** the system maps these into normalized session claims `u1_sso_id: "Xb6LTdm"`, `email: "alice@canonical.com"`, and `name: "Alice Smith"`
- **THEN** `claimed_id`, `nickname`, and `idp_provider` are omitted from normalized claims

#### Scenario: OpenID assertion with subset of attributes
- **WHEN** Ubuntu One returns a signed assertion containing `claimed_id` and email while omitting fullname
- **THEN** the system extracts `u1_sso_id` and `email` without failure and omits `name`

#### Scenario: OpenID assertion composes name from AX first_name and last_name
- **WHEN** an OpenID 2.0 provider omits `fullname` but returns signed AX `first_name: "Alice"` and `last_name: "Smith"`
- **THEN** the system stores normalized `name: "Alice Smith"` in the session claims and ignores unsigned query parameters

### Requirement: Single-source user identifier resolution
Breaking change from email-keyed sessions: OIDC logins SHALL resolve `UserID` strictly from `sub` while requiring verified `email` (`email_verified` not false/invalid). OpenID 2.0 logins SHALL extract short `u1_sso_id` from signed HTTPS `openid.claimed_id` (`/+id/<short_id>`, no `openid.identity` fallback) with signed `email` and derive UUIDv5 `UserID`/`sub` via `DeriveSubUUID("openid", u1_sso_id)`. Missing or invalid required claims SHALL fail closed.

#### Scenario: OIDC user identified by sub with verified email
- **WHEN** an OIDC ID token contains `sub` and a verified `email`
- **THEN** the session `UserID` is set to `sub` and `email` is stored in normalized session claims

#### Scenario: OIDC response missing sub rejects login
- **WHEN** an OIDC ID token omits `sub` (even if verified `email`, `preferred_username`, or `nickname` is present)
- **THEN** the system rejects session creation without falling back

#### Scenario: Unverified OIDC email rejects login
- **WHEN** an OIDC ID token contains `email` alongside `email_verified: false`, `"false"`, or `nil` (even if `sub`, `preferred_username`, or `nickname` is present)
- **THEN** the system omits `email` from normalized claims and rejects session creation without falling back

#### Scenario: OpenID user identified by derived UUIDv5 sub from signed claimed_id short ID
- **WHEN** an OpenID 2.0 assertion contains signed `openid.claimed_id` `https://login.ubuntu.com/+id/Xb6LTdm` and signed `email`
- **THEN** the system derives deterministic UUIDv5 `sub` via `session.DeriveSubUUID("openid", "Xb6LTdm")`, sets session `UserID` to that UUID, and stores `sub`, `u1_sso_id: "Xb6LTdm"`, and `email` in normalized claims

#### Scenario: OpenID response missing email or invalid claimed_id rejects login
- **WHEN** an OpenID assertion omits signed `email`, omits signed `openid.claimed_id` (even if `openid.identity` is signed), uses `identifier_select`, or lacks a valid `https://<host>/+id/<short_id>` identifier
- **THEN** the system rejects session creation without falling back

### Requirement: Internal JWT claim propagation
Breaking change: when `ExchangeSession` is called with a valid session cookie, the system SHALL validate the session identity contract and mint an ES256 JWT with `sub = Session.UserID`, `email`, optional short `u1_sso_id`, profile, and tenancy while stripping legacy `claimed_id`. OIDC preserves upstream `sub`; OpenID 2.0 emits the derived UUIDv5 `sub` alongside short `u1_sso_id`. Legacy, claimless, or inconsistent sessions SHALL fail closed with gRPC `Unauthenticated`.

#### Scenario: gRPC session exchange for Ubuntu One OpenID emits derived UUIDv5 sub and u1_sso_id
- **WHEN** `ExchangeSession` is invoked for a valid session created via Ubuntu One OpenID
- **THEN** the minted internal JWT sets `sub` to the deterministic UUIDv5 derived from `u1_sso_id`, includes `iss`, `aud`, `iat`, `exp`, `email`, short `u1_sso_id`, and optional `name`, and omits legacy `claimed_id`

#### Scenario: gRPC session exchange for OIDC emits sub, email, and optional u1_sso_id
- **WHEN** `ExchangeSession` is invoked for a valid OIDC session with `sub`, `email`, short `u1_sso_id`, `tenant_id`, and `groups`
- **THEN** the minted internal JWT sets `sub` to the OIDC `sub` claim and propagates `email`, `u1_sso_id`, `name`, `tenant_id`, and `groups`

#### Scenario: Legacy or inconsistent session rejected on ExchangeSession
- **WHEN** `ExchangeSession` is invoked for a session with an unsupported/empty provider, claimless OIDC record, sub-less or mismatched OpenID `sub`/`u1_sso_id`, missing `email`, or URL-formatted `u1_sso_id`
- **THEN** the system rejects the exchange with gRPC `Unauthenticated` requiring re-authentication

### Requirement: OIDC identity, tenancy, and groups claim extraction
When authenticating via OIDC, the system SHALL extract `sub`, `email`, `name` (composed from `given_name` and `family_name` when `name` is absent), single-value `OIDC_TENANT_CLAIM` (default `tenant_id`), string-array `OIDC_GROUPS_CLAIM` (default `groups`), and short-ID `OIDC_U1_SSO_ID_CLAIM` (default `u1_sso_id`, no `/` or `:`). Unmapped profile claims and malformed optional claims SHALL be ignored.

#### Scenario: OIDC ID token contains profile, single tenant_id, groups, and u1_sso_id claims
- **WHEN** an OIDC ID token includes `sub`, `email`, `u1_sso_id: "Xb6LTdm"`, `name: "Alice Smith"`, `tenant_id: "canonical"`, and `groups: ["admins", "platform"]`
- **THEN** the system stores `sub`, `email`, `u1_sso_id`, `name`, `tenant_id`, and `groups` in the session record
- **THEN** `ExchangeSession` propagates those claims into minted internal JWTs conforming to `sts.v1.TokenClaims` with `sub` set verbatim to the upstream OIDC `sub`

#### Scenario: Custom configured tenancy, groups, and U1SSO claim names
- **WHEN** `OIDC_TENANT_CLAIM` is `org`, `OIDC_GROUPS_CLAIM` is `roles`, and `OIDC_U1_SSO_ID_CLAIM` is `ubuntu_one_id`, and the verified ID token contains `org: "engineering"`, `roles: ["devs"]`, and `ubuntu_one_id: "Xb6LTdm"`
- **THEN** the system stores `tenant_id: "engineering"`, `groups: ["devs"]`, and `u1_sso_id: "Xb6LTdm"` in the normalized session claims

#### Scenario: Invalid URL-formatted OIDC u1_sso_id is ignored
- **WHEN** an OIDC ID token supplies a URL or colon-containing value for `OIDC_U1_SSO_ID_CLAIM` alongside valid `sub` and verified `email`
- **THEN** the system ignores the invalid `u1_sso_id` claim and still creates the session without error

#### Scenario: Missing name falls back to given_name and family_name without storing sub-parts
- **WHEN** an OIDC ID token omits `name` but includes `given_name: "Alice"` and `family_name: "Smith"`
- **THEN** the system stores composed `name: "Alice Smith"` and omits `given_name` and `family_name` from normalized claims

#### Scenario: OIDC ID token omits optional profile, tenancy, groups, and U1SSO claims
- **WHEN** an OIDC ID token provides only `sub` and verified `email` and omits `name`, `tenant_id`, `groups`, and `u1_sso_id`
- **THEN** the system creates the session without error and omits absent optional claims from the session record

### Requirement: Unified session expiration across providers
Both OIDC and OpenID 2.0 authentication callbacks SHALL set the session record `expires_at` timestamp from the configured session lifetime (`SESSION_EXPIRY`), matching the session store TTL and `session_id` cookie expiration. Session extension commands SHALL update `expires_at` to match the extended store TTL.

#### Scenario: OIDC callback uses configured session lifetime
- **WHEN** a user completes OIDC login with an upstream access token expiring in 15 minutes and `SESSION_EXPIRY` set to 24 hours
- **THEN** the system sets `Session.ExpiresAt`, the session store TTL, and the `session_id` cookie expiration to 24 hours from login time

#### Scenario: OpenID callback uses configured session lifetime
- **WHEN** a user completes Ubuntu One OpenID 2.0 login with `SESSION_EXPIRY` set to 24 hours
- **THEN** the system sets `Session.ExpiresAt`, the session store TTL, and the `session_id` cookie expiration to 24 hours from login time

#### Scenario: Session extension updates session expiration
- **WHEN** an operator runs session extension with a 48-hour TTL on an active session
- **THEN** the system updates both the session store TTL and `Session.ExpiresAt` to 48 hours from the refresh time
