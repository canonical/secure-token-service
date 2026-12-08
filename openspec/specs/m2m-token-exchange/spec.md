# m2m-token-exchange Specification

## Purpose
Enables automated services and machine clients authenticated via Ory Hydra OAuth2 Client Credentials to exchange upstream bearer access tokens for standard internal STS JWTs signed by STS's active ES256 key, ensuring uniform cryptography, auditability, and zero-trust identity propagation across the internal ecosystem.

For visual architecture modeling, see [Archify Candidate Specification](../../../.archify/architecture-secure-token-service-20261008-154500/candidate.json) and capture [Visual Check Dark PNG](../../../.archify/architecture-secure-token-service-20261008-154500/visual-check/secure-token-service.visual-check.2048x1320.dark.png).

![Secure Token Service Architecture (Dark Mode)](../../../.archify/architecture-secure-token-service-20261008-154500/visual-check/secure-token-service.visual-check.2048x1320.dark.png)

## Requirements

### Requirement: gRPC Token Exchange Endpoint
The SecurityTokenService gRPC API SHALL expose an `ExchangeToken` RPC accepting an `ExchangeTokenRequest` containing an upstream access token string and returning an `ExchangeResponse` containing a signed internal JWT and its remaining validity duration in seconds.

#### Scenario: Valid upstream token presented
- **WHEN** an authenticated proxy or gateway calls `ExchangeToken` with a valid upstream IdP access token
- **THEN** STS returns an `ExchangeResponse` with a signed internal ES256 JWT in `access_token` and the token validity duration in `expires_in`
- **THEN** the gRPC status code is `OK` (0)

### Requirement: Input Token Validation and Verification
The system SHALL validate the incoming token string in `ExchangeTokenRequest` and cryptographically verify its signature against the configured upstream IdP (Ory Hydra) JWKS. The system SHALL reject incoming tokens exceeding 65,536 bytes (64 KB) prior to cryptographic parsing to mitigate Denial of Service (DoS) attacks. If the token is empty, oversized, malformed, or fails cryptographic verification, the RPC SHALL reject the request immediately.

#### Scenario: Empty token rejected
- **WHEN** `ExchangeToken` is invoked with an empty or whitespace-only token string
- **THEN** STS rejects the call with gRPC status `InvalidArgument` (3) and a descriptive error message

#### Scenario: Oversized token rejected
- **WHEN** `ExchangeToken` is invoked with a token string exceeding 65,536 bytes (64 KB)
- **THEN** STS rejects the call with gRPC status `InvalidArgument` (3) and a message indicating the token exceeds the maximum permitted size

#### Scenario: Malformed token rejected
- **WHEN** `ExchangeToken` is invoked with an invalid or corrupted JWT string
- **THEN** STS rejects the call with gRPC status `Unauthenticated` (16)

#### Scenario: Cryptographic signature mismatch rejected
- **WHEN** `ExchangeToken` is invoked with a token signed by an untrusted key or with an invalid signature
- **THEN** STS rejects the call with gRPC status `Unauthenticated` (16)

### Requirement: Preemptive Upstream JWKS Synchronization
The system SHALL maintain an in-memory cache of upstream IdP public keys refreshed preemptively on a background schedule, rather than waiting for key lookup misses or signature failures.

#### Scenario: Preemptive cache hit
- **WHEN** an incoming token is received with a valid `kid` published in the upstream JWKS
- **THEN** STS verifies the token signature against the preemptively cached key set without making a blocking HTTP roundtrip

### Requirement: Token Expiration Threshold and Clamping
The system SHALL reject any upstream token with less than 60 seconds of remaining lifetime. For valid tokens meeting this threshold, STS SHALL calculate the minted token expiration as `min(configured_sts_expiry, remaining_seconds)` so the internal token never outlives the upstream credential. When evaluating `exp` and `iat`, STS SHALL account for a 5-second clock skew tolerance to prevent premature token rejections caused by minor time synchronization variance between IdP and STS.

#### Scenario: Upstream token expiring in less than 60 seconds rejected
- **WHEN** an upstream token is presented whose expiration time (`exp`) is less than 60 seconds from the current time (accounting for clock skew tolerance)
- **THEN** STS rejects the call with gRPC status `Unauthenticated` (16) and message indicating near-expiry

#### Scenario: Upstream token lifetime exceeds default STS TTL
- **WHEN** an upstream token has 3600 seconds of remaining lifetime and STS configured TTL is 300 seconds
- **THEN** the minted internal JWT is issued with an expiration duration of 300 seconds
- **THEN** `expires_in` in the response is 300

#### Scenario: Upstream token lifetime is shorter than default STS TTL
- **WHEN** an upstream token has 180 seconds of remaining lifetime and STS configured TTL is 300 seconds
- **THEN** the minted internal JWT is issued with an expiration duration of 180 seconds
- **THEN** `expires_in` in the response is 180

### Requirement: Machine Subject and Claims Translation
The system SHALL translate upstream machine claims into `sts.v1.TokenClaims` with `sub` and `client_id` set to the machine identifier (at least one of `client_id` or `sub` required; if both are present they MUST match), `email` set to `<client_id>@serviceaccount.local`, and optional `scope` from `scope` or `scp`. Identifiers MUST be `<= 256` printable non-control chars without leading/trailing whitespace, or else STS SHALL reject with `InvalidArgument` (3).

#### Scenario: Machine client identity mapped to TokenClaims with synthetic email and scope
- **WHEN** a valid upstream token with client identifier `backup-worker-daemon` and `scope` (or Hydra `scp`) is exchanged
- **THEN** the minted internal STS JWT sets `sub` and `client_id` to `backup-worker-daemon`, `email` to `backup-worker-daemon@serviceaccount.local`, space-delimited `scope` when present, and includes configured `iss` and `aud`

#### Scenario: Invalid machine subject rejected
- **WHEN** an upstream token contains a `client_id` or `sub` exceeding 256 characters or containing ASCII control characters/newlines
- **THEN** STS rejects the call with gRPC status `InvalidArgument` (3)

### Requirement: Session Exchange Contract Compatibility
`ExchangeToken` SHALL coexist with `ExchangeSession` and `RevokeUserSessions` without altering M2M behavior. Breaking change from email-keyed sessions: `ExchangeSession` enforces `Session.ValidateIdentity()` (OIDC keys on `sub`, OpenID 2.0 derives UUIDv5 `sub` from short `u1_sso_id`, rejecting invalid sessions with `Unauthenticated`), and `RevokeUserSessions` revokes sessions indexed under that `UserID` (rejecting empty `user_id` with `InvalidArgument`).

#### Scenario: Compliant ExchangeSession and ExchangeToken requests execute side by side
- **WHEN** a client calls `ExchangeSession` with a valid cookie for a compliant session alongside `ExchangeToken` M2M calls
- **THEN** both RPCs mint ES256 internal JWTs conforming to `sts.v1.TokenClaims`

#### Scenario: Legacy email-keyed session rejected on ExchangeSession
- **WHEN** `ExchangeSession` is invoked for a legacy claimless or email-keyed session failing `Session.ValidateIdentity()`
- **THEN** the system rejects the exchange with gRPC `Unauthenticated` (16) requiring re-authentication
