# Changelog

## [1.2.0](https://github.com/canonical/secure-token-service/compare/v1.1.0...v1.2.0) (2026-12-11)


### Features

* **auth:** derive UUIDv5 sub for Ubuntu One OpenID 2.0 and add scope to TokenClaims ([9d685db](https://github.com/canonical/secure-token-service/commit/9d685db476ef98e03562a9771e1ef3a1b74fba08))
* **auth:** guard deterministic UUIDv5 sub coercion behind COERCE_NON_UUID_SUB ([94dd539](https://github.com/canonical/secure-token-service/commit/94dd53934a4091115d27d4e8b012d59c556d4d20))
* **auth:** standardize JWT claims with sub, email, and short u1_sso_id ([8ec08ab](https://github.com/canonical/secure-token-service/commit/8ec08abf4eca32bf400c1572679f887d523b6766))
* **auth:** standardize Protobuf-backed TokenClaims JWT format (sub, email, u1_sso_id) ([#113](https://github.com/canonical/secure-token-service/issues/113)) ([f19fb08](https://github.com/canonical/secure-token-service/commit/f19fb0806d72d3230acf79cfac62660053855b6d))
* **token:** define minimal Protobuf TokenClaims schema and drop UUID coercion ([fb71f9f](https://github.com/canonical/secure-token-service/commit/fb71f9ff2c6efabf486968cd9f95b43c2e966989))
* **token:** rename tenant claim to tenant_id and align OpenSpec docs ([16ecb71](https://github.com/canonical/secure-token-service/commit/16ecb7179413676b319989446478b1b0213b9367))


### Bug Fixes

* **auth:** address PR [#113](https://github.com/canonical/secure-token-service/issues/113) security and spec review findings ([1718806](https://github.com/canonical/secure-token-service/commit/171880662db7ea4b5d45f40f82645b447ce803cd))
* **deps:** bump golang.org/x/net to v0.64.0 for GO-2026-7051 ([e1bef95](https://github.com/canonical/secure-token-service/commit/e1bef95bb3a78cd4783027a447f9edf68f40c4a6))
* **grpc:** restore synthetic [@serviceaccount](https://github.com/serviceaccount).local email in ExchangeToken ([04c5a05](https://github.com/canonical/secure-token-service/commit/04c5a055223c70fb0fa50cfae25302b94b300704))

## [1.1.0](https://github.com/canonical/secure-token-service/compare/v1.0.1...v1.1.0) (2026-11-25)


### Features

* **auth:** normalize OIDC/OpenID claims and unify session expiry ([a625436](https://github.com/canonical/secure-token-service/commit/a62543663c213b50141b8a85a903ec569c9fe775))
* **harness:** configure native omp c1..c8 harness surfaces ([43bfd9c](https://github.com/canonical/secure-token-service/commit/43bfd9c70fc757119d94628ef1c9f08fc1110bbf))
* **harness:** extract reusable OpenSpec validators and harness2 toolkit for multi-repo adoption ([#75](https://github.com/canonical/secure-token-service/issues/75)) ([c1877b5](https://github.com/canonical/secure-token-service/commit/c1877b5e5c8022e16db0e144822be5060b0ae98a))
* **harness:** onboard Google harness2 OpenSpec integration and validators ([ce52f8a](https://github.com/canonical/secure-token-service/commit/ce52f8a99653e435848a694306dc463a5da44eb9))
* **http:** add /auth/me and /auth/sessions CRUD endpoints ([57490c1](https://github.com/canonical/secure-token-service/commit/57490c167eb469440a4597856b2f49b655ffa388))
* **openspec:** externalize validators into config-driven manifests and shared package ([84fb299](https://github.com/canonical/secure-token-service/commit/84fb2993264f4bcaf41ab9ec1a5bf658ff48d9fc))
* **session:** add per-user session listing and selective revocation ([271e646](https://github.com/canonical/secure-token-service/commit/271e646d4a32ef94293f6125eba37018b2ad0ed5))


### Bug Fixes

* **auth:** enforce registered JWT claim precedence in MintToken ([0286059](https://github.com/canonical/secure-token-service/commit/0286059bf57b9db1905c09e4bc5549f2faa5389b))
* **auth:** enforce verified email-only UserID without fallbacks ([d0bcd1a](https://github.com/canonical/secure-token-service/commit/d0bcd1a5fc354bd366764777212521a7e9fea3fc))
* **harness:** align openspec-harness CLI with identity-team[#162](https://github.com/canonical/secure-token-service/issues/162) and document onboarding ([f482595](https://github.com/canonical/secure-token-service/commit/f482595f80144faaba7d5fbbd15dc48c24262527))
* **openspec:** resolve harness manifest references flagged by drift report ([e0711f4](https://github.com/canonical/secure-token-service/commit/e0711f48960f53b239c1e1f18e1f93be4cbf6a2e))

## [1.0.1](https://github.com/canonical/secure-token-service/compare/v1.0.0...v1.0.1) (2026-11-16)


### Bug Fixes

* **deps:** update module github.com/testcontainers/testcontainers-go/modules/postgres to v0.45.0 ([154fabd](https://github.com/canonical/secure-token-service/commit/154fabdf2e682d363df09e942ed64a325eed064f))

## [1.0.0](https://github.com/canonical/secure-token-service/compare/v0.7.0...v1.0.0) (2026-11-16)


### ⚠ BREAKING CHANGES

* **deps:** migrate lestrrat-go/jwx from v2 to v4.6.0

### Features

* **deps:** migrate lestrrat-go/jwx from v2 to v4.6.0 ([df0e9e2](https://github.com/canonical/secure-token-service/commit/df0e9e2e21ad8eca7fa2efed2110f812f4bc643b))

## [0.7.0](https://github.com/canonical/secure-token-service/compare/v0.6.0...v0.7.0) (2026-11-11)


### Features

* **auth:** add Hydra token verifier with preemptive JWKS caching ([983d3db](https://github.com/canonical/secure-token-service/commit/983d3db971515c195dfa1c64b9862ac16ba05ad7))
* **auth:** implement Ubuntu One OpenID 2.0 client and claims extraction ([80eb98f](https://github.com/canonical/secure-token-service/commit/80eb98fa3956deeec5e78ae2bdfde20af742cb75))
* **build:** support amd64, arm64, and riscv64 Go binary compilation ([9d77f23](https://github.com/canonical/secure-token-service/commit/9d77f23a67d0b257430d74d0e3dafa6cff5a7c98))
* **build:** support multi-arch binaries (amd64, arm64, riscv64) and rocks (amd64, arm64) ([#52](https://github.com/canonical/secure-token-service/issues/52)) ([3b09e93](https://github.com/canonical/secure-token-service/commit/3b09e93ef4fc6f793a8a81edecb6754b1cd4fbbd))
* **ci:** shift-left vulnerability check & release quarantine gate ([e55ad87](https://github.com/canonical/secure-token-service/commit/e55ad8714496695a102a9860642561a2a2024bbf))
* **ci:** shift-left vulnerability check & release quarantine gate ([#34](https://github.com/canonical/secure-token-service/issues/34)) ([c90af84](https://github.com/canonical/secure-token-service/commit/c90af8495fcfb87c5205f9128e8c092a7e028ec0))
* **config,session:** add Ubuntu One config and extend Session with Provider and Claims ([68b7564](https://github.com/canonical/secure-token-service/commit/68b756459769c42802856a14e7d1e95727dfd751))
* **cookie:** standardize session and auth state cookies with dynamic TLS security ([fa476f5](https://github.com/canonical/secure-token-service/commit/fa476f5889f7e8c3267d07f431f44e1ffccddc40))
* **grpc:** implement ExchangeToken RPC for IdP client credentials token exchange ([#47](https://github.com/canonical/secure-token-service/issues/47)) ([cfb972a](https://github.com/canonical/secure-token-service/commit/cfb972a3a2b818518c2eda8cb43f175e0f3b83dc)), closes [#44](https://github.com/canonical/secure-token-service/issues/44)
* **grpc:** implement ExchangeToken RPC with expiration clamping and synthetic email ([4ee3f3c](https://github.com/canonical/secure-token-service/commit/4ee3f3c762ff302a7e85cf49de419fe7a101afe1))
* **grpc:** propagate normalized session claims into internal JWT ([1f4056e](https://github.com/canonical/secure-token-service/commit/1f4056ea823c43c5d3e0f38085631693b04952fb))
* **http:** add /auth/openid/callback and support provider switching in /auth/login ([723d476](https://github.com/canonical/secure-token-service/commit/723d47612f4794281d68be0ad79c988ff907044b))
* **http:** enable multi-provider selection in dummy frontend for local testing ([6199fc9](https://github.com/canonical/secure-token-service/commit/6199fc9b3e6ce8f865bcdc950a59402d4f0fb07d))
* **observability:** add M2M token exchange metrics and update gRPC documentation ([5f4b1bd](https://github.com/canonical/secure-token-service/commit/5f4b1bd91fcef8946d461be3228cfb7aa84b11ca))
* **proto:** define ExchangeToken RPC and ExchangeTokenRequest message ([9e54cb5](https://github.com/canonical/secure-token-service/commit/9e54cb5c1dddacfe43b51f8ba12fffdba3b107cc))
* **rock:** support amd64 and arm64 in rockcraft and container build configs ([dc04dd8](https://github.com/canonical/secure-token-service/commit/dc04dd85c277ea1b45ec445ebae19f0462a18481))
* **spec:** add specification for m2m client credentials token exchange ([#44](https://github.com/canonical/secure-token-service/issues/44)) ([171fb55](https://github.com/canonical/secure-token-service/commit/171fb5584783716295a04669f3eedeb75b80f5d4))
* **spec:** add specification for ubuntu one openid support and standardized cookies ([3ba2728](https://github.com/canonical/secure-token-service/commit/3ba2728aed477feeab4038edcda12ec5a6f57f5b))


### Bug Fixes

* **build:** address review feedback on multi-arch builds and specs ([2019588](https://github.com/canonical/secure-token-service/commit/2019588d702b689fde15c9ae1d824272cd937189))
* **ci:** address PR review comments and bump identity-team workflows to v1.17.1 ([95af510](https://github.com/canonical/secure-token-service/commit/95af5107d99890ec4df35e1a10ffbbab25095ddf))
* **ci:** authenticate to GHCR before Trivy image scan ([#73](https://github.com/canonical/secure-token-service/issues/73)) ([eb7da6f](https://github.com/canonical/secure-token-service/commit/eb7da6f4feedd26c71fad449e84f8797d2cd1c83))
* **ci:** update canonical/identity-team workflows to v1.18.0 ([6843302](https://github.com/canonical/secure-token-service/commit/68433024344f9d6c0560f1964ac4b995f544087e))
* **cookie:** validate session cookies against configured session lifetime ([0f920be](https://github.com/canonical/secure-token-service/commit/0f920bef95c366ed32d0d4af68f6460ebe57a8ba))
* **deploy:** configure skaffold with podman and rockcraft skopeo, align otel semconv ([b4426b8](https://github.com/canonical/secure-token-service/commit/b4426b8950f5d892bdf1631cc086c769608ad218))
* **grpc:** default session cookie max age to shared session expiry ([e902159](https://github.com/canonical/secure-token-service/commit/e902159ed5b91cb1ff7d81f666eed3da68f0629e))
* **grpc:** enforce max token size, validate machine claims, add audit logging, and manage verifier lifecycle ([2b13e6c](https://github.com/canonical/secure-token-service/commit/2b13e6cebd1e5f8b8393442c1988b5165d49de9d))
* **http:** set OIDC session cookie expiry from session lifetime ([777a8fe](https://github.com/canonical/secure-token-service/commit/777a8fe627cf0504c57d77e4ecb87e6b9a45011a))
* resolve CodeQL cookie alerts and OpenCode review issues for Ubuntu One OpenID ([30c7d19](https://github.com/canonical/secure-token-service/commit/30c7d1955e81d1e62c91aca04fbed9f1d0f3e215))
* session cookie acceptance duration ([#67](https://github.com/canonical/secure-token-service/issues/67)) ([0773b37](https://github.com/canonical/secure-token-service/commit/0773b371c5ad8c53b773a7bd675979a97341534f))

## [0.6.0](https://github.com/canonical/secure-token-service/compare/v0.5.0...v0.6.0) (2026-09-10)


### Features

* **openspec:** add openspec-detect-drift agent skill ([0ff8c46](https://github.com/canonical/secure-token-service/commit/0ff8c462eb005379dddfe44565f99b9d62993844))

## [0.5.0](https://github.com/canonical/secure-token-service/compare/v0.4.0...v0.5.0) (2026-09-09)


### Features

* **openspec:** configure openspec and add opencode/openspec workflows ([a0c1fdc](https://github.com/canonical/secure-token-service/commit/a0c1fdc2806c4d289d47f7345b11d64a8d93759a))
* **openspec:** configure openspec and add opencode/openspec workflows ([#28](https://github.com/canonical/secure-token-service/issues/28)) ([bd6d8ea](https://github.com/canonical/secure-token-service/commit/bd6d8ea4f7a9ea2af79a237cec39d5283ec761d4))


### Bug Fixes

* **cookie:** error out if cookie key is too short ([#7](https://github.com/canonical/secure-token-service/issues/7)) ([6ff719c](https://github.com/canonical/secure-token-service/commit/6ff719ccf09c4870e09d246dbb9810f64034feec))
* **http:** verify return_to parameter to prevent open redirect ([#6](https://github.com/canonical/secure-token-service/issues/6)) ([4c1dc86](https://github.com/canonical/secure-token-service/commit/4c1dc86f61481407372c7ca729d2e280940ff7c7))

## [0.4.0](https://github.com/canonical/secure-token-service/compare/v0.3.0...v0.4.0) (2026-04-01)


### Features

* add CACHE_USERNAME config option for Valkey/Redis ([0c6b30e](https://github.com/canonical/secure-token-service/commit/0c6b30e664b985f182a6c3d6d933f9ed31f83b65))

## [0.3.0](https://github.com/canonical/secure-token-service/compare/v0.2.1...v0.3.0) (2026-03-30)


### Features

* switch JWT signing from RSA (RS256) to ECDSA (ES256) ([241dcaf](https://github.com/canonical/secure-token-service/commit/241dcafa8eeefc5babec8a9013d141d5119b6886))


### Bug Fixes

* initialize metrics instruments when metrics provider is disabled ([4a9c2cb](https://github.com/canonical/secure-token-service/commit/4a9c2cb6e6ff08f8920d65c09b5879adc641e879))
* initialize metrics instruments when metrics provider is disabled ([#20](https://github.com/canonical/secure-token-service/issues/20)) ([975012d](https://github.com/canonical/secure-token-service/commit/975012dd79aaa81fb775ea529acd59c126794638))

## [0.2.1](https://github.com/canonical/secure-token-service/compare/v0.2.0...v0.2.1) (2026-03-20)


### Bug Fixes

* ci artifact name ([f2380a7](https://github.com/canonical/secure-token-service/commit/f2380a73ac775398e5dc6f3e9d59999b6c1c70e1))
* ci artifact name ([#15](https://github.com/canonical/secure-token-service/issues/15)) ([6bccf2c](https://github.com/canonical/secure-token-service/commit/6bccf2cd7d9a39280c17dead649d106b978d6a88))

## [0.2.0](https://github.com/canonical/secure-token-service/compare/v0.1.0...v0.2.0) (2026-03-20)


### Features

* add gRPC reflection ([a8fdd48](https://github.com/canonical/secure-token-service/commit/a8fdd4874f2d3b57f4a89eca79a7d20a4f5cc655))
* add key rotation setup ([85cc9c6](https://github.com/canonical/secure-token-service/commit/85cc9c6f49f7e37a346adc2a5a78c793ed7d6fbf))
* add observability ([a400825](https://github.com/canonical/secure-token-service/commit/a4008256fbc472db1b67b1bf306034c1f240b5b5))
* add protobuf definition for grpc methods ([6678049](https://github.com/canonical/secure-token-service/commit/66780491bd3a81fb232359622bb444352e9499ed))
* add session extender commands ([6e97b3b](https://github.com/canonical/secure-token-service/commit/6e97b3bd71f9e1feba901e825363bbc9a3c6a632))
* add version command ([375c5fa](https://github.com/canonical/secure-token-service/commit/375c5fa94d803932afbd9af7acb62b6fa58b6c25))
* **cmd:** add goose for migrations ([802796b](https://github.com/canonical/secure-token-service/commit/802796bea737c8b5228d67c5076aff52fd8304e1))
* core application bootstrap ([1d2e7b9](https://github.com/canonical/secure-token-service/commit/1d2e7b947e15b5a6360e1e4dfb91c925fa4f2ed0))
* implement oidc dance with http endpoints ([8204a9a](https://github.com/canonical/secure-token-service/commit/8204a9a186880951b5e33a365a48ecef963ddaf0))


### Bug Fixes

* add release-please manifest ([5a08cec](https://github.com/canonical/secure-token-service/commit/5a08cecce947cddba6b94631913cb3596330f2d8))
* add release-please manifest ([#11](https://github.com/canonical/secure-token-service/issues/11)) ([c58dfd3](https://github.com/canonical/secure-token-service/commit/c58dfd33ea76882eedc818aedb38b926b99d3084))
* use chmike/securecookie library ([bf2f093](https://github.com/canonical/secure-token-service/commit/bf2f093d48f3a8adbe6aaeabff371a43b1ca606b))
