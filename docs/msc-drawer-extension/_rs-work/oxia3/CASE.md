# oxia3: GHSA-fhvp-9hcj-6m33 (CVE-2026-40946), search for a path that accepts a foreign-audience token (2026-12-13)

**Status: NOT-DETECTED. Cause: in no upstream release does an OIDC-authenticated path accept a token of the same
issuer for another audience; the countermeasure that refuses it (audience loop of `Authenticate()`) is in every
release that has OIDC, from the commit that introduced OIDC. There is no affected/fixed pair for the advisory's
attack.** Source reading only: nothing was deployed and no run was made in this folder (step 4 did not apply).

Starting facts (not repeated here): `../oxia2/CASE.md`, `../backlog/item1-oxia/CASE.md`.
Clone: https://github.com/oxia-db/oxia, main at 0c81d5fa, all tags. Advisory JSON: `advisory-GHSA-fhvp-9hcj-6m33.json`.

## Deployment the advisory describes
"In deployments using OIDC authentication, an attacker possessing a valid JWT token issued by the same identity
provider but intended for a different service (different `client_id`/`aud`) can authenticate to Oxia." Code named:
`oxiad/common/rpc/auth/oidc.go`. Workaround named: isolation of "the Oxia gRPC endpoints". Range `<= 0.16.1`,
patched `0.16.2`. No configuration other than "OIDC authentication" is named.

## Paths that take a bearer token (v0.16.1, 42be7c29)
There is ONE token check: `validateTokenWithContext` (`oxiad/common/rpc/auth/interceptor.go`), called by the unary
and by the stream interceptor of `GrpcAuthenticationDelegator`; both call `OIDCProvider.Authenticate`. The
interceptors are added in `newDefaultGrpcProvider` (`oxiad/common/rpc/grpc_server.go`) when `auth.Options.IsEnabled()`
(provider set, or `enabled: true`). Default: disabled (`--auth-provider-name ""`).

| listener | services | auth options in v0.16.1 | from v0.16.2 (7b605451, #1029) |
|---|---|---|---|
| data server, public | OxiaClient (+ compat), unary and stream | `Server.Public.Auth` (flags `--auth-provider-name/-params`), default off | same |
| data server, internal | OxiaCoordination, OxiaLogReplication, health | hardcoded `auth.Disabled` | `Server.Internal.Auth`, default off |
| coordinator, internal | health | hardcoded `auth.Disabled` | `Server.Internal.Auth`, default off |
| coordinator, admin | OxiaAdmin | hardcoded `auth.Disabled` | `Server.Admin.Auth`, default off |
| standalone, public | OxiaClient | hardcoded `auth.Disabled` | hardcoded `auth.Disabled` (also v0.18.0) |
| metrics (`/metrics`), pprof | HTTP | no token read | no token read |

No HTTP/REST gateway exists in any tag (no grpc-gateway; the only HTTP handlers are `/metrics` and pprof). Every
service registered on a gRPC server is behind the same chained interceptors; there is no per-method exemption.
The stream interceptor checks the token once, when the stream opens (all releases).

## Countermeasures that refuse the token
1. Audience loop in `Authenticate()`: at least one value of the verified token's `aud` must be in
   `allowedAudiences`, else "forbidden audience" (gRPC Unauthenticated, grpc-status 16). Present from a9ca6acd
   (#496, 2024-06-27, first OIDC commit, first tag v0.6.0) in every tag up to main; text in
   `diffs/authenticate-a9ca6acd-v0.6.0.txt`. Applies to both configuration formats: legacy
   (`allowedIssueURLs` + global `allowedAudiences`) and per-issuer (`issuers{...}`, from d6b2b81b, v0.15.3), with
   remote JWKS and with `staticKeyFile`.
2. `OIDCOptions.Validate()` refuses an empty `allowedAudiences` (legacy and per-issuer): from a9ca6acd / d6b2b81b,
   every tag (v0.18.1-rc2+ only changes the error value). The server does not start (`newDefaultGrpcProvider`
   returns the error) on an invalid or unsupported provider: no fail-open.
3. go-oidc `Verify` with `SkipClientIDCheck: true`: issuer, signature, expiry only (go-oidc v3.17.0 in v0.16.1,
   v0.16.2 and v0.18.1-rc3). The library audience check is off in every tag (see oxia2).
4. Unknown `iss` refused ("unknown issuer"); missing user name claim refused. No check on `azp`, subject or client.
5. v0.18.0 (8e36e647, #1518): cache of verified tokens, per provider instance (so per listener), written only after
   the audience loop passes, at most one minute. It does not open a path.

Diff of the authentication directory v0.16.1..v0.16.2: two comment blocks in `oidc.go` and the redaction of the
token in a debug log (`diffs/auth-dir-v0.16.1-v0.16.2.txt`). No decision changes.

## Configurations looked at for a difference between releases
- per-issuer / legacy / static key: same `Authenticate()`; refused in all.
- token with several audiences of which one is allowed: accepted in all releases (it is a token for oxia).
- `allowedAudiences` with an empty element (for example "a,"): the empty string becomes an allowed audience, in all
  releases alike; a token of another service does not carry `aud: ""`. Not the advisory, no difference.
- legacy format with several issuers: the audience list is shared by the issuers, in all releases alike; it concerns
  two issuers, not "the same OIDC issuer".
- token expiry / stream: same in all.

## The only behavioural difference found (NOT the advisory's, not run)
Listeners without any authentication in v0.16.1 (data server internal, coordinator internal, coordinator admin)
can be given OIDC authentication from v0.16.2 (7b605451, "security: add optional auth config to internal and admin
servers (#1029)", `diffs/commit-7b605451-optional-auth.txt`); it is off by default. On those ports v0.16.1 serves a
call with a foreign-audience token, but equally a call with no token: nothing verifies a token there, and the
advisory's code (`oidc.go`) is not reached. This is missing authentication on an internal/administrative
interface (excluded by condition 1 of the brief) and belongs to another commit. A run on it would need a
configuration that 0.16.1 cannot express and would not be the advisory's attack, so none was made.

## Answer
- Does a release accept a token issued for another service of the same issuer, in an OIDC deployment? No: not on
  any OIDC-authenticated path of any tag from v0.6.0 to main.
- Does any release differ? No, for the audience decision. The earlier measurement (R1 violated 5/5 on both, R6 pass,
  grpc-status 16) is explained by countermeasure 1, which both releases contain.
- Class: neither B nor C (no requirement is missing: R1/R6 fit the case). The case has no observable vulnerable
  behaviour to detect.

## Not done
- No deployment, no runs. Release images were not compared with the tag sources (the earlier runs on the release
  binaries agree with the sources for the per-issuer configuration; legacy and static-key configurations were read,
  not run).
