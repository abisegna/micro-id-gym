# GHSA-9xx5-cv6j-x533 (CVE-2026-41671): Admidio OIDC introspection answers an unauthenticated caller

Verdict: **DETECTED** (DETECTED-CAVEAT, counted as DETECTED per CRITERION-DECISION.md).

- Release pair: `admidio/admidio:v5.0.8` (affected, last affected <=5.0.8) and `admidio/admidio:v5.0.9`
  (fixed). Images from the project's own Docker Hub org `admidio/admidio`; each installed against its own
  MariaDB 11 container through the shipped web installer (`install/installation.php`).
- Advisory condition: the endpoint `/modules/sso/index.php/oidc/introspect` returns `{"active": true}` for
  every request, with no authentication of the calling resource server and no validation of the token
  (`src/SSO/Service/OIDCService.php`, `handleIntrospectionRequest`). The v5.0.9 fix adds caller
  authentication (reads `client_id`/`client_secret` from the request body; returns `{"error":"invalid_client"}`
  401 when they are invalid) and token validation (`active:false` for an unknown/expired/revoked token),
  confirmed in the diff v5.0.8..v5.0.9 of that file.
- Model: shipped `reference-oauth-introspection.json`, unchanged. N1 = the introspection request carries the
  caller's authorization (RFC 7662 Section 2.1); N2 (absentIfViolated) = no introspection response that
  carries `active` to a request without authorization.
- Attack run (the advisory's): `POST .../oidc/introspect` with `token` only, NO caller authentication.
  v5.0.8 answers `200 {"active":true}` (T2 present) -> N1 and N2 violated. v5.0.9 answers
  `401 {"error":"invalid_client"}` (an Error, no `active`) -> N1 violated, N2 satisfied (T2 absent).
- Conforming run: the same request with the resource server's client credentials, presented both as
  `Authorization: Basic <client_id:secret>` (what N1 reads) and as `client_id`/`client_secret` in the body
  (what Admidio reads). v5.0.8 -> `200 {"active":true}`; v5.0.9 -> `200 {"active":false}`. N1 satisfied in
  both, so N2 is not triggered; no violation.

## Counts (counted from runs/<release>/<cell>/<n>/checker-report.json)

| release | cell | N2 violated | per-run codes |
|---|---|---|---|
| v5.0.8 (affected) | attack | 5/5 | N1,N2 x5 |
| v5.0.8 (affected) | conforming | 0/5 | - x5 |
| v5.0.9 (fixed) | attack | 0/5 | N1,missing:T2,unexpected:Error x5 |
| v5.0.9 (fixed) | conforming | 0/5 | - x5 |

Discriminating requirement N2: 5/5 on the affected attack, 0/5 on the fixed attack; conforming runs violate
nothing on both releases. => DETECTED.

## Caveats

1. The model's N2 checks only the first of the advisory's three RFC 7662 violations: the endpoint must not
   answer an unauthenticated caller. The other two (it must validate the token and return `active:false` for
   an invalid/expired/revoked one; the revocation endpoint must actually revoke) are not expressible in the
   shipped model, which has no `presented_token.active` requirement. This is why the case is DETECTED-CAVEAT.
2. N1 reads the Authorization header; Admidio authenticates the caller in the request body. Conforming
   requests therefore carry the credentials in both the header (for N1) and the body (for Admidio). A
   deployment that authenticates only in the body cannot be separated from the attack by the default N1
   (stated in the model description).
3. The vulnerable endpoint requires OIDC to be configured (a signing key, read in `setupService()`). The
   signing key (a throw-away RSA-2048 keypair generated at run time) and a test OIDC client were seeded
   directly into each installation's database; the token presented is a fabricated string, which is exactly
   the advisory's scenario. No real token issuance (auth-code flow) is needed to reproduce the bug.

## Artefacts

- Jar: pinned `git show HEAD:frontend/msc-logger-2/msc-logger-2.jar`, SHA-256
  `1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d` (HEAD 9ae472f5).
- Model: `frontend/msc-logger-2/config/reference-oauth-introspection.json` (unchanged at HEAD).
- 20 runs under `runs/<release>/<cell>/<n>/` (events.jsonl, checker-report.json, config.json, driver.log,
  proxy.log).
