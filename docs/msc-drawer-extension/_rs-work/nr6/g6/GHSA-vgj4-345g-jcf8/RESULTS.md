# GHSA-vgj4-345g-jcf8 (CVE-2026-54560) — Cloudreve OAuth access token scope bypass (missing client_id)

Group C4 (NOT-RUN-PLAN #79). Family: presentation of a token (reference-token-presentation.json, R1-R10b / R6).
Cloudreve v4 is the OAuth2 authorization server AND resource server on one host (actor "RS" in the model;
the OAuth token is presented as `Authorization: Bearer` to the API routes).

## Releases (official Docker Hub images, docker.io/cloudreve/cloudreve)
- affected  4.15.0  (advisory range `>= 4.0.0-20260114… , < 4.0.0-20260606…`; 4.15.0 is a released tag inside it)  index sha256:a713a042…  (arm64 sha256:63aa6909…)
- fixed     4.16.1  (advisory: fixed commit ed20843d…, tagged release 4.16.1)  index sha256:5659c0fd…  (arm64 sha256:5300001e…)

## Attack (reproduces the advisory condition) **
Flow driven out of band with the built-in confidential desktop OAuth client (guid 393a1839…, secret read from
the instance's own sqlite DB): login → consent with `scope=openid` → authorization-code + PKCE token exchange.
The issued OAuth access token (HS256 JWT, claims: token_type, sub, exp, nbf, **scopes**=["openid"]) is then
presented as Bearer to an API route that requires a higher scope than openid:
- attack: `GET /api/v4/user/setting` (needs more than openid)
  - affected 4.15.0: **HTTP 200, `{"code":0,...}`** (scope check skipped — bypass) — 5/5 runs; token has no `client_id` claim
  - fixed    4.16.1: **HTTP 200, `{"code":40089,"msg":"Insufficient scope…"}`** (denied) — 5/5 runs; token now carries `client_id`
- conforming: `GET /api/v4/session/oauth/userinfo` (covered by openid) → served 200 on both releases — 5/5

The advisory condition is reproduced: on the affected release an openid-only OAuth token performs actions
beyond its scope (verified directly: PATCH /api/v4/user/setting and PUT /api/v4/devices/dav also return
`code:0`), while on the fixed release the token (now bearing `client_id`) is rejected with the
insufficient-scope error. Cloudreve signals denial in the JSON body (`msg` non-empty, `code` 40089) with HTTP
200, so the model marks served/denied via `deniedValues {"msg": ".+"}`.

## What MSC Drawer sees (counts from the raw checker-report.json, 5 runs/cell)
| cell | affected 4.15.0 | fixed 4.16.1 |
|---|---|---|
| attack  | R1 fail 5/5, R2 fail 5/5, **R6 fail 5/5** | R1 fail 5/5, R2 fail 5/5, **R6 pass 5/5** |
| conforming | R1 fail 5/5, R2 fail 5/5, R6 fail 5/5 | R1 fail 5/5, R2 fail 5/5, R6 fail 5/5 |

R8 (scope coverage, the requirement that directly concerns this advisory) is `not evaluable` 5/5 in every cell.
R5/R7/R9/R10/R10b `not evaluable` throughout.

## Verdict: NOT-DETECTED, with a caveat (** reconstruction of the detection path)
The party requirement R6 does separate the releases on the attack cell (fail 5/5 affected, pass 5/5 fixed),
which by the bare numeric criterion would read as detected. It is NOT a clean detection of THIS advisory, for
two reasons that must be stated honestly:

1. **The advisory-specific requirement R8 (scope) is not evaluable.** Cloudreve names the scope claim `scopes`
   (plural); the shipped Logger reads only the singular `scope` claim, so `presented_token.scope` is absent
   ("has no scope") and R8 cannot be checked on any run. The scope bypass per se is therefore invisible.
2. **R6 fires via R1/R2, not via scope.** The Cloudreve OAuth access token carries no `aud` and no `iss`, so
   R1 and R2 fail on EVERY presentation (attack and conforming, both releases). R6 ("resource not served after
   a presentation that violates R1-R10b") then fires wherever the server serves the resource. On affected-attack
   the server serves (bypass) → R6 fails; on fixed-attack the server denies → R6 passes. So R6 tracks the fix,
   but through the unrelated missing-aud/iss limitation, not through the scope mechanism the advisory is about.
   The RECORDING.md sanity check ("the attack run's violated message constraint is the one the advisory is
   about") is not met: the violated message constraint is R1/R2, not R8.

The advisory's actual root cause (missing `client_id` on the affected token, present on the fixed token) is
visible in the recorded `presented_token` claims, but no shipped requirement flags a *missing* client_id
(R10b only checks client_id membership when present, and authorizedParties is not configured). Reported as
NOT-DETECTED so the paper does not credit a scope detection the tool did not make; the R6 discrimination is
documented above in case the author prefers to classify it DETECTED-CAVEAT under CRITERION-DECISION.

jar SHA-256: 1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d (shipped msc-logger-2.jar, HEAD 9ae472f5)
