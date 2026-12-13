# GHSA-9r5x-wg6m-x2rc (CVE-2026-28699) — Gitea OAuth2 token scope bypass via HTTP Basic

Group C4 (NOT-RUN-PLAN #78). Family: presentation of a token to the party that consumes it
(reference-token-presentation.json, requirements R1-R10b / R6). Gitea is the OAuth2 authorization server
and the protected resource on one host, so the Logger names the host actor "AS" and the presentation model
restricts to the resource paths.

## Releases (official Docker Hub images, docker.io/gitea/gitea)
- affected  1.26.1  (advisory: `<= 1.26.1`)   index sha256:d8667667…  (arm64 sha256:18e53d1d…)
- fixed     1.26.2  (advisory: first patched 1.26.2)  index sha256:7d13848a…  (arm64 sha256:7bae7911…)

## Attack (reproduces the advisory condition — see note)
An OAuth2 application is granted scope `read:user` only; its access token is presented to a write API route
as the HTTP Basic password `base64(<token>:x-oauth-basic)`:
- affected 1.26.1: `PATCH /api/v1/user/settings` → **HTTP 200** (scope not enforced; bypass) — 5/5 runs
- fixed    1.26.2: `PATCH /api/v1/user/settings` → **HTTP 403** (scope enforced) — 5/5 runs

The advisory's wire condition (200 on affected vs 403 on fixed for the same `read:user` token sent as Basic)
is reproduced exactly. Conforming runs present the same token to the in-scope route `GET /api/v1/user`,
once as `Authorization: Bearer` and once as HTTP Basic, both served 200 on both releases.

## What MSC Drawer sees (counts from the raw checker-report.json, 5 runs/cell)
| cell | affected 1.26.1 | fixed 1.26.2 |
|---|---|---|
| attack  | **no violation**; R1-R10b and R6 all `not evaluable` 5/5 | no violation; R1-R10b and R6 all `not evaluable` 5/5 |
| conforming | R1 fail 5/5, R2 fail 5/5, R6 fail 5/5 | R1 fail 5/5, R2 fail 5/5, R6 fail 5/5 |

## Verdict: NOT-DETECTED (miss)
The bypass is not visible to the shipped Logger/model. In the attack the token travels in the HTTP Basic
**password** (`base64(token:x-oauth-basic)`); the Logger takes the whole `Authorization` value as the presented
token, which is then base64 of `token:x-oauth-basic` — an **opaque** blob (`presented_token.format=opaque`),
not a readable JWT. Every token requirement (R1-R10b) and the party requirement R6 are therefore
`not evaluable` in the attack cell, so no requirement is violated 5/5 on the affected release. The only
discriminator the advisory leaves on the wire is the HTTP status (200 vs 403), which the token-presentation
model reads only through R6, and R6 needs a violated token requirement to fire — none is evaluable here.

Separately (model limit, reported per CRITERION-DECISION): the conforming runs violate R1/R2/R6 on BOTH
releases because the Gitea OAuth2 access token presented as Bearer carries no `aud` and no `iss` claim
(claims: exp, gnt, iat, tt). This is unrelated to the advisory.

jar SHA-256: 1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d (shipped msc-logger-2.jar, HEAD 9ae472f5)
