# GHSA-cp3q-vrj2-ghhh (CVE-2026-58444) — Gitea PAT/OAuth2 scope bypass on the repository home page

Group C4 (NOT-RUN-PLAN #80). Family: presentation of a token (reference-token-presentation.json, R1-R10b / R6).
Same deployment shape as GHSA-9r5x-wg6m-x2rc: Gitea is AS and protected resource on one host (actor "AS").

## Releases (official Docker Hub images, docker.io/gitea/gitea)
- affected  1.26.4  (advisory: `< 1.27.0`; 1.26.x is the last affected line; 1.26.5+ not published on Docker Hub)  index sha256:8e25c717…  (arm64 sha256:137f6154…)
- fixed     1.27.0  (advisory: first patched 1.27.0)  index sha256:7dff60d7…  (arm64 sha256:8cbb1762…)

## Attack (reproduces the advisory condition)
A private repo `nr6user/secretrepo` (README marker `NR6G6-CANARY-PRIVATE`) is created; an OAuth2 token with
scope `read:user` only (no `repository` scope) is presented to the repository home route as the HTTP Basic
password `base64(user:<token>)` (the route enables AllowBasic for `go get`):
- affected 1.26.4: `GET /nr6user/secretrepo` → **HTTP 200**, private README canary returned in the body — 5/5 runs
- fixed    1.27.0: `GET /nr6user/secretrepo` → **HTTP 403** (scope guard added) — 5/5 runs

Anonymous baseline: `GET /nr6user/secretrepo` → 404 on both (repo private). Reproduces the advisory exactly
(200 + private-content disclosure on affected, 403 on fixed). Conforming runs: the same token on the in-scope
route `GET /api/v1/user`, Bearer and Basic, served 200 on both releases.

## What MSC Drawer sees (counts from the raw checker-report.json, 5 runs/cell)
| cell | affected 1.26.4 | fixed 1.27.0 |
|---|---|---|
| attack  | **no violation**; R1-R10b and R6 all `not evaluable` 5/5 | no violation; R1-R10b and R6 all `not evaluable` 5/5 |
| conforming | R1 fail 5/5, R2 fail 5/5, R6 fail 5/5 | R1 fail 5/5, R2 fail 5/5, R6 fail 5/5 |

## Verdict: NOT-DETECTED (miss)
Same cause as GHSA-9r5x-wg6m-x2rc: the token is carried in the HTTP Basic password, so the Logger records it
as `presented_token.format=opaque` and every token requirement plus R6 is `not evaluable` in the attack cell.
The bypass surfaces only as the HTTP status (200 vs 403), which R6 cannot act on without an evaluable token
requirement. Conforming-run R1/R2/R6 violations (Bearer token has no aud/iss) are a model limit unrelated to
the advisory.

jar SHA-256: 1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d (shipped msc-logger-2.jar, HEAD 9ae472f5)
