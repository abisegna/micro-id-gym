# GHSA-wxg7-w2v3-w38g (CVE-2026-56664) - ZITADEL JWT IdP accepts a token without `iat`, bypassing the freshness check

Re-run of the ZITADEL `iat` advisory with the token presented **to the Client's protected endpoint**, so that R11
(`presented_token.iat`, the requirement the advisory is about) is evaluable. The earlier runs (`../nr6/g7`) recorded
the presentation only at the ZITADEL login (`to = IdP`), where the Checker reports "no token presentation to Client
was observed", leaving R11 not evaluable (see `../REG-R11.md`).

- Product: `github.com/zitadel/zitadel`, official image `ghcr.io/zitadel/zitadel` + `postgres:16-alpine`.
- Release pair: affected **v4.15.1**, fixed **v4.15.2**. The advisory fix is commit `fad02c6d` (ZITADEL now rejects a
  token that lacks `iat`); v4.15.2 is the first release carrying it. The release difference is taken from the
  advisory's own fix, not invented.
- Requirement under test: **R11** (`presented_token.iat`, `missing: fail`, presence only). Separating requirement:
  **R6** (`notServedIfViolated`, the party must not serve the resource after a presentation that violates R1-R11).

## Option run: (a)

Option (a): the real ZITADEL releases v4.15.1 and v4.15.2, each driven to a protected endpoint presenting the
external JWT. Option (b) (a stand-in resource server) was not needed: both releases are driven to the advisory's own
code path and the fix is reproduced from the real images.

## Deployment

Each release runs as its own container pair (ZITADEL + Postgres), configured with an external JWT IdP (issuer
`http://extidp.test`, `keysEndpoint` = a local JWKS server holding one RSA key, `headerName` carrying the JWT,
`audience = zitadel-rp`) and a user linked to the external subject - the same external-JWT-IdP deployment style as the
sibling cases `../nr6/g7/GHSA-g5h5-m4hm-xjrr` and `GHSA-v77h-2w3m-94hx`.

A small gateway stands for the **Client's protected endpoint** (`GET /protected`). It performs no token validation of
its own: it hands the bearer token it receives, unchanged, to the ZITADEL external-JWT login
(`/ui/login/login/jwt/authorize`), i.e. to the code path of the advisory. ZITADEL's acceptance of the external token
is the 302 redirect to `/ui/login/login/jwt/callback` (login proceeds); its rejection is a 200 that re-renders the
login page - the acceptance signal established for this JWT-IdP broker in the nr6/g7 runs. The gateway serves the
protected resource (HTTP 200) when ZITADEL accepts the token and denies it (HTTP 401, `WWW-Authenticate:
Bearer error="invalid_token"`) when ZITADEL rejects it. Because the served/denied decision is now the Client's own
HTTP response, the model keeps the default `servedStatus = 2\d\d` (no caveat on the served status, unlike the sibling
`to = IdP` cases).

## Attack and conforming token

- Attack (`noiat`): a JWT signed by the trusted external issuer, correct `aud = zitadel-rp`, present and unexpired
  `exp`, RS256, valid signature - but **no `iat` claim**. This is the advisory's own condition (a stale token lacking
  `iat`), not a forgery: the signature verifies under the configured JWKS of the trusted issuer, so R5 is `valid`.
- Conforming: the same token with `iat` present.

The token is presented to the gateway through the Logger proxy; the Logger records the claims and an HMAC tag, never
the token (checked: no `eyJhbGci` string in any `events.jsonl`).

## Logger and model

- Logger: the shipped jar `frontend/msc-logger-2/msc-logger-2.jar` (SHA-256 begins `378e8b27`), used unchanged for
  both the proxy and the Checker. Not rebuilt.
- Model: `frontend/msc-logger-2/config/reference-token-presentation.json`, used as shipped. Only deployment values
  were set: `presentation.to = Client`, R1 (`aud`) = `zitadel-rp`, R2 (`iss`) = `http://extidp.test`.
  `acceptedKinds`, `allowedAlgorithms`, `authorizedParties`, `requiredScopes` left empty (so R7-R10b are not
  evaluable, as in the sibling cases). No requirement, including R11 and R6, was changed.

## Runs and counts

5 attack + 5 conforming per release. Counted from each raw `checker-report.json`.

Per-cell per-requirement fail counts (only requirements that fail anywhere are listed; R1-R5 pass and R7-R10b are not
evaluable in every run):

| cell | n | R11 (under test) | R6 (separating) |
|---|---|---|---|
| affected v4.15.1 - attack      | 5 | 5/5 fail | 5/5 fail |
| affected v4.15.1 - conforming  | 5 | 0/5      | 0/5      |
| fixed v4.15.2 - attack         | 5 | 5/5 fail | 0/5      |
| fixed v4.15.2 - conforming     | 5 | 0/5      | 0/5      |

- Affected attack: the no-`iat` token is served (HTTP 200) despite the R11 violation -> R6 fails 5/5.
- Fixed attack: the no-`iat` token is rejected (HTTP 401) -> nothing served, R6 passes 5/5 (R11 still fails, as the
  token still lacks `iat`: it is the token-property precondition, like R1 in the `aud` sibling case).
- Conforming runs clean on both releases (R11 passes, R6 passes).

R6 - the party obligation not to serve after a violation - is violated 5/5 on the affected attack and 0/5 on the
fixed attack, with conforming runs clean on both: the detection criterion is met.

## Verdict: DETECTED

R11 (`presented_token.iat`) and R6 together detect the advisory once the presentation is recorded to the Client. The
token is signed by the trusted external issuer (R5 `valid`), the advisory's genuine stale-token condition, following
the no-reconstruction reading of the sibling `GHSA-g5h5`/`GHSA-v77h` cases in the same deployment; if the paper's
convention counts any locally minted token as a reconstructed attack, mark `**`.

- jar SHA-256 begins `378e8b27` (shipped `frontend/msc-logger-2/msc-logger-2.jar`), unchanged.
- model: shipped `reference-token-presentation.json` with deployment values only (`to = Client`, servedStatus default
  2xx, R1 = `zitadel-rp`, R2 = `http://extidp.test`); see `model.json`.
- runs recorded and checked by me on fresh v4.15.1 and v4.15.2 containers; all containers/networks/helpers started for
  this run were stopped and removed afterwards.
