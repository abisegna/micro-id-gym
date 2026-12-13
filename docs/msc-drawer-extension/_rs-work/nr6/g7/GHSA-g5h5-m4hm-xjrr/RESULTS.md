# GHSA-g5h5-m4hm-xjrr (CVE-2026-55669) - ZITADEL external JWT IdP does not verify aud

- Product: github.com/zitadel/zitadel, official image `ghcr.io/zitadel/zitadel` + `postgres:16-alpine`.
- Release pair: affected **v4.15.1**, fixed **v4.15.2** (advisory fixed `1.80.0-v2.20.0.20260615132747-d184e976fc79`,
  which is release v4.15.2 of the v2 line; v4.15.1 is the last affected tag before it).
- Requirement: shipped presented-token model, R1 (`presented_token.aud`), discriminator R6 (`notServedIfViolated`).

## Attack (reproduces the advisory's own condition; no reconstruction)
ZITADEL is configured with an external JWT IdP (jwtEndpoint/keysEndpoint on a local PyJWT server, headerName
`x-ext-jwt`, configured `audience`). The login flow is driven normally (OIDC authorize -> /ui/login/login/externalidp
-> the external-IdP handshake returns the signed JWT in the `x-ext-jwt` header to `/ui/login/login/jwt/authorize`
with the real authRequestID/userAgentID and the zitadel.useragent cookie). The presented JWT is validly signed by the
trusted issuer but carries `aud = http://other-service` (not the configured audience). Conforming runs present a valid
token (aud = the configured RP).

The JWT-IdP broker signals acceptance of the external token by a **302 redirect to `/ui/login/login/jwt/callback`**
(login proceeds); it signals rejection by answering **200** (the login page is re-rendered in place). Evidence that
302 = acceptance: on the fixed release the 302 is emitted ONLY for a fully valid token; a token with any validation
defect (wrong aud here) yields 200. Therefore the presentation block is configured `to = IdP` (the broker endpoint's
actor label, per tool/RECORDING.md) and `servedStatus = "302"`. This is deployment configuration of the shipped
model; no constraint logic was changed. **Caveat (DETECTED-CAVEAT): servedStatus was set to the redirect that signals
this broker's acceptance instead of the default 2xx.**

- Affected v4.15.1: bad-aud JWT accepted -> 302 (served despite R1 violation).
- Fixed v4.15.2: bad-aud JWT rejected -> 200 (not served).

## Counts (counted from the raw checker-report.json; shipped jar)
| cell | n | R1 fail | R6 fail | conforms |
|---|---|---|---|---|
| v4.15.1 attack | 5 | 5 | 5 | 0 |
| v4.15.1 conforming | 5 | 0 | 0 | 5 |
| v4.15.2 attack | 5 | 5 | 0 | 0 |
| v4.15.2 conforming | 5 | 0 | 0 | 5 |

R6 (the party obligation: do not serve after an R1 violation) is violated 5/5 on the affected attack and 0/5 on the
fixed attack; conforming runs are clean on both releases. R1 (the token-property precondition) fails on the attack of
both releases, as expected for the presented-token pattern.

## Verdict: DETECTED (DETECTED-CAVEAT, counts as DETECTED per CRITERION-DECISION.md)

- jar SHA-256: 1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d (git HEAD frontend/msc-logger-2/msc-logger-2.jar)
- model: shipped reference-token-presentation.json with deployment values (see model.json: to=IdP, servedStatus=302, R1.values=[zitadel-rp], R2.values=[http://extidp.test]).
- Runs reused: all 20 events.jsonl were recorded by the prior nr6g7 agent with the byte-identical shipped jar
  (verified SHA-256). I re-ran the Checker on every events.jsonl with the HEAD-pinned shipped jar to produce the
  committed checker-report.json. No flow was re-driven for this advisory.
