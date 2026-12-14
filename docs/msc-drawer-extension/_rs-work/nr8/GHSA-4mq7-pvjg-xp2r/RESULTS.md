# GHSA-4mq7-pvjg-xp2r (CVE-2026-33496): Ory Oathkeeper authentication bypass by cache-key confusion

Verdict: **DETECTED** (reconstruction, marked `**`: the access token is a locally signed throwaway-key JWT).

Separating requirement: **R2 (iss) with R6**, as expected.

Jar: shipped `frontend/msc-logger-2/msc-logger-2.jar`, SHA-256
`1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d` (byte-identical to git HEAD). Model derived
from the shipped `reference-token-presentation.json` by `harness/make_model.py`; only deployment values set
(presentation `to`/`paths`/`servedStatus`, R1 and R2 values). No requirement added, removed or changed.

## Advisory and release pair

- Advisory (api.github.com/advisories/GHSA-4mq7-pvjg-xp2r): the `oauth2_introspection` authenticator cache
  "does not distinguish tokens that were validated with different introspection URLs". With caching on and two
  introspection servers accepting different tokens, a token used to prime the cache against server A is then
  accepted on a rule that introspects at server B. The fix adds the introspection server URL to the cache key.
- Fix commit `198a2bc82a99`. Confirmed from api.github.com/repos/ory/oathkeeper/compare:
  `oryd/oathkeeper:v0.40.9` is **225 commits behind** the fix (affected); `oryd/oathkeeper:v26.2.0` is
  **9 commits ahead** of it (fixed). Both official Docker Hub images.

## Deployment

Two `oauth2_introspection` rules on one Oathkeeper instance, caching enabled on both:
- ruleA (`/a`) introspects at server A; ruleB (`/b`) introspects at server B. Authorizer `allow`, mutator `noop`.
- Mock RFC 7662 servers: A accepts the attack token (`active:true`), B rejects it (`active:false`); B accepts
  the conforming token. Upstream is an echo returning 200.
- Access tokens are locally signed RS256 JWTs (throwaway key, never in the repo). The attack token carries
  `iss=http://issuer-a`; the conforming token carries `iss=http://issuer-b`. Both carry `aud=oathkeeper-rs`,
  valid `exp`/`nbf`, `alg=RS256`. Model: R1 values `[oathkeeper-rs]`, R2 values `[http://issuer-b]`.
- Only the presentation to ruleB goes through the MSC Logger proxy; the priming request to ruleA is direct.

attack cell: mint attack token -> prime ruleA (direct) -> present the same token to ruleB through the proxy.
conforming cell: present a server-B token to ruleB through the proxy (no priming).

## Attack reproduces at the HTTP level (the cache-key effect is visible)

- v0.40.9 (affected): prime ruleA -> 200; present to ruleB -> **200** (cache confusion serves it).
- v26.2.0 (fixed):    prime ruleA -> 200; present to ruleB -> **401** (ruleB introspects at B, which rejects).

The effect is therefore visible at the HTTP level; this is not the NOT-VERIFIABLE escape of the earlier NR6
reason. The discriminating token field (`iss`) is on the wire in the presented JWT.

## Counts from the raw checker-report.json (20 runs; counted by harness/count.py, see counts.txt)

| release | cell | R2 (iss) | R6 | other evaluable | HTTP |
|---|---|---|---|---|---|
| v0.40.9 (affected) | conforming | pass 5/5 | pass 5/5 | R1,R3,R4 pass 5/5 | 200 |
| v0.40.9 (affected) | attack     | **fail 5/5** | **fail 5/5** | R1,R3,R4 pass 5/5 | 200 |
| v26.2.0 (fixed)    | conforming | pass 5/5 | pass 5/5 | R1,R3,R4 pass 5/5 | 200 |
| v26.2.0 (fixed)    | attack     | fail 5/5 | **pass 5/5 (fail 0/5)** | R1,R3,R4 pass 5/5 | 401 |

R5/R7/R8/R9/R10/R10b are not evaluable 5/5 everywhere (no JWKS; empty allowedAlgorithms/requiredScopes/
acceptedKinds/authorizedParties) and do not confound.

## Decision under the criterion

- R2 (iss) is violated 5/5 in both attack cells: the cross-server token genuinely carries the wrong issuer for
  ruleB on both releases. R2 is the message constraint that identifies the attack token.
- R6 (not served if a requirement is violated) is the separating requirement: **fail 5/5 on the affected
  attack** (served despite the R2 violation) and **0/5 on the fixed attack** (denied). The conforming cells are
  clean on both releases (R2 holds, served, R6 passes).
- This matches the criterion: separating requirement violated 5/5 affected-attack, 0/5 fixed-attack, conforming
  clean. Unlike the Cloudreve/Gitea/UAA misses, the conforming runs here do not themselves violate R2/R6.
- The token is locally signed (throwaway key), so the run is a reconstruction: marked `**`.

Verdict: **DETECTED** `**`.

Leftovers: none. The two Oathkeeper containers, the mock servers and the two pulled images were removed.
