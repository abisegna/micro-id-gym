# GHSA-wxg7-w2v3-w38g (CVE-2026-56664) - ZITADEL external JWT IdP accepts a token without iat

- Product: github.com/zitadel/zitadel, official image `ghcr.io/zitadel/zitadel` + `postgres:16-alpine`.
- Release pair: affected **v4.15.1**, fixed **v4.15.2** (advisory fixed `1.80.0-v2.20.0.20260615122908-fad02c6d9f45`
  = v4.15.2).
- Intended requirement (NOT-RUN-PLAN, class C6): R3b, "age of the presented token from `iat` against a deployment
  maximum". **R3b is NOT in the shipped model.**

## Attack and why it is not detected
Same deployment and driver as GHSA-g5h5/v77h. The presented JWT is validly signed, correct aud, has `exp`, but
**omits `iat`**. Conforming runs include iat.

The vulnerability does reproduce at the HTTP level: affected v4.15.1 accepts the no-iat JWT (302, login proceeds),
fixed v4.15.2 rejects it (200). But the shipped presented-token model has **no requirement that fails on a missing
iat**: R3 checks only that `exp` is present and not passed and `nbf` not in the future, and `exp` is present here, so
R3 passes. No other constraint (R1, R2, R4, R5, R7-R10b) concerns iat/age. Consequently no requirement is violated in
any run.

## Counts (counted from the raw checker-report.json; shipped jar)
| cell | n | any constraint fail | R6 fail | conforms |
|---|---|---|---|---|
| v4.15.1 attack | 5 | 0 | 0 | 5 |
| v4.15.1 conforming | 5 | 0 | 0 | 5 |
| v4.15.2 attack | 5 | 0 | 0 | 5 |
| v4.15.2 conforming | 5 | 0 | 0 | 5 |

0/20 runs flagged. The tool does not detect the advisory because the shipped model lacks the iat/age requirement
(R3b, a declared class-C6 model extension, not shipped in this jar).

## Verdict: NOT-DETECTED (a genuine miss; the vulnerability reproduces in HTTP but the shipped model has no requirement for the token's iat/age)

- jar SHA-256: 1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d
- model: see model.json (to=IdP, servedStatus=302); events recorded by the prior nr6g7 agent with the byte-identical
  shipped jar; re-checked by me with the HEAD-pinned shipped jar.
