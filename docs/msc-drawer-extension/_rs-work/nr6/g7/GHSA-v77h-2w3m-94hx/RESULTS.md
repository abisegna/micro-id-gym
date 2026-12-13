# GHSA-v77h-2w3m-94hx (CVE-2026-56665) - ZITADEL external JWT IdP accepts a token without exp

- Product: github.com/zitadel/zitadel, official image `ghcr.io/zitadel/zitadel` + `postgres:16-alpine`.
- Release pair: affected **v4.15.1**, fixed **v4.15.2** (advisory affected `4.0.0-rc.1..<4.15.2` and `0..<3.4.12`;
  fixed 4.15.2 / 3.4.12). The 4.x pair v4.15.1 / v4.15.2 is used.
- Requirement: shipped presented-token model, R3 (`presented_token.time`), discriminator R6.

## Attack (reproduces the advisory's own condition; no reconstruction)
Same ZITADEL external JWT IdP deployment and driver as GHSA-g5h5. The presented JWT is validly signed by the trusted
issuer, has the correct aud, but **omits `exp`** (no expiry). Conforming runs present a valid token with exp.
Shipped R3 reports a token with no exp as a time violation (confirmed on the recorded events: R3 = fail on every
no-exp attack run, pass on every conforming run).

Acceptance signal and presentation-block configuration are identical to GHSA-g5h5 (to=IdP, servedStatus="302";
DETECTED-CAVEAT on servedStatus). Affected v4.15.1 accepts the no-exp JWT (302 served); fixed v4.15.2 rejects it (200).

## Counts (counted from the raw checker-report.json; shipped jar)
| cell | n | R3 fail | R6 fail | conforms |
|---|---|---|---|---|
| v4.15.1 attack | 5 | 5 | 5 | 0 |
| v4.15.1 conforming | 5 | 0 | 0 | 5 |
| v4.15.2 attack | 5 | 5 | 0 | 0 |
| v4.15.2 conforming | 5 | 0 | 0 | 5 |

R6 violated 5/5 on the affected attack, 0/5 on the fixed attack; conforming clean on both.

## Verdict: DETECTED (DETECTED-CAVEAT, counts as DETECTED per CRITERION-DECISION.md)

- jar SHA-256: 1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d
- model: see model.json (to=IdP, servedStatus=302, R1.values=[zitadel-rp]).
- Runs reused: all 20 events.jsonl recorded by the prior nr6g7 agent with the byte-identical shipped jar (verified
  SHA-256); I re-ran the Checker with the HEAD-pinned shipped jar for the committed reports. No flow re-driven.
