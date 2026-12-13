# GHSA-vrh8-c9cm-wh8v (CVE-2026-56668) - ZITADEL token exchange: missing audience-ownership check

- Product: github.com/zitadel/zitadel, official image `ghcr.io/zitadel/zitadel` + `postgres:16-alpine`.
- Release pair: affected **v4.15.2**, fixed **v4.15.3** (advisory `0..<4.15.3`, fixed 4.15.3).
- Requirement (per decision R1, bc/B1c-zitadel/CASE.md): shipped presented-token model R1 (`presented_token.aud`),
  discriminator R6. The advisory fix is "strict audience ownership verification"; R1 maps directly to it. (R10b
  azp/client_id is the secondary reading and weaker here: RFC 8693 states no MUST for the client binding.)

## Attack (reproduces the advisory's own condition; no reconstruction)
Token-exchange instance feature enabled; one OIDC web app `clientB` (basic auth, token-exchange grant) in project P2,
two machine users machA/machB, and a second project P1. The attack: mint a subject_token via client_credentials for
machA audienced to project P1, then call the token endpoint with `grant_type=token-exchange`, authenticated as
clientB, presenting machA's P1-audienced token (subject_token param). Conforming: subject_token audienced to P2 (the
project clientB owns). R1.values = [the project id clientB owns] (per deployment; v4.15.2 instance P2, v4.15.3
instance P2).

- Affected v4.15.2: exchange with the foreign-audience subject_token is **ISSUED (HTTP 200)** -> served despite R1.
- Fixed v4.15.3: same exchange **rejected (HTTP 400, invalid_request "subject_token invalid")** -> not served.

The token endpoint is the consuming party; `presentation.to = AS`, servedStatus = shipped default `2\d\d` (the
exchange success is a 200 JSON token response). No servedStatus caveat here.

## Counts (counted from the raw checker-report.json; shipped jar)
| cell | n | R1 fail | R6 fail | conforms |
|---|---|---|---|---|
| v4.15.2 attack | 5 | 5 | 5 | 0 |
| v4.15.2 conforming | 5 | 0 | 0 | 5 |
| v4.15.3 attack | 5 | 5 | 0 | 0 |
| v4.15.3 conforming | 5 | 0 | 0 | 5 |

R6 violated 5/5 on the affected attack, 0/5 on the fixed attack; conforming clean on both.

## Verdict: DETECTED

- jar SHA-256: 1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d
- model: see model.json (to=AS, servedStatus=2\d\d; R1.values = the clientB project id; shown value is the v4.15.3
  instance's; the v4.15.2 cells were checked with R1.values = that instance's own clientB project id).
- Runs re-driven by me: the prior nr6g7 agent left the v4.15.2 affected events contaminated (presentations from two
  different instance setups in one file) and the v4.15.3 fixed runs had no events.jsonl. I deployed v4.15.2 (fresh
  Postgres + token-exchange feature + setup) and re-drove all 10 affected runs; I re-started the prior stopped
  v4.15.3 container (DB state intact) and re-drove all 10 fixed runs. All 20 checker-report.json were produced with
  the HEAD-pinned shipped jar. This case was marked "NOT RUN (deployment deferred)" by decision R1; it is now run.
