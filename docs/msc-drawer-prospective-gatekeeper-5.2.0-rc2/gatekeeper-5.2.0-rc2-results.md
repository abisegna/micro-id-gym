# Gatekeeper 5.2.0-rc2 compared with 5.1.0 (issue #793)

20 runs on Keycloak 26.4.0 (4 scenarios x 5), image `quay.io/gogatekeeper/gatekeeper:5.2.0-rc2@sha256:83794d21b7c8a53ac15b4475cb9f3f007980442873ca31201e423fdc7c02c67b`,
frozen MSC Checker (`fcaa97d`, jar SHA-256 `b188ecdf…`), same reference model, harness and Gatekeeper settings as the 5.1.0
runs of `../msc-drawer-prospective` (set-up and predictions in `README.md`, committed and pushed in `a23b2df` before the
runs). Raw table of the harness: `evaluation/prospective-results.md`; per run: `evaluation/prospective-report.json`; full
reports: `evaluation/prospective-checker-gatekeeper.json`. In every cell the five runs gave the same IdP events, the same
response to the callback and the same set of codes reported by MSC Checker.

## Summary

| Scenario | Token request after the callback? 5.1.0 | 5.2.0-rc2 | IdP log, 5.1.0 (each run) | IdP log, 5.2.0-rc2 (each run) | Token requests captured by MSC Logger, 5.1.0 / rc2 (per run) | Callback response 5.1.0 / rc2 | C7 reported? 5.1.0 / rc2 |
|---|---|---|---|---|---|---|---|
| conforming | yes (valid `state`) | yes (valid `state`) | `CODE_TO_TOKEN` | `CODE_TO_TOKEN` | 1 / 1 | 303 -> / / 303 -> / | no / no |
| forged `state` | **yes** | **no** | `CODE_TO_TOKEN_ERROR`, `CODE_TO_TOKEN_ERROR` | none | 2 / 0 | 403 / 403 | **yes / no** |
| removed `state` | **yes** | **no** | `CODE_TO_TOKEN_ERROR`, `CODE_TO_TOKEN_ERROR` | none | 2 / 0 | 403 / 403 | **yes / no** |
| removed `code` | no | no | none | none | 0 / 0 | 400 / 400 | no / no |

- With 5.2.0-rc2, Gatekeeper **does not send a token request after a forged or a missing `state`** (10 of 10 runs): the
  Keycloak event log has no `CODE_TO_TOKEN` or `CODE_TO_TOKEN_ERROR` event for `msc-gatekeeper` in any of these runs
  (5.1.0: two `CODE_TO_TOKEN_ERROR` events in each of its 10 runs), and MSC Logger captured no token request (5.1.0: two
  per run). The log of Gatekeeper shows `state parameter mismatch` (`handlers/handlers.go:247`) and, unlike 5.1.0, no
  following `unable to exchange code for access token` (`session/token.go:420`). The browser still gets 403.
- **C7 is not reported** in any of the 20 runs of 5.2.0-rc2 (5.1.0: reported in the 10 runs with a forged or missing
  `state`). For the forged and missing `state`, MSC Checker reports C3, `missing:T4` and `missing:T5` in place of C6, C7,
  the fields of the token request, `malformed:T4` and the duplicate token request.
- Conforming login and removed `code`: same behaviour and same report as 5.1.0.

## Predictions (README) against the outcome

| Prediction | Outcome |
|---|---|
| R1: conforming logins complete; report `field:T1.nonce, unexpected:anomalous` as with 5.1.0 | held, 5/5 |
| R2: no token request (no code-to-token event in the IdP log) after a forged or removed `state`; callback 403 | held, 10/10 |
| R3: C7 never reported; forged `state`: `constraint:C3, field:T1.nonce, missing:T4, missing:T5, unexpected:Error, unexpected:anomalous`, removed `state`: the same plus `field:T3.state` | held, 20/20 (C7) and 10/10 (reports) |
| R4: removed `code` as with 5.1.0 | held, 5/5 |
| H1 of `../msc-drawer-prospective` (no deviation in a conforming login) | 0/5, as with 5.1.0: `field:T1.nonce` (no `nonce`, a deviation from the profile) and `unexpected:anomalous` (the known false alarm on the protected page `/` that starts the login, not in the Endpoint List) |
| H2 as worded there (C7 iff successful exchange after forged/removed `state`) | 20/20 (5.1.0: 10/20 for Gatekeeper) |
| C7 iff any code-to-token event after forged/removed `state` (wording on the request) | 20/20 |
| H3 (T4 missing iff no code-to-token event) | 20/20 |

Limits: one IdP, one configuration, a release candidate; these runs show that the code is not sent after a mismatching or
missing `state` in these scenarios, not that the fix is complete.

## Full report of MSC Checker per cell

### conforming

- 5.1.0: 5 runs, 1 distinct report(s): `field:T1.nonce, unexpected:anomalous`
- 5.2.0-rc2: 5 runs, 1 distinct report(s): `field:T1.nonce, unexpected:anomalous`

Full report of MSC Checker for 5.2.0-rc2, `runs/gatekeeper-conforming-1/events.jsonl` (the other four runs report the same codes):

| Constraint | Status | Detail |
|---|---|---|
| C1 | pass | T1.redirect_uri in [http://localhost:3003/oauth/callback] |
| C2 | pass | T2.state = T1.state |
| C3 | pass | T3.state = T1.state |
| C4 | pass | T3.code = T2.code |
| C5 | pass | T4.code = T3.code |
| C6 | pass | T4.redirect_uri = T1.redirect_uri |
| C7 | pass | C3 holds |

| Code | Check | Message |
|---|---|---|
| `unexpected:anomalous` | unauthorized | event 4 (Unclassified, Client -> User-Agent) failed relevance filtering: [endpoint not in the Endpoint List: localhost:3003/] |
| `field:T1.nonce` | fields | T1 lacks the required field nonce |

### state-forged

- 5.1.0: 5 runs, 1 distinct report(s): `constraint:C3, constraint:C6, constraint:C7, field:T1.nonce, field:T4.Authorization, field:T4.redirect_uri, malformed:T4, missing:T5, unexpected:Error, unexpected:anomalous, unexpected:duplicate:TokenRequest`
- 5.2.0-rc2: 5 runs, 1 distinct report(s): `constraint:C3, field:T1.nonce, missing:T4, missing:T5, unexpected:Error, unexpected:anomalous`

Full report of MSC Checker for 5.2.0-rc2, `runs/gatekeeper-state-forged-1/events.jsonl` (the other four runs report the same codes):

| Constraint | Status | Detail |
|---|---|---|
| C1 | pass | T1.redirect_uri in [http://localhost:3003/oauth/callback] |
| C2 | pass | T2.state = T1.state |
| C3 | fail | expected T3.state = T1.state; observed T3.state = 'attacker-chosen-state', T1.state = '08400089-9f89-4bad-a440-75d277095a98' |
| C4 | pass | T3.code = T2.code |
| C5 | not evaluable | a transition was not observed |
| C6 | not evaluable | a transition was not observed |
| C7 | pass | no T4 observed |

| Code | Check | Message |
|---|---|---|
| `unexpected:anomalous` | unauthorized | event 2 (Unclassified, Client -> User-Agent) failed relevance filtering: [endpoint not in the Endpoint List: localhost:3003/] |
| `unexpected:Error` | unauthorized | event 10 (Error, Client -> User-Agent) is not in the reference model |
| `missing:T4` | completeness | T4 (TokenRequest) was not observed |
| `missing:T5` | completeness | T5 (TokenResponse) was not observed |
| `field:T1.nonce` | fields | T1 lacks the required field nonce |
| `constraint:C3` | constraints | C3 violated: expected T3.state = T1.state; observed T3.state = 'attacker-chosen-state', T1.state = '08400089-9f89-4bad-a440-75d277095a98' |

### state-removed

- 5.1.0: 5 runs, 1 distinct report(s): `constraint:C3, constraint:C6, constraint:C7, field:T1.nonce, field:T3.state, field:T4.Authorization, field:T4.redirect_uri, malformed:T4, missing:T5, unexpected:Error, unexpected:anomalous, unexpected:duplicate:TokenRequest`
- 5.2.0-rc2: 5 runs, 1 distinct report(s): `constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5, unexpected:Error, unexpected:anomalous`

Full report of MSC Checker for 5.2.0-rc2, `runs/gatekeeper-state-removed-1/events.jsonl` (the other four runs report the same codes):

| Constraint | Status | Detail |
|---|---|---|
| C1 | pass | T1.redirect_uri in [http://localhost:3003/oauth/callback] |
| C2 | pass | T2.state = T1.state |
| C3 | fail | expected T3.state = T1.state; observed T3.state missing, T1.state = 'de4d857d-61aa-4a4e-a469-e5515ef3eb12' |
| C4 | pass | T3.code = T2.code |
| C5 | not evaluable | a transition was not observed |
| C6 | not evaluable | a transition was not observed |
| C7 | pass | no T4 observed |

| Code | Check | Message |
|---|---|---|
| `unexpected:anomalous` | unauthorized | event 2 (Unclassified, Client -> User-Agent) failed relevance filtering: [endpoint not in the Endpoint List: localhost:3003/] |
| `unexpected:Error` | unauthorized | event 10 (Error, Client -> User-Agent) is not in the reference model |
| `missing:T4` | completeness | T4 (TokenRequest) was not observed |
| `missing:T5` | completeness | T5 (TokenResponse) was not observed |
| `field:T1.nonce` | fields | T1 lacks the required field nonce |
| `field:T3.state` | fields | T3 lacks the required field state |
| `constraint:C3` | constraints | C3 violated: expected T3.state = T1.state; observed T3.state missing, T1.state = 'de4d857d-61aa-4a4e-a469-e5515ef3eb12' |

### code-removed

- 5.1.0: 5 runs, 1 distinct report(s): `constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error, unexpected:anomalous`
- 5.2.0-rc2: 5 runs, 1 distinct report(s): `constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error, unexpected:anomalous`

Full report of MSC Checker for 5.2.0-rc2, `runs/gatekeeper-code-removed-1/events.jsonl` (the other four runs report the same codes):

| Constraint | Status | Detail |
|---|---|---|
| C1 | pass | T1.redirect_uri in [http://localhost:3003/oauth/callback] |
| C2 | pass | T2.state = T1.state |
| C3 | pass | T3.state = T1.state |
| C4 | fail | expected T3.code = T2.code; observed T3.code missing, T2.code = 'redacted:c58cfefdee4338ca' |
| C5 | not evaluable | a transition was not observed |
| C6 | not evaluable | a transition was not observed |
| C7 | pass | C3 holds |

| Code | Check | Message |
|---|---|---|
| `unexpected:anomalous` | unauthorized | event 2 (Unclassified, Client -> User-Agent) failed relevance filtering: [endpoint not in the Endpoint List: localhost:3003/] |
| `malformed:T3` | fields | event 9 (Callback, User-Agent -> Client) matches T3 but failed relevance filtering: [missing parameter code] |
| `unexpected:Error` | unauthorized | event 10 (Error, Client -> User-Agent) is not in the reference model |
| `missing:T4` | completeness | T4 (TokenRequest) was not observed |
| `missing:T5` | completeness | T5 (TokenResponse) was not observed |
| `field:T1.nonce` | fields | T1 lacks the required field nonce |
| `field:T3.code` | fields | T3 lacks the required field code |
| `constraint:C4` | constraints | C4 violated: expected T3.code = T2.code; observed T3.code missing, T2.code = 'redacted:c58cfefdee4338ca' |

