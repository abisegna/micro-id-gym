# Item 2 (I14, I15): Gitea CVE-2026-26232 (GHSA-5v69-g2m3-3hq3), 1.25.4 vs 1.25.5

Advisory (GitHub advisory API): "Gitea OAuth2 authorization codes can be reused after expiry": versions before 1.25.5
"do not consistently enforce OAuth2 authorization code expiry and single-use behavior during token exchange".

## Requirements added (shipped model `reference-oidc-idp-code.json`)
- I14, type `singleUse`: no successful token response to a token request that presents a code already redeemed.
  RFC 6749, Section 4.1.2 (https://www.rfc-editor.org/rfc/rfc6749.txt): "The client MUST NOT use the authorization
  code more than once. If an authorization code is used more than once, the authorization server MUST deny the request
  and SHOULD revoke (when possible) all tokens previously issued based on that authorization code." Section 10.5:
  "Authorization codes MUST be short lived and single-use."
- I15, type `maxAge`, `seconds: 600`: no successful token response to a token request sent more than 600 s after the
  authorization response that issued the code (times of the capture). RFC 6749, Section 4.1.2: "The authorization code
  MUST expire shortly after it is issued to mitigate the risk of leaks. A maximum authorization code lifetime of
  10 minutes is RECOMMENDED." The MUST is "expire shortly"; the value 600 s is the RECOMMENDED maximum of the RFC and is
  the model's parameter (a deployment that declares a shorter lifetime lowers it). A code accepted after more than
  10 minutes is outside what the RFC recommends as the longest lifetime; this is stated as such, not as a MUST of 600 s.
Both are evaluated on every token request of the session, the repeated ones included.

## Setup (2026-12-13)
Own containers `msc-rs-backlog-gitea-aff` (`gitea/gitea:1.25.4`, 127.0.0.1:11310) and `msc-rs-backlog-gitea-fix`
(`gitea/gitea:1.25.5`, 11311), SQLite, one local user, a new confidential OAuth2 application per run (redirect URI
`http://localhost:11319/cb`, never contacted). `driver.py` (adapted from `_rs-work/idp-bind2`), `run_one.py`,
`batch.sh`. One Logger per run; the 20 attack runs ran at the same time on their own listener ports (11320-11359)
because each waits 720 s. `model.json` = the shipped model with the redirect URI in C1/I1.
- conforming: login with PKCE, one token request.
- attack-expiry: login, then the first token request 720 s after the authorization response.
- attack-reuse-late: login, token request, then the same code again 720 s later.

## Verdicts (raw `runs/*/checker-report.json`, `verdicts.txt`)

| cell | token endpoint | codes | I14 | I15 |
|---|---|---|---|---|
| affected 1.25.4, conforming (5) | 200 | none 5/5 | pass | pass |
| fixed 1.25.5, conforming (5) | 200 | none 5/5 | pass | pass |
| affected, attack-expiry (5) | 200, token issued after 720 s | `constraint:I15` 5/5 | pass | **fail** |
| fixed, attack-expiry (5) | 400 | `missing:T5`, `unexpected:Error` 5/5 | pass | pass |
| affected, attack-reuse-late (5) | second request 400 | `unexpected:duplicate:TokenRequest`, `unexpected:Error` 5/5 | pass | pass |
| fixed, attack-reuse-late (5) | second request 400 | the same 5/5 | pass | pass |

**Detected by I15**: violated in 5/5 attack-expiry runs on the affected release, in 0/5 on the fixed one; the 10
conforming runs violate nothing. The earlier capture `_rs-work/idp-bind2/case1-gitea-reuse/runs/affected-attack-expiry-0`
is the only capture of the whole corpus in which I15 fails (regression).

I14 was exercised and passes on both releases: a second use of the code is refused by 1.25.4 and by 1.25.5, at once
(earlier evidence, `idp-bind2`) and after 720 s (here). The single-use part of the advisory text did not reproduce
as an accepted second use; no claim is made for it. I14 stays in the model as the requirement of Section 4.1.2.

## Notes
- `fixed-attack-reuse-late-1` was run twice: the first attempt ended with a driver connection error before the token
  request (no T4 in the capture) and was moved to the scratchpad; the run kept here is the repetition.
- Not tested: a lifetime between 600 and 720 s on the fixed release, and waits shorter than 600 s on the affected one.
- The captures hold no code or token in clear (codes inside `Location` are HMAC tags since this item).
