# GHSA-f794-r6xc-hf3v (CVE-2021-41580) — passport-oauth2

Group nr6/g4. Class B3. Jar: shipped HEAD, SHA-256
`1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d`
(== `git show HEAD:frontend/msc-logger-2/msc-logger-2.jar`). No model, Logger or jar modified.

## Case
Advisory: passport-oauth2 < 1.6.1 "mishandles the error condition of failure to obtain an access token.
Exploitable where an OAuth IdP uses an HTTP 200 status code for authentication-failure error reports, and
an application grants authorization upon simply receiving the access token." Vendor disputes it (still a
reviewed GitHub advisory). No public PoC.

- Release pair: passport-oauth2 **1.6.0** (affected) / **1.6.1** (fixed), official npm artifacts, unmodified.
  Confirmed fix diff (`lib/strategy.js`): 1.6.1 adds a single line
  `if (!accessToken) { return self.error(new Error('Failed to obtain access token')); }`.
- Requirement under test: **C41** (`reference-oidc-code-confidential-nonce-appaccess.json`): "no access to the
  application after a token response without access_token" (RFC 6749 §5.1/§5.2; OIDC Core §3.1.3.5), with
  precondition **C40** ("the token response the Client accepts carries access_token").
- Attack used (**reconstruction**, marked **): a local IdP stub answers the token endpoint with **HTTP 200**
  and body `{"error":"invalid_grant"}` (no access_token) — exactly the advisory's precondition (a
  non-conforming IdP; no public payload exists). The affected party passport-oauth2 is the official artifact
  and is driven through the shipped Logger. This reproduces the advisory's condition (** reconstruction of the
  IdP behaviour the advisory names; the vulnerable party and its defect are the genuine artifact/diff).
- Harness: IdP stub + passport-oauth2 Client (Node, official npm deps) in a `node:24` container; browser driven
  by `driver.py` through the Logger User-Agent listener (13410); Client back-channel token request routed
  through the Logger Client listener (13411). The shipped nonce/appaccess model is used unchanged
  (`model/model.json` is a read-only copy of it).

## Counts (counted from each runs/<rel>/<cell>/<n>/checker-report.json, 5 runs per cell)

| release | cell | C40 fail | C41 fail | AppAccess present |
|---|---|---|---|---|
| 1.6.0 affected | conform | 0/5 | 0/5 | 5/5 |
| 1.6.0 affected | attack  | 5/5 | **5/5** | 5/5 |
| 1.6.1 fixed    | conform | 0/5 | 0/5 | 5/5 |
| 1.6.1 fixed    | attack  | 5/5 | **0/5** | 0/5 |

C40 fails 5/5 in both attack cells (the 200+error response carries no access_token) — this is the shared
precondition, not the separator. C41 is the separator: on 1.6.0 the Client completes the login on the error
response (AppAccess observed 5/5 → C41 violated); on 1.6.1 the Client refuses (`self.error`, HTTP 500 to the
browser, no AppAccess → C41 passes).

## Verdict: DETECTED (reconstruction **)
C41 violated 5/5 on the affected-release attack and 0/5 on the fixed-release attack; conforming runs do not
violate C40/C41 on either release.

## Model limits (reported separately per CRITERION-DECISION, not case failures)
Uniform in all cells (20/20): `constraint:C1` (the model's registered redirect_uri is `localhost:5050/...`,
the harness Client uses `localhost:13420/callback`), `field:T1.nonce` and `field:T5.id_token`
(passport-oauth2 is pure OAuth 2.0: no OIDC nonce, no id_token), `field:T4.Authorization` (node-oauth sends
the client credentials in the POST body, not as HTTP Basic). In the 1.6.1 attack cell only:
`unexpected:Error` + `missing:T6` (5/5) are the fixed Client's HTTP 500 refusal and the resulting absence of
app access — the correct denial behaviour, not a failure.

## Honesty notes
- Reconstruction: the IdP's "HTTP 200 with error body" behaviour is simulated by a stub (the advisory names
  this IdP behaviour but ships no payload); the affected party, its version pair and the fix are the genuine
  official artifacts.
- No token values written to events.jsonl (checked: 0 occurrences of the placeholder token or any JWT).
- Reproduce: container `node:24-bookworm` with `app160`/`app161` (passport-oauth2 1.6.0/1.6.1), env
  `NR6G4_SCRATCH` (jar copy under `bin/`), ports 13410/13411/13420/13430. `harness.js` and `driver.py` carry
  no absolute paths or secrets.
