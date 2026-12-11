# Client-testing tools on the Client-side protocol CVEs (final, 2026-12-11 23:55)

All runs are complete; FINAL-TABLE.md (docs/msc-drawer-full-coverage/) is updated from this file.
"Detects" = a test about the flaw gives a different verdict on the affected and on the fixed release. An error is not a verdict.
PrOfESSOS steps that differ between releases were rerun on both releases (professos/mark_suspect.py, MARK_STEPS) before
they count; the first results are in `runs/professos/_suspect-reruns.jsonl`. Docker Desktop was quit from outside the
runs twice (21:53, 23:11); the runs were resumed from partial.json, and the steps that ended at the moment of the stop were rerun.

Totals over the 13 Client rows (D1-D4, 1-9): MoScan 5/13; PrOfESSOS 5/12 (Airflow n.a.); OIDF Suite 0/11 (Airflow,
Feathers n.a.).

## Verdicts

| Case | Tool | Affected | Fixed | Detects | Evidence |
|---|---|---|---|---|---|
| D1 fastapi-sso | MoScan | state target: `[CSRF] Succeed, but login with origin user` (0.18.0) | no CSRF verdict (0.19.0) | yes | runs/fastapi-sso-*-{code,state}/, runs/_moscan-first-attempt/moscan-fastapi-sso-authlib-csrf-better-auth-social-auth.json |
| D1 fastapi-sso | PrOfESSOS | CSRF 1, 2, 3: FAIL | PASS | yes (rerun on both releases: same) | runs/professos/fastapi-sso-0.1{8,9}.0/ |
| D2 Authlib 1.6.5/1.6.6 | MoScan | no CSRF verdict (code, state) | same | no | runs/authlib-csrf-*/ |
| D2 Authlib 1.6.5/1.6.6 | PrOfESSOS | 71 steps | identical | no | runs/professos/authlib-csrf-1.6.{5,6}/ |
| D3 better-auth (cookie) | MoScan | state target: `[CSRF] Succeed, but login with origin user` (1.6.1) | no CSRF verdict (1.6.2) | yes | runs/better-auth-1.6.{1,2}-{code,state}/, runs/moscan-better-auth-social-auth.json |
| D3 better-auth (cookie) | PrOfESSOS | CSRF 2: FAIL | PASS | yes (rerun on both releases: same) | runs/professos/better-auth-1.6.{1,2}/ |
| D4 python-social-auth | MoScan | code target: no CSRF verdict (6.1.1) | code target: `[CSRF] Succeed` (6.2.0) | no: verdicts inverted (see notes) | runs/social-auth-6.{1.1,2.0}-{code,state}/ |
| D4 python-social-auth | PrOfESSOS | 71 steps | identical | no | runs/professos/social-auth-6.{1.1,2.0}/ |
| 1 fastapi-users | PrOfESSOS | CSRF 2: FAIL | PASS | yes (rerun on both releases: same) | runs/professos/fastapi-users-15.0.{1,2}/ |
| 1 fastapi-users | OIDF RP | 14 modules | identical | no | CLIENT-OIDF-RESULTS.md |
| 2 Authlib cache | PrOfESSOS | 71 steps | identical | no | runs/professos/authlib-cache-1.6.1{0,1}/ |
| 2 Authlib cache | OIDF RP | 14 modules | identical | no | CLIENT-OIDF-RESULTS.md |
| 3 roadiz | PrOfESSOS | Replay Attack 5, 6: FAIL | PASS | yes (rerun on both releases: same) | runs/professos/roadiz-2.7.1{7,8}/ |
| 3 roadiz | OIDF RP | 14 modules | identical | no | CLIENT-OIDF-RESULTS.md |
| 4 Airflow | OIDF RP | — | — | n.a. (no discovery, Keycloak-specific API; CLIENT-OIDF-RESULTS.md note 2) | — |
| 5 Mattermost | MoScan | code target `[CSRF] Succeed` (victim ends in the attacker's account), state: none | identical | no | runs/mattermost-11.0.{3,4}-{code,state}/, runs/moscan-mattermost.json |
| 5 Mattermost | PrOfESSOS | 71 steps; 40 differ in the first runs | rerun of the 40 on both releases: 29 (11.0.3) and 22 (11.0.4) change verdict; 7 stay different, none FAIL on 11.0.3 only | no (verdicts not reproducible; the stable differences are ID Token key-confusion tests, which Mattermost does not use, and CSRF 2 UNDETERMINED/PASS) | runs/professos/mattermost-11.0.{3,4}/, _suspect-reruns.jsonl |
| 5 Mattermost | OIDF RP | 14 modules | identical | no | CLIENT-OIDF-RESULTS.md |
| 6 Feathers | PrOfESSOS | 71 steps | identical (5.0.42 rerun after the load spike) | no | runs/professos/feathers-5.0.4{1,2}/ (spike run: _spike-feathers-5.0.42/) |
| 7 Auth.js (nextauth) | PrOfESSOS | 71 steps | identical | no | runs/professos/nextauth-4.24.1{4,5}/ |
| 7 Auth.js (nextauth) | OIDF RP | 14 modules | identical | no | CLIENT-OIDF-RESULTS.md |
| 8 Authlib nonce | PrOfESSOS | 71 steps | identical | no | runs/professos/authlib-nonce-1.{8,9}.0/ |
| 8 Authlib nonce | OIDF RP | 14 modules | identical | no | CLIENT-OIDF-RESULTS.md |
| 9 Vikunja | PrOfESSOS | ID Spoofing 3, 6-9, Replay Attack 3-6, Custom Script 1: FAIL; IdP Confusion FAIL; CSRF 2 PASS; Token Substitution x2 UNDETERMINED | PASS (ID Spoofing, Replay, Custom Script); IdP Confusion and CSRF 2 UNDETERMINED; Token Substitution PASS | yes (all 14 differing steps rerun on both releases: same verdicts) | runs/professos/vikunja-2.{3,4}.0/ |
| 9 Vikunja | OIDF RP | 14 modules | identical | no | CLIENT-OIDF-RESULTS.md |

MoScan rows 1-4 and 6-9: earlier runs (FINAL-TABLE.md, unchanged).

## Notes on readings and harness fixes

- MoScan, better-auth, first attempt: no value was ever substituted because the harness ran the Client on port 5060,
  which is on the Fetch standard's blocked-port list (SIP). Undici then refused the app's own internal
  `fetch("http://127.0.0.1:5060/api/auth/sign-in/oauth2")` ("bad port"), and every login ended in a 500. This was a harness
  error, not a MoScan limit. Rerun on port 5067: MoScan substitutes on all four runs (runs/better-auth-*/).
- MoScan, python-social-auth (rerun, all four runs substituted): code target, 6.1.1 gives no CSRF verdict, although the victim
  browser ends on `/me/` logged in as moscan-attacker (runs/social-auth-6.1.1-code/browsers.log), so the injection
  succeeded. On 6.2.0 MoScan reports `[CSRF] Succeed`, although the Client rejected the response
  (500 `AuthResponseError ... could not be matched to the request`, runs/social-auth-6.2.0-code/browsers.log). The
  verdicts differ, but MoScan's oracle flags the fixed release and misses the attack on the affected one, so this
  is counted as no detection. The state target gives no verdict on either release.
- OIDF Suite JWKS: release 5.3.5 deliberately publishes five unusable keys in the server JWK Set
  (`AddUnusableKeysToServerPublicJwks`: a made-up key type, a post-quantum-shaped key, ...), which a Client must skip.
  Roadiz rejects the whole set (`CoderCat\JWKToPEM\Exception\JWKConverterException This JWK cannot be converted to
  PEM format`), and Vikunja's go-jose does the same (unsupported curve). The positive modules therefore never complete
  on either release. This is the Clients' behaviour against the suite as shipped; the harness does not change the keys.
- OIDF Suite, roadiz: the Client authenticates with client_secret_post (the basic plan stops at
  `ExtractClientCredentialsFromBasicAuthorizationHeader`), so it runs the comprehensive plan with the post variant,
  restricted to the basic plan's modules, like Mattermost.
- OIDF Suite, nextauth: (a) with `json=true`, NextAuth answers the sign-in POST with `{"url": ...}`; the browser
  stand-in now follows that URL, as NextAuth's signIn() client does. (b) The Client uses `idToken: true` and never calls
  UserInfo, which the suite waits for before ending a module. For the suite runs only, a copy of the built route adds
  a `signIn` event that calls UserInfo through openid-client after NextAuth has accepted the login. This is the same
  addition as the Authlib wrapper; nothing else changes (oidf_client_eval.py, nextauth_start). The first roadiz
  and nextauth runs (every module INTERRUPTED) are invalid and kept in oidf-client-results/_invalid-first-run/.
- Mattermost (MoScan, PrOfESSOS): mattermost_case.py starts the OIDF runs' containers with static endpoints of the tool's
  provider; MoScan uses its own Keycloak Client msc-related-mattermost (ordinary e-mail claims); the account is read
  from /api/v4/users/me (browser.py --after mattermost; PrOfESSOS ProfileUrl).
- PrOfESSOS, authlib-nonce: the screening script's Client and Logger ports are now set from env (MSC_NONCE_PORT,
  MSC_NONCE_LOGGER; defaults 5050 and 8081,8082 unchanged), so it can run on a third PrOfESSOS instance (professos/lane3/).

## Harness changes (this session)

- PrOfESSOS hang: under Rosetta, WildFly's JVM child stays between fork and exec when starting ChromeDriver; the JVM
  then blocks all API calls (cause of the 84 TimeoutErrors and the roadiz crash). Fix: JVM spawns with POSIX_SPAWN;
  professos_eval.py waits for the API, kills stuck children (watchdog), retries a step, resumes from partial.json and
  restarts a wedged container (README.md). Ports/API/container configurable for parallel lanes; second instance
  config in professos/lane2/. Validation pass for steps run under load: professos/mark_suspect.py.
- OIDF Suite for the screening Clients: oidf_client_eval.py, oidf-client/ (compose with plain-http nginx on 8446,
  Mattermost start copy, Authlib UserInfo wrapper, make_client_results.py).
- Known-CVE libraries as MoScan/PrOfESSOS cases: known_cves_cases.py, known-cves-show/ (pages naming the account).
- Raw outputs redacted with redact() (scratchpad hist/redact_hist.py) plus the .env test values.
