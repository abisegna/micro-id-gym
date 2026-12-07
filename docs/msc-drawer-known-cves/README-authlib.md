## Authlib (CVE-2025-68158, GHSA-fg6f-75jq-6523)

A second known vulnerability reproduced on an unmodified third-party library, with the patched release as a
control, in addition to fastapi-sso (CVE-2025-14546). Authlib is a widely used Python library for OAuth and
OIDC. Versions 1.0.0 through 1.6.5 are affected by CVE-2025-68158; 1.6.6 contains the fix. The advisory
concerns the **cache-backed storage of the OAuth state**: when a cache (such as Redis or Memcached) is
supplied to the client registry, the callback accepts any state found in the cache, without binding it to
the browser session that started the flow, so a state issued in one session is accepted in another (login
CSRF). We read the code of both releases before any run: 1.6.6 requires the state to be present in the
session as well as in the cache (`framework_integration.py`), and in both releases the state is validated,
and the callback rejected on a mismatch, **before** the authorization code is exchanged for tokens
(`MismatchingStateError` is raised in `_format_state_params`, before `fetch_token`).

| Client | Version | What is ours |
|---|---|---|
| vulnerable | `authlib==1.6.5` | `clients/authlib_client.py`: a Flask app that supplies a process-wide cache to the Authlib registry and routes `/login` and `/cb` to the library |
| fixed | `authlib==1.6.6` | the same file |

We use adjacent releases (1.6.5 and 1.6.6) so that only the fix differs. The Client is a confidential OIDC
Client of the local Keycloak~26, with the client identifier, secret and registered redirection URI of
`msc-rp` (`http://localhost:5050/cb`); the reference model and the configuration of Phases 1 and 2 are those
of the fastapi-sso experiment, unchanged.

Frozen before the runs:

- MSC Logger and MSC Checker: `frontend/msc-logger-2` at commit `fcaa97d` (jar SHA-256 `b188ecdf7171c123…`).
- Reference model: `config/reference-oidc-code-confidential.json` (SHA-256 `e0e6b86bb4e4c8dc…`), unchanged; the
  Client is `msc-rp`, already registered with the redirection URI `http://localhost:5050/cb`.
- Configuration of Phases 1 and 2: `config/oidc-keycloak.json`, unchanged.
- IdP Keycloak 26.4.0; browser driver `../msc-drawer-conformance-apps/app_flow.py`; four scenarios, five
  runs each, for each release (40 runs).
- Outcome: code-to-token events in the event log of Keycloak, independent of MSC Logger.

The four scenarios:

- `conforming`: a normal login; the state of the callback is the one the Client issued for this session.
- `state-foreign-valid`: the callback carries a state that the Client issued in a **different** session,
  captured from a second `/login` (which leaves it in the cache-backed store), with the victim's own code
  kept. This is the login-CSRF condition of the advisory.
- `state-forged`: the callback carries an arbitrary state that the Client never issued.
- `state-removed`: the callback carries no state.

The set-up was tested with `--smoke` (one conforming and one foreign-valid login per release; MSC Checker not
run). No report of MSC Checker on the measured runs was produced before this file was committed and pushed.

Predictions, fixed here from the advisory and the code:

- P1: a token request follows the foreign valid state exactly with 1.6.5 (and a conforming login in both
  releases; the forged and removed states in neither); read from the event log of Keycloak.
- P2: MSC Checker reports C7 exactly in the runs of 1.6.5 with the foreign valid state.
- P3: C7 is reported exactly in the runs whose IdP log shows a code-to-token event after a tampered state
  (foreign valid, forged, or removed).
- In conforming logins we expect the missing `nonce` of T1 and do not predict other reports; every report in
  a conforming login is classified by hand as a deviation of the Client or a false alarm.

### Login CSRF as in the advisory (pre-registered 2026-12-07, before the runs)

In the runs above no login completed with 1.6.5: the callback carried a state issued in another session together
with the victim's own code, so the nonce stored with that state did not match the ID Token and Authlib rejected it
after the token exchange. The advisory's attack is different: the attacker starts a login in their own browser,
authenticates, and stops at the callback; the victim's browser, which started no login, then opens the callback with
the attacker's code and state. `evaluation/authlib_csrf_eval.py` runs this scenario. The attacker's browser does not
go through the MSC Logger (as a capture made at the victim's side); the victim's browser and the Client's token
request do. `app_flow.py --capture-code` stops the attacker at the callback, and `--deliver-callback` makes a fresh
session open it. Releases, IdP, model, and the frozen MSC Checker (fcaa97d) are unchanged; no run of this scenario
was made before this registration.

Predictions (5 runs per release):
- L1: the IdP logs a code-to-token event and the victim's browser shows `Login completed` exactly with 1.6.5.
- L2: MSC Checker reports T4 as missing exactly in the runs of 1.6.6.
- L3: MSC Checker reports neither C3 nor C7 in any run, since the authorization request is not in the capture.

```
MSC_JAR=/tmp/msc-fcaa97d.jar python3 evaluation/authlib_csrf_eval.py   # writes evaluation/authlib-csrf-*.{md,json}
```

### Results of the login CSRF (after the runs)

`evaluation/authlib-csrf-results.md`. In all ten runs the attacker's code and state were captured. With 1.6.5 the
victim's browser, which had started no login, was logged in (`Login completed`) after the Client redeemed the
attacker's code (code-to-token event in the IdP log); with 1.6.6 the library rejected the callback
(`MismatchingStateError`) and no token was requested. MSC Checker reported T1 and T2 missing in every run (the
victim's capture holds no authorization request), and T4, T5, and the error page in addition only with 1.6.6.
L1, L2, and L3 held in 10/10 runs each.
