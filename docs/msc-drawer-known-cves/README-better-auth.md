## better-auth (GHSA-wxw3-q3m9-c3jr)

Second known vulnerability, on a Client library in a different language (TypeScript/Node.js), to check that the result
of fastapi-sso is not specific to one library. The advisory states that, before 1.6.2, when the OAuth state is kept in
a cookie and PKCE is off, the callback handler of the generic OAuth plugin does not compare the state of the callback
with the value issued at login. We read the code of both releases before any run; 1.6.2 adds the comparison.

| Client | Image | What is ours |
|---|---|---|
| vulnerable | `msc-ba:1.6.1` (built from `better-auth@1.6.1`) | `better-auth/app/app.mjs`: routes `/login` and the callback to the library, memory database, `pkce: false` |
| fixed | `msc-ba:1.6.2` (built from `better-auth@1.6.2`) | the same file |

The app sends the authorization request through the generic OAuth plugin (state in the `better-auth.state` cookie, no
PKCE) and exchanges the code with HTTP Basic authentication. With our minimal memory-backed configuration the app
returns an error page *after* the token exchange (it does not persist the user); this is after the protocol messages
and does not affect the analysis, whose oracle is the event log of Keycloak.

Frozen before the runs:

- MSC Logger and MSC Checker: `frontend/msc-logger-2` at commit `fcaa97d` (jar SHA-256 `b188ecdf7171c123…`).
- Reference model: `config/reference-oidc-code-confidential.json` (SHA-256 `e0e6b86bb4e4c8dc…`), only the registered
  redirection URI replaced by that of this Client (`/api/auth/oauth2/callback/kc`).
- Configuration of Phases 1 and 2: `config/oidc-keycloak.json`, with the Client paths of this library.
- IdP Keycloak 26.4.0; browser driver `../msc-drawer-conformance-apps/app_flow.py`; scenarios: conforming login,
  callback with a forged `state`, callback without `state`; five runs each, for each release (30 runs).
- Outcome: code-to-token events in the event log of Keycloak, independent of MSC Logger.

The set-up was tested with `--smoke` (one conforming login per release; MSC Checker not run). No report of MSC Checker
on the measured runs, and no run of a forged or removed `state`, was produced before this file was committed and pushed.

Predictions, fixed here from the advisory and the code:

- P1: after a forged or removed `state`, 1.6.1 sends a token request in every run and 1.6.2 in none.
- P2: MSC Checker reports C7 exactly in the runs of 1.6.1 with a forged or removed `state`.
- P3: C7 is reported exactly in the runs whose IdP log shows a code-to-token event after a forged or removed `state`.
- In conforming logins we expect the missing `nonce` and do not predict other reports; every report in a conforming
  login is classified by hand as a deviation of the Client or a false alarm.
