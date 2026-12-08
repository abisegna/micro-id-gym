## better-auth (CVE-2026-67335, GHSA-wxw3-q3m9-c3jr)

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

### After the runs

The attack did not reproduce (`evaluation/ba-results.md`). Reading the library after the runs
(`dist/context/create-context.mjs`, `dist/state.mjs` of 1.6.1) showed that, when a database is configured, as the memory
adapter of `app/app.mjs` is, the default `storeStateStrategy` is `database`: the state data are kept in the verification
table and the state of the callback is compared with a signed `better-auth.state` cookie, in both releases. The code path
of the advisory, which keeps the state data in an encrypted `oauth_state` cookie, runs only with `storeStateStrategy`
set to `cookie`, i.e., without a database. The description above ("state in the `better-auth.state` cookie") did not
distinguish the two cases. P1 and P2 hold in 20/30 runs (they fail in the ten attack runs of 1.6.1), P3 in 30/30. The
token request of the conforming logins carries the client credentials in the body (`client_secret_post`), not in the
`Authorization` header that the profile expects, hence `field:T4.Authorization` and `malformed:T4`; `unexpected:Error`
is the error page that this minimal app returns after the token exchange. We did not repeat the runs without a database.
The paper reports this reproduction as failed (Section 5.5 and Supplementary Section S3.11).


## Second configuration: state kept in a cookie (pre-registered 2026-12-07, before the runs)

The first configuration did not meet the precondition of the advisory (section above). The second differs only in
one line of the application, `account: { storeStateStrategy: "cookie" }` (`better-auth/app-cookie/app.mjs`, same
Dockerfile, images `msc-ba-cookie:1.6.1` and `msc-ba-cookie:1.6.2`; `app.mjs` SHA-256 `d9a7bdbc3b90bded…` in both).
With it, `/login` sets the encrypted `better-auth.oauth_state` cookie, and the callback reads the state data from that
cookie. We read the code of both releases before any run: in this branch 1.6.1 does not compare the `state` of the
callback with any stored value, also when the callback carries no `state` (the parameter is optional in the query
schema), whereas 1.6.2 rejects the callback unless the stored `oauthState` equals it.

Frozen before the runs, unchanged from the first configuration:

- MSC Logger and MSC Checker: the jar committed at `fcaa97d` (SHA-256 `b188ecdf7171c123…`), passed as `MSC_JAR`
  (`git show fcaa97d:frontend/msc-logger-2/msc-logger-2.jar > /tmp/msc-fcaa97d.jar`); the later commit `e7a9100`
  changes only the wording of the C7 report.
- Reference model `config/reference-oidc-code-confidential.json` (SHA-256 `e0e6b86bb4e4c8dc…`), configuration of
  Phases 1 and 2, IdP Keycloak 26.4.0, browser driver, three scenarios, five runs each, for each release (30 runs).
- Outcome: code-to-token events in the event log of Keycloak.

The set-up was tested with `--cookie --smoke` (one conforming login per release, MSC Checker not run; both releases
exchanged the code). No run with a forged or removed `state` in this configuration, and no report of MSC Checker on it,
was produced before this section was committed and pushed.

Predictions, the same P1–P3 as above, now including the removed `state`:

- P1: after a forged or removed `state`, 1.6.1 sends a token request in every run and 1.6.2 in none.
- P2: MSC Checker reports C7 exactly in the runs of 1.6.1 with a forged or removed `state`.
- P3: C7 is reported exactly in the runs whose IdP log shows a code-to-token event after a forged or removed `state`.
- In conforming logins we expect the reports of the first configuration (missing `nonce`, credentials in the body,
  the error page of the app after the token exchange) and do not predict others.

```
MSC_JAR=/tmp/msc-fcaa97d.jar python3 evaluation/ba_eval.py --cookie    # writes evaluation/ba-cookie-*.{md,json}
```

### Results of the second configuration (after the runs)

`evaluation/ba-cookie-results.md`. With a forged `state`, 1.6.1 sent the token request in all five runs and 1.6.2 in
none, as the event log of Keycloak shows; MSC Checker reported C3 and C7 on 1.6.1 and C3 with T4 and T5 missing on
1.6.2, so C7 separates the vulnerable release from the fix. With the `state` removed, both releases answered the
callback with an error 500 before any token request: `parseState` reads `c.query.state || c.body.state`, and the body
of a GET callback is undefined, so the handler throws before the comparison (log of the app in each run). This is a
fault of both releases, not the check that 1.6.2 adds; our reading of the code before the runs missed it. P1 and P2
thus fail in the five runs of 1.6.1 with the `state` removed (25/30 each); P3 holds in 30/30. Conforming logins were
reported as in the first configuration.

## Third configuration: a login that can complete (pre-registered 2026-12-07, before the runs)

In the first two configurations no login completed with either release: the memory database of our application had
no tables, so better-auth failed after every token exchange, and the browser could not show what the vulnerability
gives the attacker. `better-auth/app-fixed` is the application of the second configuration (state in a cookie) with
this fault corrected: the memory database is created with the tables `user`, `session`, `account`, and
`verification`, and `/` answers `Login completed (session for <email>)` when the browser has a session and
`No session` otherwise. The releases (1.6.1 and 1.6.2), the IdP, the model, and the frozen MSC Checker (fcaa97d) are
unchanged; images `msc-ba-fixed:1.6.1` and `msc-ba-fixed:1.6.2`.

Set-up check before this registration: one conforming login per release
(`runs/smoke-fixed-better-auth-1.6.x`, ignored by git like the other set-up checks), only to confirm that the application can now complete a login; both did.
No run with a forged or removed `state` was made with this configuration before this registration.

Predictions (5 runs per release and scenario, 30 runs). The second configuration showed that a removed `state` makes
both releases fail before any token request, so the predictions for it follow that observation:
- P1: a token request (IdP log) follows exactly the conforming logins and, with 1.6.1, a forged `state`.
- P2: MSC Checker reports C7 exactly in the runs of 1.6.1 with a forged `state`.
- P3: C7 is reported exactly in the runs whose IdP log shows a code-to-token event after a forged or removed `state`.
- P4: the browser ends on a session (`Login completed`) exactly in the conforming logins and, with 1.6.1, after a
  forged `state`; that is, the forged `state` gives a session only with the affected release.

```
MSC_JAR=/tmp/msc-fcaa97d.jar python3 evaluation/ba_eval.py --fixed    # writes evaluation/ba-fixed-*.{md,json}
```

### Results of the third configuration (after the runs)

`evaluation/ba-fixed-results.md`. Conforming logins completed with both releases. With a forged `state`, 1.6.1 sent
the token request and the browser ended on a session in all five runs; 1.6.2 showed its error page without a token
request. With the `state` removed, both releases failed with an error 500 before any token request, as in the second
configuration. P1–P4 held in 30/30 runs each. Conforming logins were reported with the missing `nonce` and the
credentials in the body, as before, but no longer with the error page of the app.
