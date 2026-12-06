# Unmodified applications and Node.js libraries as Clients

In the other experiments the Client is the test Client of the authors or a few lines of routing code around a Python
library. Here the Clients are three open-source applications, run from their published images with the settings that
connect them to the IdP and nothing else, and three OIDC libraries for Node.js:

| Client | Version | What is ours |
|---|---|---|
| oauth2-proxy | 7.9.0 | settings only |
| Grafana (generic OAuth) | 12.0.0 | settings only |
| Gitea (OpenID Connect source) | 1.24 | settings only |
| openid-client | 6.9.1 | routing of `/login` and `/cb` (`node/openid_client.mjs`) |
| passport-openidconnect | 0.1.2 (Passport 0.7.0) | routing of `/login` and `/cb` (`node/passport_oidc.mjs`) |
| express-openid-connect | 2.20.2 | configuration of the middleware (`node/express_oidc.mjs`) |

The IdP is the Keycloak 26.4.0 of `../msc-drawer-conformance-keycloak`. Each Client runs in a container; a port
forwarder in its network namespace sends the requests that the Client addresses to `localhost:8080` to the Client
listener of MSC Logger, so the Client needs no proxy setting. For each Client, the configuration of Phase 1 lists its
login and callback paths and the constraint C1 its registered redirection URI (`evaluation/apps_eval.py`, `configs`);
the rest of the configuration, the reference model, and MSC Checker are unchanged.

Four scenarios, five runs each: a conforming login, and a callback with a forged `state`, without `state`, or without
`code` (`app_flow.py`). The outcome of a run is the list of code-to-token events in the event log of Keycloak
(`setup_realm.py --events`), which depends neither on MSC Logger nor on the Client.

Fixed before the runs (this file and the scripts were committed before the first run of MSC Checker on these traces;
the set-up was tested with `--smoke`, which prints only the logs of the browser driver and of the IdP):

- H1: in a conforming login, MSC Checker reports no deviation. Nothing is injected in these runs, so a deviation
  reported here is either a false alarm or a deviation of the application from the profile; each is inspected by hand.
- H2: C7 is reported exactly in the runs whose IdP log shows a successful code-to-token exchange after a forged or
  removed `state`.
- H3: T4 is reported missing exactly in the runs whose IdP log shows no code-to-token event.

```
python3 -I setup_realm.py                 # registers the Clients and turns on the event log of the realm
docker run --rm -v "$PWD/node":/app -w /app node:24-bookworm npm install
python3 evaluation/apps_eval.py           # 6 Clients x 4 scenarios x 5 runs; --reuse recomputes from the recorded runs
```

## Results

`evaluation/apps-results.md` (120 runs):

- H2 and H3 hold in 120/120 runs. No Client continued after a forged or removed `state`: all six rejected the
  callback, four with an error response and two, Grafana and Gitea, with a redirection to their login page, and the IdP log shows no code-to-token event.
- With the `code` removed, Gitea still sends a token request, which the IdP rejects (`CODE_TO_TOKEN_ERROR`); MSC Checker
  reports T4 present and T5 missing in these runs, and T4 missing for the other five Clients.
- H1 holds in 10/30 conforming logins: those of openid-client and express-openid-connect. In the other 20, MSC Checker
  reports deviations that nobody injected:
  - `field:T1.nonce` for oauth2-proxy, Grafana, Gitea, and passport-openidconnect: their authorization request has no
    `nonce` parameter. `python3 evaluation/apps_eval.py --probe` reads the parameter names from the redirection of each
    Client, without the labels of MSC Logger (`evaluation/authorization-request-params.md`), and confirms it. OIDC Core
    leaves the `nonce` optional in the Authorization Code Flow; the profile requires it. These are deviations from the
    profile, not violations of the standard, and not false alarms.
  - `field:T4.Authorization`, `malformed:T4` for passport-openidconnect: it sends the client credentials in the body of
    the token request (`client_secret_post`), which the profile excludes.

MSC Checker and the configuration were not changed during these runs. Limits: one IdP; settings and routing code by the
authors; the applications ran in their default configuration, which an operator can change (e.g., PKCE in Grafana).

## A seventh Client: passport-oauth2 in its default configuration

Added after the results above. `node/passport_oauth2.mjs` builds a Client on Passport with the generic
passport-oauth2 strategy, setting only the endpoints, the Client identifier and secret, and the callback URL. It is a
plain OAuth 2.0 Client, checked with the OAuth model of `../msc-drawer-conformance-keycloak/evaluation`
(`reference-oauth-code-confidential.json`), unchanged. The documentation of the library says that the `state` is used
only when the option `state` or a state store is set. Fixed before the runs of the four scenarios (this section was
committed before them): the authorization request has no `state` (`field:T1.state`), and H2 and H3 hold, i.e., C7 is
reported exactly in the runs whose IdP log shows a successful code-to-token exchange after a forged `state`. We do not
predict whether the library continues.

Results (`evaluation/apps-results.md`, now 140 runs with the first 120 unchanged):

- The authorization request of passport-oauth2 has no `state` in all 20 runs, as predicted (`field:T1.state`); the
  IdP then returns none (`field:T2.state`). It also sends its credentials in the body (`field:T4.Authorization`).
- The library continues: with a `state` added to the callback by the browser driver, or with none, it sends the token
  request and the IdP log shows `CODE_TO_TOKEN` (10 runs). This is the only Client of this experiment that requested a
  token after a forged callback.
- H2 fails in these 10 runs: MSC Checker does not report C3 or C7, because C3 compares the `state` of the callback with
  that of the authorization request, which is absent, and C7 depends on C3. The weakness is reported, as the missing
  `state` of T1, but not as a token request after a forged callback. H2 holds in 130/140 runs and H3 in 140/140.
- Neither MSC Checker nor the model was changed after these runs.

Notes on the first 120 runs, added after a check of this material against the paper: in the 60 runs with a forged or
removed `state`, no Client of the first six continued, so H2 was tested there only on negative cases; `--probe` was
written after the runs and confirms the missing `nonce` only (the missing `Authorization` header of
passport-openidconnect rests on the trace of MSC Logger); for Grafana, which uses one path for the start of the login
and for the callback, the configuration labels as callback the request to that path that carries a `code` or a `state`.

## After the revision of MSC Checker

The numbers above are those of MSC Checker frozen at commit `68ce535` (`evaluation/apps-results-frozen.md`). The
recorded runs were checked again with the revised checker (`../msc-drawer-checker-revision`):
`evaluation/apps-results.md` and the `apps-checker-*.json` files are those of the revised checker. The only
difference is in the five runs of passport-oauth2 with an added `state`, which now report C3 and C7; H2 holds in
135 of 140 runs.
