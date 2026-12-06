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
