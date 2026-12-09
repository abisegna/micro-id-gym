# Harness

The harness of S3.10 (`../../msc-drawer-prospective/evaluation/prospective_eval.py`), generalised so that each Client
is described by `clients/<slug>/client.json` (format in `../clients/SPEC.md`) instead of a dict in the code.

## What is frozen (Phase 1.1)

`../frozen/FROZEN.json` records the SHA-256 of every component that must not change during the measurement;
`measure_eval.py` checks them at start and refuses to run if any differs (so it refuses any other jar).

| Component | Source | SHA-256 |
|---|---|---|
| MSC Logger / MSC Checker jar | `git show e7a9100:frontend/msc-logger-2/msc-logger-2.jar` | `ea6bad3f111086b1f379810d52d84ab022a20a77a4f9d074b2259036ba49d6ef` |
| Strict reference model | `frontend/msc-logger-2/config/reference-oidc-code-confidential.json` (last changed in fcaa97dd) | `e0e6b86bb4e4c8dc384cc5ef32c3bf815f9d65e67064c0dfb00b90066543a6e9` |
| OAuth reference model (OAuth-only Clients, `"model": "oauth"`, as passport-oauth2 in S3.5) | `../msc-drawer-conformance-keycloak/evaluation/reference-oauth-code-confidential.json` (last changed in 8cb889bf) | in FROZEN.json |
| Relaxed-profile rule | `../msc-drawer-standard-profile/standard_profile_eval.py`: only `standard_model`, `standard_events`, `DROP`, `CRITERION` are taken, verbatim | `1804d41d8864579d3b8d99220a94f11964a263ed841df9de09e308d759e208d5` |
| Phase 1/2 configuration template | `../msc-drawer-conformance-keycloak/config/oidc-keycloak.json` | in FROZEN.json |
| IdP admin helper | `../msc-drawer-conformance-apps/setup_realm.py` | in FROZEN.json |
| Browser driver | `browser.py` | in FROZEN.json |
| Harness | `measure_eval.py` | in FROZEN.json |
| Keycloak 26.4.0 image | container `msc-drawer-conformance-keycloak-keycloak-1` | `sha256:1f42cdec8d12…` (full id in FROZEN.json) |

Model choice, fixed before any run: the OAuth reference model is used for a Client whose authorization request carries
no `openid` scope; every included Client requests `openid` in its trial login, so all use the strict OIDC model (the
OAuth model is frozen but unused).

As in S3.10, the reference model of each Client is the strict model with the redirection URI replaced by the Client's
(`runs/_models/<slug>.json`); the relaxed model is derived from it by the frozen rule (`<slug>.relaxed.json`).
The Phase 1/2 configuration changes only the Client endpoints (start path and callback path) and their host.

## Browser driver

`browser.py` is `../../msc-drawer-conformance-apps/app_flow.py` (SHA-256 df81d888…) with one addition: `--protected
URL --marker TEXT`. After the login, the driver requests the protected page of the Client directly (not through MSC
Logger, so it is not in the recorded log) with the cookies of the session and prints its status and whether the
marker is present. It also prints the names (not values) of the parameters of the authorization request, and, for a
Client that uses PAR, the PAR request is read from the MSC Logger log. "Login completed" = the protected page answers with its success status and contains the marker.

The driver opens the start path of the Client directly (`driver_start` in client.json is informative only): the
driver runs no JavaScript and follows no links, so a page that only links to the start path would stop it.

## Network

As in S3.10: a container `msc-net` (alpine/socat:1.8.0.3) publishes the Client port on 127.0.0.1 and forwards its own
`localhost:8080` to the Client entry of MSC Logger (`host.docker.internal:8082`), which forwards to Keycloak. The
Client and its services (database, cache) run in that network namespace, so the Client reaches the IdP at
`http://localhost:8080`, the same URL as the browser. MSC Logger's ports are fixed (8081 browser, 8082 Client), so
Clients run one at a time.

## Libraries

The routing code `clients/<slug>/app/` (for an application, its configuration folder named by `volume`, mounted without changing the working directory) is copied to `work/<slug>/app` and mounted in an official language image pinned
by digest; `cmd` installs the pinned library version and starts the code. The copy keeps installed packages out of
the repository.

## Commands

```
python3 evaluation/measure_eval.py --register                 # Keycloak Clients msc-m-<slug>
python3 evaluation/measure_eval.py --trial --only <slug>      # Phase 1.4: one conforming login, no MSC Checker
python3 evaluation/measure_eval.py --run                      # Phase 2: 4 scenarios x 5 runs
python3 evaluation/measure_eval.py --check                    # MSC Checker, strict and relaxed
python3 evaluation/measure_eval.py --run --rerun-tag endpoint-list-fix --only <slug>   # separate later rerun (S3.12)
```

Outcome of each run: the code-to-token events of the Client in the Keycloak event log (`CODE_TO_TOKEN` = accepted,
`CODE_TO_TOKEN_ERROR` = rejected by the IdP, none = no token request reached the IdP).

Images pulled by the harness are removed after each Client; images present before are never removed. Secrets, the
test password and JWTs are redacted from the recorded application logs.
