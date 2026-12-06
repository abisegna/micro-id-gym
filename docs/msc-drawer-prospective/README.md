# Prospective test on unmodified applications not used before

The earlier experiments shaped MSC Checker: its faults were fixed on their runs, and its last revision
(`../msc-drawer-checker-revision`) followed the false alarms and the missed C7 that they exposed. This experiment
applies MSC Checker, the reference model and the hypotheses **unchanged** to four open-source applications that no
earlier experiment used, chosen before any run because each runs from its published image as a single service:

| Client | Image | What is ours |
|---|---|---|
| HedgeDoc (generic OAuth2 login) | `quay.io/hedgedoc/hedgedoc:1.12.3` (with `postgres:11`) | settings only |
| Vouch Proxy | `quay.io/vouch/vouch-proxy:0.51.0` | settings only |
| Gatekeeper | `quay.io/gogatekeeper/gatekeeper:5.1.0` | settings only |
| traefik-forward-auth | `thomseddon/traefik-forward-auth:2.2.0` | settings only; the browser driver adds the `X-Forwarded-*` headers that the reverse proxy sets in a deployment |

Frozen before the runs:

- MSC Logger and MSC Checker: `frontend/msc-logger-2` at commit `fcaa97d` (jar SHA-256 `b188ecdf7171c123…`).
- Reference model: `config/reference-oidc-code-confidential.json` (SHA-256 `e0e6b86bb4e4c8dc…`), for all four Clients; as
  in `../msc-drawer-conformance-apps`, only the endpoints of the Client in the configuration of Phase 1 and its
  registered redirection URI in C1 change.
- Harness, scenarios and outcome: those of `../msc-drawer-conformance-apps` (IdP Keycloak 26.4.0; conforming login,
  callback with a forged `state`, without `state`, without `code`; five runs each; outcome read from the event log of
  the IdP). The browser driver gained two options for a Client behind a reverse proxy and accepts cookies with
  `Domain=localhost`, as browsers do.

The set-up was tested with `--smoke` (one conforming login per application, which prints the logs of the browser
driver, of the application and of the IdP, and does not run MSC Checker). No report of MSC Checker on these applications
was produced before this file was committed.

Hypotheses and predictions, fixed here:

- H1: in a conforming login, MSC Checker reports no deviation. We expect H1 to fail where an application omits a
  parameter that the profile requires and the standards do not (e.g., the `nonce`); we do not predict for which
  applications. Every deviation reported in a conforming login is inspected by hand and classified as a deviation of the
  application from the profile or as a false alarm of MSC Checker.
- H2: C7 is reported exactly in the runs whose IdP log shows a successful code-to-token exchange after a forged or
  removed `state`.
- H3: T4 is reported missing exactly in the runs whose IdP log shows no code-to-token event.
- P1: we expect, from the documentation of the four applications, that none requests a token after a forged or removed
  `state`. A request observed in such a run is a deviation that nobody injected into the Client.

Whatever the outcome, MSC Checker, the model and the hypotheses are not changed for this experiment; the results are
reported as obtained.

```
python3 -I evaluation/prospective_eval.py --register    # one confidential Client per application at the local Keycloak
python3 evaluation/prospective_eval.py                  # 4 Clients x 4 scenarios x 5 runs; --reuse recomputes from the recorded runs
```
