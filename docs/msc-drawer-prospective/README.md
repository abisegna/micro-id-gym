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
was produced before this file was committed and pushed (commit `2a03c36`; the runs followed, results in `1b40a9e`).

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

## Results

`evaluation/prospective-results.md` (80 runs; MSC Checker, the model and the hypotheses were not changed; in each cell
the five runs gave the same report):

- **P1 failed for one application.** Gatekeeper 5.1.0 sent the authorization code to the token endpoint after a callback
  with a forged `state` and after one without `state` (10 runs). The IdP log, which does not depend on MSC Logger, shows
  two `CODE_TO_TOKEN_ERROR` events in each of these runs and none of the other applications' forged-`state` runs. The
  first token request carries the `code` and the Client credentials but no `redirect_uri`, and the IdP rejects it
  (`invalid_grant`, "Incorrect redirect_uri"); the second repeats the `code` with the Client identifier in the body and is
  rejected too ("Code not valid"). Gatekeeper then answers the callback with 403. The login therefore fails,
  but because of the check of the IdP on the `redirect_uri`, not because the Client rejected the callback before using
  the code. MSC Checker reports C3 and C7 in these 10 runs, with C6 (the `redirect_uri` of the token request), the missing
  `redirect_uri` and the repeated token request. HedgeDoc, Vouch Proxy and traefik-forward-auth sent no token request in
  their 30 runs with a forged or removed `state`.
- **H2: 70/80.** The 10 runs in disagreement are those of Gatekeeper above: H2 was worded on a *successful* exchange,
  and here C7 is reported for a token request that the IdP rejected. C7 is defined on the token request, so the report
  describes what the Client did; H2 as written did not hold.
- **H3: 80/80.** T4 is reported missing exactly in the runs without code-to-token events. With the `code` removed, Vouch
  Proxy and traefik-forward-auth still send a token request, which the IdP rejects.
- **H1: 0/20.** Inspected by hand:
  - `field:T1.nonce` in all four applications: their authorization requests carry no `nonce` (read from the recorded
    requests: `client_id`, `redirect_uri`, `response_type`, `scope`, `state`). A deviation from the profile, not a
    violation of the standard.
  - `field:T4.Authorization`, `malformed:T4` for HedgeDoc: it sends the Client credentials in the body of the token
    request. A deviation from the profile.
  - `unexpected:anomalous` for Vouch Proxy and Gatekeeper (10 conforming logins): requests to pages of the application
    that the configuration of Phase 1 does not list (the protected page of Gatekeeper that starts the login, and the
    pages of Vouch Proxy that follow the callback). These are **false alarms**, caused by a configuration that lists only
    the login and callback paths; they were not removed.

Analysis added after the runs, outside the hypotheses (`evaluation/browser_view.py`, `evaluation/browser-view.md`): MSC
Checker applied to the browser-visible part of the 80 recorded runs. With a forged `state`, Gatekeeper (token request
sent) and traefik-forward-auth (none) have the same report, `constraint:C3, field:T1.nonce, unexpected:Error`, apart
from the false alarm `unexpected:anomalous`, which every run of Gatekeeper raises. Because that false alarm occurs only
for Gatekeeper and Vouch Proxy, the reports as produced still differ between the applications (conclusive in 80/80).

Limits: one IdP; one version and one configuration of each application, with settings by the authors; the forged
callback is produced by the browser driver, so what nobody injected is the reaction of the application to it, not the
callback; for traefik-forward-auth the driver stands in for the reverse proxy. We did not test whether an IdP that does
not bind the `redirect_uri` to the code would complete the exchange of Gatekeeper, and do not claim a vulnerability.
