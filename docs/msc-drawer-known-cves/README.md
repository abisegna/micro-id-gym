# Known vulnerabilities in unmodified third-party software

In the other experiments, the deviations that MSC Checker reports were injected by us or produced by scenarios we
designed. Here the vulnerable behavior is in third-party code, documented by a public advisory before this
experiment, and used unchanged; the fixed release is the control.

## fastapi-sso (CVE-2025-14546, GHSA-hp6r-r9vc-q8wx)

The advisory states that, before 0.19.0, the callback handler accepts the `state` of the callback without comparing
it with a value bound to the session that started the login. We read the code of both releases before any run:
0.18.0 stores the returned `state` and does not compare it; 0.19.0 sets a `sso_state` cookie at login and rejects a
callback whose `state` is missing or differs from it.

| Client | Package | What is ours |
|---|---|---|
| vulnerable | `fastapi-sso==0.18.0` (PyPI) | `clients/fastapi_sso_client.py`: routes `/login` and `/cb` to the library |
| fixed | `fastapi-sso==0.19.0` (PyPI) | the same file |

`requires_state` is set to true, so that the library generates and sends a `state`.

Frozen before the runs:

- MSC Logger and MSC Checker: `frontend/msc-logger-2` at commit `fcaa97d` (jar SHA-256 `b188ecdf7171c123…`).
- Reference model: `config/reference-oidc-code-confidential.json` (SHA-256 `e0e6b86bb4e4c8dc…`).
- Configuration of Phases 1 and 2: `config/oidc-keycloak.json`, a copy of that of `../msc-drawer-conformance-clients`.
- IdP Keycloak 26.4.0; browser driver `../msc-drawer-conformance-keycloak/verify_flow.py`; scenarios: conforming
  login, callback with a forged `state`, callback without `state`; five runs each, for each release (30 runs).
- Outcome: code-to-token events in the event log of Keycloak, independent of MSC Logger.

The set-up was tested with `--smoke` (one conforming login per release; MSC Checker not run). No report of MSC
Checker on these runs was produced before this file was committed and pushed.

Predictions, fixed here from the advisory and the code:

- P1: after a forged or removed `state`, 0.18.0 sends a token request in every run and 0.19.0 in none.
- P2: MSC Checker reports C7 exactly in the runs of 0.18.0 with a forged or removed `state`.
- P3: C7 is reported exactly in the runs whose IdP log shows a code-to-token event after a forged or removed `state`.
- In conforming logins we expect the missing `nonce` (the library sends none) and do not predict other reports;
  every report in a conforming login is classified by hand as a deviation of the Client or a false alarm.

MSC Checker, the model, the configuration and the predictions are not changed for this experiment.

```
python3 evaluation/cve_eval.py --smoke   # set-up test
python3 evaluation/cve_eval.py           # 30 runs; --reuse recomputes from runs/
```

## Recorded runs

For every run, `runs/<run>/` holds the captured events (`events.jsonl`, with codes and tokens replaced by tags), the
configuration of the logger (`config.json`), the event log of Keycloak used as the oracle (`idp-events.json`), and the
log of the browser driver (`browser.log`). Logs of the proxy and of the applications, and the application databases,
are not published.
