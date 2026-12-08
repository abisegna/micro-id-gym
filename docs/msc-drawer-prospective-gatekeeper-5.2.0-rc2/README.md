# Gatekeeper 5.2.0-rc2: the Gatekeeper runs of the prospective test repeated on the release candidate

In `../msc-drawer-prospective`, Gatekeeper 5.1.0 sent the authorization code to the token endpoint after a callback with a
forged `state` and after a callback without `state` (10 of 10 runs; two `CODE_TO_TOKEN_ERROR` events in the Keycloak
event log of each run), and MSC Checker reported C7. We reported this in gogatekeeper/gatekeeper issue #793; the
maintainer asked us to retry with the `5.2.0-rc2` image, which contains commit `638bf480af` "Fix return from mismatch
param error (#794)". This experiment repeats the 20 Gatekeeper runs of `../msc-drawer-prospective` with that image and
nothing else changed. The runs of 5.1.0 in `../msc-drawer-prospective` are not touched.

## Set-up, frozen before the runs

| Item | Value |
|---|---|
| Client | `quay.io/gogatekeeper/gatekeeper:5.2.0-rc2`, pinned by digest `sha256:83794d21b7c8a53ac15b4475cb9f3f007980442873ca31201e423fdc7c02c67b` (arm64, image created 2026-12-07T23:52:26Z) |
| Earlier run, for comparison | `quay.io/gogatekeeper/gatekeeper:5.1.0` (local image digest `sha256:0eec7fd63917da98333d5bb19fc0a032111744ebfb925bb9a69890c2093b684e`), results in `../msc-drawer-prospective` |
| Gatekeeper settings | those of `../msc-drawer-prospective` unchanged (`--discovery-url`, `--client-id=msc-gatekeeper`, `--redirection-url=http://localhost:3003`, `--upstream-url=http://127.0.0.1:9`, `--secure-cookie=false`, `--enable-default-deny=true`, `--enable-default-deny-strict=false`, `--verbose=true`, client secret and encryption key from the environment) |
| IdP | Keycloak 26.4.0 at `127.0.0.1:8080`, realm `msc-study`, the confidential Client `msc-gatekeeper` already registered by `../msc-drawer-prospective` (`--register` not run again; checked: redirection URI `http://localhost:3003/oauth/callback`, event types `LOGIN`, `LOGIN_ERROR`, `CODE_TO_TOKEN`, `CODE_TO_TOKEN_ERROR` enabled) |
| MSC Logger and MSC Checker | the frozen jar of commit `fcaa97d`, `frozen/msc-logger-2-fcaa97d.jar` (copied from `../msc-drawer-prospective-dex/frozen`, not in git), SHA-256 `b188ecdf7171c123fd9c1c10d4a1dbe756be93af0e0e9f70b1aaede490ee07b2`; the script refuses any other jar |
| Reference model | `frozen/reference-oidc-code-confidential.json`, SHA-256 `e0e6b86bb4e4c8dc384cc5ef32c3bf815f9d65e67064c0dfb00b90066543a6e9` (the model of the 5.1.0 runs; only the registered redirection URI in C1 is replaced, as before) |
| Harness | `../msc-drawer-prospective/evaluation/prospective_eval.py`, not copied: `evaluation/gatekeeper_rc2_eval.py` reads it (checked by SHA-256 `c407bf6d…`, the version of commit `2a03c36` that produced the 5.1.0 runs), applies the four textual replacements listed below and runs it as a file of this folder |
| Scenarios | conforming login, callback with a forged `state`, callback without `state`, callback without `code`; five runs each (20 runs) |
| Outcome | read from the event log of Keycloak (`runs/*/idp-events.json`), independent of MSC Logger |

Every difference from the harness of the 5.1.0 runs (all in `EDITS` of `evaluation/gatekeeper_rc2_eval.py`):

1. `JAR`: the frozen jar of `fcaa97d` named explicitly instead of `frontend/msc-logger-2/msc-logger-2.jar` (the 5.1.0
   runs used the jar of the same commit, which was then the current one).
2. `MODEL`: the frozen copy of the reference model, with the same SHA-256 as the model used for 5.1.0.
3. The image tag `quay.io/gogatekeeper/gatekeeper:5.1.0` replaced by `5.2.0-rc2` pinned by digest.
4. Only Gatekeeper is run (`CLIENTS` reduced to its entry); HedgeDoc, Vouch Proxy and traefik-forward-auth are not run
   again.

Outputs go to this folder: `runs/gatekeeper-*`, `evaluation/prospective-results.md`, `evaluation/prospective-report.json`,
`evaluation/prospective-checker-gatekeeper.json` (same names as in the harness), and the comparison with 5.1.0 in
`gatekeeper-5.2.0-rc2-results.md`.

The set-up was tested with `--smoke` (one conforming login; it prints the logs of the browser driver, of Gatekeeper and
of the IdP, and does not run MSC Checker; not in git). The smoke login completed (`303 /oauth/callback -> /`, IdP log
`CODE_TO_TOKEN`), so the environment starts with the release candidate and the same settings. The smoke test also showed
that the authorization request of 5.2.0-rc2 carries `access_type`, `client_id`, `code_challenge`,
`code_challenge_method`, `redirect_uri`, `response_type`, `scope`, `state` and no `nonce`; the logs of the 5.1.0 runs show
the same parameter names. No report of MSC Checker on Gatekeeper 5.2.0-rc2 was produced before this file was committed
and pushed.

## Predictions, fixed before the runs

Read from the title and diff of commit `638bf480af` (the state-mismatch branch of the redirection-URL helper now returns
an error, and `GetCodeFlowTokens` returns before the exchange when it gets one), not from a run:

- R1 (conforming, 5 runs): the login completes as with 5.1.0 (one `CODE_TO_TOKEN` event, `303 /oauth/callback -> /`), and
  MSC Checker reports what it reported for 5.1.0: `field:T1.nonce` (deviation from the profile) and `unexpected:anomalous`
  (the known false alarm on the protected page that starts the login).
- R2 (forged `state` and removed `state`, 10 runs): **we expect Gatekeeper 5.2.0-rc2 not to send any token request**: no
  `CODE_TO_TOKEN` or `CODE_TO_TOKEN_ERROR` event in the IdP log (5.1.0: two `CODE_TO_TOKEN_ERROR` events in each run), and
  the callback still answered with 403. We do not know whether the missing `state` takes the same path as the forged one;
  with 5.1.0 the two behaved the same, so we predict the same for both.
- R3: C7 is **not** reported in any of the 20 runs. In the 10 runs of R2, we expect the report
  `constraint:C3, field:T1.nonce, missing:T4, missing:T5, unexpected:Error, unexpected:anomalous` (plus `field:T3.state`
  without `state`), i.e. the report of 5.1.0 without C6, C7, the items on the token request and the duplicate token
  request, and with `missing:T4`.
- R4 (removed `code`, 5 runs): as with 5.1.0: no code-to-token event, `400 /oauth/callback`, and the same report
  (`constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error, unexpected:anomalous`).
- The hypotheses of `../msc-drawer-prospective` are recomputed by the unchanged harness (H1, H2 as worded there on a
  successful exchange, H3). In addition, as learned there, C7 is checked against the IdP log worded on the request: C7
  reported iff the IdP log shows any code-to-token event (`CODE_TO_TOKEN` or `CODE_TO_TOKEN_ERROR`) after a forged or
  removed `state`.

Whatever the outcome, MSC Checker, the model, the harness and the predictions are not changed; the results are reported
as obtained, and every difference from 5.1.0 is inspected by hand.

```
python3 evaluation/gatekeeper_rc2_eval.py --smoke   # one conforming login, no check (done before this file was committed)
python3 evaluation/gatekeeper_rc2_eval.py           # 4 scenarios x 5 runs; --reuse recomputes from the recorded runs
```

## Limits, known before the runs

One IdP (Keycloak 26.4.0), one configuration of Gatekeeper, with settings by the authors; a release candidate, not a
release; the forged callback is produced by the browser driver. A run on 5.2.0-rc2 can show only whether the code is
sent after a mismatching or missing `state` in these scenarios, not that the fix is complete.

## Results

`gatekeeper-5.2.0-rc2-results.md` (20 runs; nothing was changed after the pre-registration in `a23b2df`). All
predictions held. With 5.2.0-rc2, Gatekeeper sends no token request after a callback with a forged `state` or without
`state` (10/10 runs: no code-to-token event in the Keycloak log, no token request captured; 5.1.0: two rejected token
requests per run), still answers 403, and MSC Checker no longer reports C7 (0/20 runs). Conforming logins and the removed
`code` behave and are reported as with 5.1.0. A draft comment for the issue, not posted, is in
`issue-793-comment-draft.md`.
