# Second prospective test: the unmodified Clients on a second IdP (Dex)

All earlier runs of unmodified third-party Clients (`../msc-drawer-conformance-apps`, `../msc-drawer-prospective`,
`../msc-drawer-standard-profile`) used Keycloak 26.4.0 as the IdP. This experiment runs the same Clients, unchanged, on
Dex 2.41.1, an IdP written independently of Keycloak, with MSC Checker and the models frozen and the predictions fixed
here, before any run of MSC Checker on Dex. It asks whether the reports, and the false alarms, carry over to another IdP
once the configuration is fitted to the deployment.

Frozen:

- MSC Logger and MSC Checker: commit `fcaa97d`, jar SHA-256 `b188ecdf7171c123fd9c1c10d4a1dbe756be93af0e0e9f70b1aaede490ee07b2`
  (`frozen/`, not in git; `dex_eval.py` refuses another jar);
- reference models as of `fcaa97d` (`frozen/`): OIDC `e0e6b86bb4e4c8dc…`, OAuth `8377d2258446865c…`; the relaxed
  profile is derived from them as in `../msc-drawer-standard-profile`;
- configuration of Phase 1: the Endpoint List and labels of the IdP are those of Keycloak with the paths of Dex
  (`config_dex` in `evaluation/dex_eval.py`: authorization endpoint, the two login pages and the approval page of Dex,
  token endpoint); those of the Clients are as on Keycloak, with the longer Endpoint List of Vouch Proxy of
  `../msc-drawer-standard-profile` (second step).

What changes with the IdP:

- Dex runs with memory storage, its local password login, and one static client per Client (`dex_up`);
- the outcome of a run cannot be read from an event log of the IdP, since Dex has none for code exchanges. It is read
  from a second capture, independent of MSC Logger: a `socat -v` relay between MSC Logger and Dex, which logs every
  request to the token endpoint of Dex and the status of its response (`oracle_read`);
- the browser driver (`app_flow_dex.py`) is that of the earlier experiments with the login form of Dex and, when Dex
  shows its consent screen (oauth2-proxy asks for it), a click on "Grant Access";
- the Node.js Clients (`node/`) are those of `../msc-drawer-conformance-apps/node` with the URLs of Dex;
- HedgeDoc reads the user from `sub` and `name`, since the userinfo of Dex has no `preferred_username`.

The set-up was tested with `--smoke` (one conforming login per Client; MSC Checker not run, the smoke runs are in
`runs/smoke-*`). The smoke test showed two things, recorded here before the measured runs:

- Gatekeeper 5.1.0 does not start with Dex ("bad discovery url format": it accepts only a discovery URL of Keycloak), so
  it is not run; ten Clients remain.
- passport-oauth2 asks for the scope `profile` only, and Dex rejects an authorization request without `openid`: its
  login stops at the IdP, which redirects to the callback with an error. Its runs are recorded and reported, without
  predictions on the report.

## Predictions, fixed before the runs

`evaluation/predictions.json` is written by `evaluation/make_predictions.py` from the published Keycloak results of the
frozen MSC Checker (36 cells: nine Clients, four scenarios). For the nine Clients other than passport-oauth2 (180 runs):

- D1: each Client sends a token request in the same scenarios as on Keycloak (none after a forged or removed `state`;
  Gitea, Vouch Proxy and traefik-forward-auth after the removed `code`, as with Keycloak).
- D2: in every run, the report with the strict profile equals that on Keycloak for the same Client and scenario.
- D3: in every run, the report with the relaxed profile equals that on Keycloak; in particular none of the 45
  conforming logins is reported.

For all ten Clients (200 runs):

- D4: C7 is reported exactly in the runs in which the independent capture shows a token request after a forged or
  removed `state` (worded on the request, as learned in `../msc-drawer-prospective`).
- D5: T4 is reported missing exactly in the runs in which the independent capture shows no token request.

Whatever the outcome, MSC Checker, the models, the configuration and the predictions are not changed; the results are
reported as obtained, and every difference from Keycloak is inspected by hand and classified.

```
MSC_JAR=frozen/msc-logger-2-fcaa97d.jar python3 -I evaluation/dex_eval.py   # 10 Clients x 4 scenarios x 5 runs
python3 -I evaluation/score.py                                              # dex-results.md, dex-summary.json
```

## Limits, known before the runs

The reference model was written by the authors and reviewed by two security experts in IdM who are not authors of the
paper and did not develop MSC Checker; the predictions and the configuration of Dex were written by the authors, and the time needed to write the
configuration was not measured (estimated afterwards by the authors, on 2026-12-08, at about two person-days). One version and one configuration of each
Client and of Dex; the scenarios are those of the earlier experiments, scripted.

## Results

`evaluation/dex-results.md` (200 runs; MSC Checker, the models, the configuration and the predictions were not changed):

- **D4: 200/200, D5: 200/200.** C7 was never reported, and no Client sent a token request after a forged or removed
  `state`. T4 is reported missing exactly in the runs whose independent capture shows no token request; Gitea, Vouch
  Proxy and traefik-forward-auth sent one after the removed `code`, which Dex rejected (400), as Keycloak did.
- **D1: 179/180.** The exception, `passport-openidconnect-conforming-1`, is a run aborted by the harness: the browser
  driver timed out when posting the login form of Dex (`ReadTimeout`), so no code was issued.
- **D2 and D3: 163/180.** The 17 other reports differ from those on Keycloak for two reasons, inspected by hand:
  - the two aborted runs (`passport-openidconnect-conforming-1`, and `hedgedoc-state-forged-2`, whose driver timed out at
    `/dex/auth/local`): the capture ends before the authorization response, and MSC Checker reports T2-T5 missing, which
    is what the capture contains;
  - the 15 runs of Grafana, passport-openidconnect and HedgeDoc with the `code` removed: these Clients answer the callback
    by starting a new login. Keycloak, which keeps a single sign-on session, answered it at once, so each new attempt
    completed T1-T3 and was abandoned; Dex, configured without such a session, shows its login form again, so the capture
    ends with an attempt that has only T1, and MSC Checker adds `missing:T2` and `missing:T3`. The report describes the
    capture; our prediction did not foresee the difference between the IdPs.
- **Conforming logins.** With the relaxed profile, 44 of the 45 conforming logins of the nine Clients are reported
  without any deviation; the 45th is the aborted run. With the strict profile, the 44 completed logins are reported with
  exactly the items reported on Keycloak (the missing `nonce`, and the credentials in the body for HedgeDoc and
  passport-openidconnect). No completed conforming login raised a false alarm.
- passport-oauth2 (no prediction): Dex rejected its authorization request in all 20 runs, as in the smoke test; the
  report shows the missing `state`, the error response and T2-T5 missing.

Not shown by this test: whether a third party could write the configuration of Phase 1, and how long that takes.
