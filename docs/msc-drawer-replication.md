# MSC Drawer paper: replication manifest

Each result of the paper *MSC Drawer: Passive Conformance Testing of Identity Management Protocols* (Computers & Security submission), with the command that regenerates it and its output. Section, table, and figure numbers refer to the paper; numbers with the prefix S refer to its Supplementary Material. Paths are relative to
`docs/`. MSC Checker is `frontend/msc-logger-2/msc-logger-2.jar` (build with `./build.sh`, JDK 11+); the R analyses need
R with `lme4` (versions in `msc-drawer-user-study/analysis/sessionInfo.txt`).

Layout of the material (paths relative to the repository root):

```
frontend/
  msc-drawer/                         MSC Drawer web app (used in the 2019 study; renders the current events too)
  pentesting-tools/                   first MSC Logger (Burp extension, 2019 study)
  msc-logger-2/                       current MSC Logger: capture, Phases 1-2, MSC Checker (Phase 4), tests
    config/reference-oidc-code-confidential.json   reference model of the paper (Table 1; Tables S4 and S5)
docs/
  msc-drawer-user-study/              Section 6: data/ (anonymized answers), analysis/ (R scripts and outputs),
                                      rubric.md, study-material.md
  msc-drawer-conformance-keycloak/    Sections 5.2-5.4: Keycloak 26 (docker-compose*.yml, tls/),
                                      mig-s1/ (vulnerable Keycloak 7), webapp/ (MSC Drawer web app), rp/ (test
                                      Client), drivers (run_scenario*.sh, verify_flow.py), runs/ (captured events),
                                      evaluation/ (scripts, expected deviations, results, per-run reports)
  msc-drawer-conformance-dex/         Section 5.2: frozen model v1, configuration, runs, results
  msc-drawer-conformance-saml/        Section 5.2: SAML 2.0 test SP, model, configuration, runs, results
  msc-drawer-conformance-clients/     Section 5.3: Clients built on third-party OIDC libraries, runs, results
  msc-drawer-holdout/                 Section 5.2: manual traces, annotations, results
  msc-drawer-conformance-apps/        Section 5.4: unmodified applications and Node.js libraries as Clients
  msc-drawer-wire-mutations/          Section 5.2: mutation operators on the wire; passive scan of ZAP; precision/: blind annotation of the 120 reports (S3.6)
  msc-drawer-variants/                Section 5.4: legitimate variants of the login
  msc-drawer-checker-revision/        Section 5.4: revision of MSC Checker after the evaluation: changes, predictions,
                                      results, compare_versions.py
  msc-drawer-prospective/             Section 5.4: prospective test on four further unmodified applications:
                                      hypotheses committed before the runs, runs, results
  msc-drawer-known-cves/              Section 5.5 / S3.11: documented CVEs reproduced on unmodified third-party
                                      libraries (fastapi-sso, Authlib, python-social-auth), with the patched
                                      releases as controls; better-auth did not reproduce (reported in §5.5 and S3.11)
  msc-drawer-conformance-authentik-saml/  Section 5.5 / S3.11: documented SAML CVE (CVE-2026-94612) reproduced on
                                      the unmodified authentik Service Provider (2026.8.1 vs 2026.8.2)
  msc-drawer-standard-profile/        Section 5.4 / S3.12: the 220 recorded runs of the unmodified Clients rechecked
                                      with a profile limited to the mandatory requirements; predictions first
```

| Paper | What | Command (run from the folder) | Output |
|---|---|---|---|
| §6.2; Table S21 (first four rows); full model coefficients | user study: main model, robustness, paired test, feedback counts (`feedback.md`) | `msc-drawer-user-study`: `Rscript analysis/analysis.R` | `analysis/analysis_output.txt` |
| §6.2; Table S21 (subset rows) | question subsets, Q7–Q8 merged, random-slope test, session duration | `msc-drawer-user-study`: `Rscript analysis/sensitivity.R` | `analysis/sensitivity_output.txt`  |
| §6.2; Table S21 (last row), item exclusion | main model without question 1 on S2 and without question 3 | `msc-drawer-user-study`: `Rscript analysis/item_exclusion.R` | `analysis/item_exclusion_output.txt` |
| replication package only | grading consistency 700/720 | — | `msc-drawer-user-study/rubric.md` |
| §5.2; Table S7 (first six rows); S3.2 | 10 conforming runs, 27 operators × 10 = 270 mutated runs, 6 live scenarios, limit cases | `msc-drawer-conformance-keycloak`: `python3 evaluation/mutate.py && python3 evaluation/evaluate.py` | `evaluation/results.md`, `evaluation/report.json` |
| §5.2; S3.3 | vulnerable Keycloak 7: 6 scenarios × 5 runs | `msc-drawer-conformance-keycloak`: `python3 evaluation/mig_eval.py` | `evaluation/mig-results.md` |
| §5.2; S3.4, Table S6 | frozen model v1 on Dex: 5 scenarios × 5 runs | `msc-drawer-conformance-dex`: `python3 evaluate.py` | `results.md`, `report.json`, `model.sha256` |
| S3.4, replay | the 25 saved Dex runs checked again with the model of `model.sha256` | `msc-drawer-conformance-dex`: `python3 replay_frozen.py` | `replay-frozen-model.md` |
| §5.2, Table S7 | 9 live scenarios × 5 runs on Keycloak 26, reports vs observed outcome | `msc-drawer-conformance-keycloak`: `python3 evaluation/oracle_eval.py` (`--reuse` recomputes from `runs/oracle-*`) | `evaluation/oracle-results.md`, `evaluation/oracle-report.json` (per run: oracle and checker codes) |
| §5.2, Table S7 (browser-visible column) | the same 45 live runs per transport, checked on their browser-visible part | `msc-drawer-conformance-keycloak`: `python3 evaluation/live_channels.py` (add `--tls` for HTTPS) | `evaluation/live-channels.md`, `evaluation/live-channels-tls.md`, per-run `.json` |
| §5.2, capture fidelity (RQ1) | 380 reference messages: sender, receiver, protocol role | `msc-drawer-conformance-keycloak`: `python3 evaluation/fidelity_eval.py` | `evaluation/fidelity-results.md`, `evaluation/fidelity-report.json` (per run) |
| §5.2 (HTTPS) | the same 45 live runs over HTTPS, with TLS interception by the standalone proxy | `msc-drawer-conformance-keycloak`: see README, then `python3 evaluation/oracle_eval.py --tls && python3 evaluation/fidelity_eval.py --tls` | `evaluation/oracle-results-tls.md`, `evaluation/fidelity-results-tls.md` |
| §5.3, Table 2 | 316 traces: whole trace vs browser-visible part vs single-message baseline; 318 expected deviations of the profile, plus 10 coverage controls inside the ID Token | `msc-drawer-conformance-keycloak`: `python3 evaluation/channels_baseline.py` | `evaluation/channels-baseline.md`, `evaluation/channels-baseline.json` (per trace: expected and reported codes of the three checks) |
| §5.4; S3.7, concurrent logins | 20 captures of two recorded live runs interleaved by timestamp | `msc-drawer-conformance-keycloak`: `python3 evaluation/concurrency.py` (after `oracle_eval.py`) | `evaluation/concurrency-results.md`, `evaluation/concurrency-report.json` |
| §5.4; S3.7, adversarial sessions | six adversarial cases for the separation of sessions, five captures each, built from the live runs, with the session of every event compared with the expected one (`session_oracle.py`) | `msc-drawer-conformance-keycloak`: `python3 evaluation/adversarial_sessions.py` (after `oracle_eval.py`) | `evaluation/adversarial-sessions.md`, `evaluation/adversarial-sessions.json` |
| §5.2; S3.7, manual traces | three rounds of logins recorded by hand, annotated and committed before a single check with MSC Checker frozen for the round (round 1: a62743d, 2 traces; round 2: 672f470, 30; round 3: b3902f2, 30) | `msc-drawer-holdout`: `python3 evaluate.py round-N` (record with `capture.sh` or `agent/capture.sh`, annotate with `annotate.sh`) | `round-N/results.md`, `round-N/results.json`, `round-N/annotations.csv` |
| S3.5, deviations by rule | the 318 expected deviations by the rule of MSC Checker that reports them | `msc-drawer-conformance-keycloak`: `python3 evaluation/component_ablation.py` (after `channels_baseline.py`) | `evaluation/component-ablation.md` |
| §5.2 | OAuth 2.0: the 9 live scenarios × 5 runs with the test Client in OAuth mode | `msc-drawer-conformance-keycloak`: `python3 evaluation/oracle_eval.py --oauth` (`--reuse` recomputes from `runs/oracle-oauth-*`) | `evaluation/oracle-results-oauth.md`, `evaluation/oracle-report-oauth.json` |
| §5.3, Table 3 (first pair), Table S8 | 15 live scenarios × 5 runs with Clients built on Authlib, requests-oauthlib, and mozilla-django-oidc, reports vs Client log | `msc-drawer-conformance-clients`: `python3 evaluation/clients_eval.py` (`--reuse`); whole trace vs browser-visible part: `python3 evaluation/browser_view.py` |
| §5.2, Table S11 | SAML 2.0: 8 live scenarios × 5 runs, reports vs observed outcome | `msc-drawer-conformance-saml`: `python3 make_saml_clients.py && python3 oracle_eval.py` (`--reuse` recomputes from `runs/`) | `oracle-results.md`, `oracle-report.json` |
| §5.4, Table 3 (second pair); S3.10, Table S14 | prospective test: MSC Checker (commit `fcaa97d`), model and hypotheses frozen and committed before the runs (commit `2a03c36`); HedgeDoc, Vouch Proxy, Gatekeeper, traefik-forward-auth × 4 scenarios × 5 runs; report on the browser-visible part, computed after the runs | `msc-drawer-prospective`: `python3 evaluation/prospective_eval.py` (`--reuse` recomputes from `runs/`), then `python3 evaluation/browser_view.py` | `README.md` (hypotheses and results), `evaluation/prospective-results.md`, `evaluation/prospective-report.json` (per run), `evaluation/browser-view.md` |
| §5.5, Table 4; S3.11, Tables S15, S16, and S17 | known vulnerabilities on unmodified third-party code, MSC Checker (commit `fcaa97d`) and model frozen, digests and predictions P1–P3 committed and pushed before the runs. fastapi-sso 0.18.0 (CVE-2025-14546) vs the patched 0.19.0, 3 scenarios × 5 runs × 2 versions = 30 runs (Table S15); oracle = Keycloak event log. Authlib 1.6.5 (CVE-2025-68158) vs the patched 1.6.6, cache-backed state, 4 scenarios × 5 runs × 2 versions = 40 runs (Table S16); oracle = Keycloak event log. python-social-auth 6.1.1 (CVE-2026-115910, GHSA-h2r5-x5m7-3935) vs the patched 6.2.0, nonce in a table shared across sessions, authorization-code injection, 4 scenarios × 5 runs × 2 versions = 40 runs (Table S17); both releases exchange the code, so the oracle is whether the browser reached the application (back-channel nonce, model extended with T6 and C9). Reported in §5.5 and S3.11 as a reproduction that failed: better-auth 1.6.1/1.6.2 (GHSA-wxw3-q3m9-c3jr), 30 runs; with a database configured, the library keeps the state on the server and both releases reject a forged or removed state, so P1 and P2 hold in 20/30 and P3 in 30/30 | `msc-drawer-known-cves`: `python3 evaluation/cve_eval.py` (fastapi-sso); `python3 evaluation/authlib_eval.py` (Authlib); `python3 evaluation/social_auth_eval.py` (python-social-auth); `python3 evaluation/ba_eval.py --register` then `python3 evaluation/ba_eval.py` (better-auth) | `README.md`, `README-authlib.md`, `README-social-auth.md`, `README-better-auth.md`, `evaluation/cve-results.md`, `evaluation/cve-report.json`, `evaluation/authlib-results.md`, `evaluation/authlib-report.json`, `evaluation/socialauth-results.md`, `evaluation/socialauth-report.json`, `evaluation/ba-results.md`, `evaluation/ba-report.json` |
| §5.5, Table 4; S3.11, Table S18 | documented SAML CVE on an unmodified deployed Service Provider, MSC Checker (jar SHA-256 `b188ecdf…`) and model frozen, digests and predictions P1–P4 committed and pushed before the runs. authentik 2026.8.1 (CVE-2026-94612) vs the patched 2026.8.2, with `allow_idp_initiated` set, as a SAML Service Provider of Keycloak 26; 3 scenarios × 5 runs × 2 releases = 30 runs; oracle = whether the browser reached the application as the victim (T4). The vulnerable release accepts a signed Assertion not bound to its request (C3, C8); the fix rejects a foreign-SP Assertion (C8 separates the releases), but still accepts an unsolicited one addressed to it, which the passive C3 check flags on both | `msc-drawer-conformance-authentik-saml`: `docker compose --env-file .env up -d` and `docker compose -p ak82 --env-file .env.82 -f compose.82.yml up -d`, then `python3 authentik_setup.py` and `python3 make_authentik_clients.py` for each (set `AK_URL`), then `python3 oracle_eval.py` | `README-authentik.md`, `oracle-results.md`, `oracle-report.json` |
| §5.4 (RQ3); S3.12 | relaxed profile: the 220 recorded event logs of the eleven unmodified Clients rechecked, MSC Checker unchanged, with a profile that requires only what RFC 6749 and OIDC Core make mandatory; predictions S1–S3 committed and pushed before the recheck. Conforming logins reported: 45 of 55 with the strict profile, 10 of 55 with the standard one; S2 and S3 hold in 220 of 220 | `msc-drawer-standard-profile`: `python3 -I standard_profile_eval.py` | `standard-profile-results.md`, `standard-profile-report.json`, `models/` |
| §5.4 (RQ3); S3.12 | Endpoint List completed for Vouch Proxy and Gatekeeper: 2 Clients × 4 scenarios × 5 new runs on Keycloak 26.4.0, MSC Checker unchanged, predictions E1–E4 committed and pushed before the runs. With the relaxed profile no conforming login is reported (10 of 10); E3 and E4 hold in 40 of 40 | `msc-drawer-standard-profile`: `python3 -I endpoint_list_eval.py` (`--reuse` recomputes from the recorded runs) | `endpoint-list-results.md`, `endpoint-list-report.json`, `runs/` |
| §3.5, production deployment | one login on a production web application with a commercial identity provider, browser-visible check | `frontend/msc-logger-2`: `java -cp msc-logger-2.jar eu.fbk.msclogger.HarImport <config.json> <capture.har>`, then MSC Checker with `evaluation/reference-browser-only.json` without C1 | not released: the capture comes from a production system |
| §5.2, Fig. 5 | CSRF run on Keycloak 26 and its report | `frontend/msc-logger-2`: `java -cp msc-logger-2.jar eu.fbk.msclogger.conformance.Checker config/reference-oidc-code-confidential.json ../../docs/msc-drawer-conformance-keycloak/runs/fig-csrf/events.jsonl` | standard output (C3, C7); the chart is exported from the web app, session `kc-fig-csrf`: `docs/msc-drawer-conformance-keycloak/webapp/export_msc.sh kc-fig-csrf out.pdf` (Fig. 4: session `kc-figure`, run `runs/figure`) |

Recorded inputs: `msc-drawer-conformance-keycloak/runs/*/events.jsonl` (captured events; `runs/oracle-*/browser.log` holds
the requests of the browser driver and the outcome of the test Client), `msc-drawer-conformance-dex/runs/`, and
`msc-drawer-user-study/data/`. Test credentials are generated locally in `.env` and are never committed.

MSC Checker 7 (commit `5a64a47`) differs from MSC Checker 6 (commit `fcaa97d`, used for the runs above) only in the text of the report of C7, which names the events of the callback and of the token request; the codes are identical on the 1,667 recorded event logs (`docs/msc-drawer-checker-revision/c7-position`).
