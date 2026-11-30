# MSC Drawer paper: replication manifest

Each result of the paper *MSC Drawer: Visual and Automated Conformance Analysis of Identity Management Protocol
Traces* (Computers & Security submission), with the command that regenerates it and its output. Paths are relative to
`docs/`. The checker is `frontend/msc-logger-2/msc-logger-2.jar` (build with `./build.sh`, JDK 11+); the R analyses need
R with `lme4` (versions in `msc-drawer-user-study/analysis/sessionInfo.txt`).

Layout of the material (paths relative to the repository root):

```
frontend/
  msc-drawer/                         MSC Drawer web app (original, used in the 2019 study; renders the current events too)
  pentesting-tools/                   original MSC Logger (Burp extension, 2019 study)
  msc-logger-2/                       current MSC Logger: capture, Phases 1-2, conformance checker (Phase 4), tests
    config/reference-oidc-code-confidential.json   reference model of the paper (Table 8)
docs/
  msc-drawer-user-study/              Section 6: data/ (anonymized answers), analysis/ (R scripts and outputs),
                                      rubric.md, study-material.md
  msc-drawer-conformance-keycloak/    Sections 7.2, 7.3, 7.5, 7.6: Keycloak 26 (docker-compose*.yml, tls/),
                                      mig-s1/ (vulnerable Keycloak 7), webapp/ (MSC Drawer web app), rp/ (test
                                      Client), drivers (run_scenario*.sh, verify_flow.py), runs/ (captured events),
                                      evaluation/ (scripts, expected deviations, results, per-run reports)
  msc-drawer-conformance-dex/         Section 7.4: frozen model v1, configuration, runs, results
```

| Paper | What | Command (run from the folder) | Output |
|---|---|---|---|
| §6.4, Tables 6–7 (first eight rows of Table 7) | user study: main model, robustness, paired test, feedback counts (`feedback.md`) | `msc-drawer-user-study`: `Rscript analysis/analysis.R` | `analysis/analysis_output.txt` |
| §6.4, Table 7 (subset rows), durations | question subsets, Q7–Q8 merged, random-slope test, session duration | `msc-drawer-user-study`: `Rscript analysis/sensitivity.R` | `analysis/sensitivity_output.txt` (Fig. 6 plots the Table 7 values) |
| §6.4, item exclusion | main model without question 1 on S2 and without question 3 | `msc-drawer-user-study`: `Rscript analysis/item_exclusion.R` | `analysis/item_exclusion_output.txt` |
| §6.3 | grading consistency 700/720 | — | `msc-drawer-user-study/rubric.md` |
| §7.2, Table 9 | 10 conforming runs, 27 operators × 10 = 270 mutated runs, 6 live scenarios, limit cases | `msc-drawer-conformance-keycloak`: `python3 evaluation/mutate.py && python3 evaluation/evaluate.py` | `evaluation/results.md`, `evaluation/report.json` |
| §7.3 | vulnerable Keycloak 7: 6 scenarios × 5 runs | `msc-drawer-conformance-keycloak`: `python3 evaluation/mig_eval.py` | `evaluation/mig-results.md` |
| §7.4, Table 10 | frozen model v1 on Dex: 5 scenarios × 5 runs | `msc-drawer-conformance-dex`: `python3 evaluate.py` | `results.md`, `report.json`, `model.sha256` |
| §7.4, replay | the 25 saved Dex runs checked again with the model of `model.sha256` | `msc-drawer-conformance-dex`: `python3 replay_frozen.py` | `replay-frozen-model.md` |
| §7.5, Table 11 | 9 live scenarios × 5 runs on Keycloak 26, reports vs observed outcome | `msc-drawer-conformance-keycloak`: `python3 evaluation/oracle_eval.py` (`--reuse` recomputes from `runs/oracle-*`) | `evaluation/oracle-results.md`, `evaluation/oracle-report.json` (per run: oracle and checker codes) |
| §7.5, Table 11 (browser-visible column) | the same 45 live runs per transport, checked on their browser-visible part | `msc-drawer-conformance-keycloak`: `python3 evaluation/live_channels.py` (add `--tls` for HTTPS) | `evaluation/live-channels.md`, `evaluation/live-channels-tls.md`, per-run `.json` |
| §7.5, capture fidelity (RQ1) | 380 reference messages: sender, receiver, protocol role | `msc-drawer-conformance-keycloak`: `python3 evaluation/fidelity_eval.py` | `evaluation/fidelity-results.md`, `evaluation/fidelity-report.json` (per run) |
| §7.5 (HTTPS) | the same 45 live runs over HTTPS, with TLS interception by the standalone proxy | `msc-drawer-conformance-keycloak`: see README, then `python3 evaluation/oracle_eval.py --tls && python3 evaluation/fidelity_eval.py --tls` | `evaluation/oracle-results-tls.md`, `evaluation/fidelity-results-tls.md` |
| §7.5, Table 12 | 316 traces: whole trace vs browser-visible part vs single-message baseline; 318 expected deviations of the profile, plus 10 coverage controls inside the ID Token | `msc-drawer-conformance-keycloak`: `python3 evaluation/channels_baseline.py` | `evaluation/channels-baseline.md`, `evaluation/channels-baseline.json` (per trace: expected and reported codes of the three checks) |
| §7.6, concurrent logins | 20 captures of two recorded live runs interleaved by timestamp | `msc-drawer-conformance-keycloak`: `python3 evaluation/concurrency.py` (after `oracle_eval.py`) | `evaluation/concurrency-results.md`, `evaluation/concurrency-report.json` |
| §7.6, adversarial sessions | six adversarial cases for the separation of sessions, five captures each, built from the live runs, with the session of every event compared with the expected one (`session_oracle.py`) | `msc-drawer-conformance-keycloak`: `python3 evaluation/adversarial_sessions.py` (after `oracle_eval.py`) | `evaluation/adversarial-sessions.md`, `evaluation/adversarial-sessions.json` |
| §7.6, manual traces | three rounds of logins recorded by hand, annotated and committed before a single check with the checker frozen for the round (round 1: a62743d, 2 traces; round 2: 672f470, 30; round 3: b3902f2, 30) | `msc-drawer-holdout`: `python3 evaluate.py round-N` (record with `capture.sh` or `agent/capture.sh`, annotate with `annotate.sh`) | `round-N/results.md`, `round-N/results.json`, `round-N/annotations.csv` |
| §7.5, deviations by rule | the 318 expected deviations by the rule of the checker that reports them | `msc-drawer-conformance-keycloak`: `python3 evaluation/component_ablation.py` (after `channels_baseline.py`) | `evaluation/component-ablation.md` |
| §7.2, Fig. 6 | CSRF run on Keycloak 26 and its report | `frontend/msc-logger-2`: `java -cp msc-logger-2.jar eu.fbk.msclogger.conformance.Checker config/reference-oidc-code-confidential.json ../../docs/msc-drawer-conformance-keycloak/runs/fig-csrf/events.jsonl` | standard output (C3, C7); the chart is the web app rendering of the same events |

Recorded inputs: `msc-drawer-conformance-keycloak/runs/*/events.jsonl` (captured events; `runs/oracle-*/browser.log` holds
the requests of the browser driver and the outcome of the test Client), `msc-drawer-conformance-dex/runs/`, and
`msc-drawer-user-study/data/`. Test credentials are generated locally in `.env` and are never committed.
