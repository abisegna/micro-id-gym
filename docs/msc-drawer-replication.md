# MSC Drawer paper: replication manifest

Each result of the paper *MSC Drawer: Visual and Automated Conformance Analysis of Identity Management Protocol
Traces* (Computers & Security submission), with the command that regenerates it and its output. Paths are relative to
`docs/`. The checker is `frontend/msc-logger-2/msc-logger-2.jar` (build with `./build.sh`, JDK 11+); the R analyses need
R with `lme4` (versions in `msc-drawer-user-study/analysis/sessionInfo.txt`).

| Paper | What | Command (run from the folder) | Output |
|---|---|---|---|
| §6.4, Tables 5–6 (first eight rows) | user study: main model, robustness, paired test, feedback | `msc-drawer-user-study`: `Rscript analysis/analysis.R` | `analysis/analysis_output.txt` |
| §6.4, Table 6 (subset rows), Fig. 6, durations | question subsets, Q7–Q8 merged, random-slope test, session duration | `msc-drawer-user-study`: `Rscript analysis/sensitivity.R` | `analysis/sensitivity_output.txt` (Fig. 6 plots the Table 6 values) |
| §6.3 | grading consistency 700/720 | — | `msc-drawer-user-study/rubric.md` |
| §7.2, Table 9 | 10 conforming runs, 27 operators × 10 = 270 mutated runs, 6 live scenarios, limit cases | `msc-drawer-conformance-keycloak`: `python3 evaluation/mutate.py && python3 evaluation/evaluate.py` | `evaluation/results.md`, `evaluation/report.json` |
| §7.3 | vulnerable Keycloak 7: 6 scenarios × 5 runs | `msc-drawer-conformance-keycloak`: `python3 evaluation/mig_eval.py` | `evaluation/mig-results.md` |
| §7.4, Table 10 | frozen model v1 on Dex: 5 scenarios × 5 runs | `msc-drawer-conformance-dex`: `python3 evaluate.py` | `results.md`, `report.json`, `model.sha256` |
| §7.5, Table 11 | 9 live scenarios × 5 runs on Keycloak 26, reports vs observed outcome | `msc-drawer-conformance-keycloak`: `python3 evaluation/oracle_eval.py` (`--reuse` recomputes from `runs/oracle-*`) | `evaluation/oracle-results.md`, `evaluation/oracle-report.json` (per run: oracle and checker codes) |
| §7.5, capture fidelity | 380 reference messages: sender, receiver, protocol role | `msc-drawer-conformance-keycloak`: `python3 evaluation/fidelity_eval.py` | `evaluation/fidelity-results.md`, `evaluation/fidelity-report.json` (per run) |
| §7.5 (HTTPS) | the same 45 live runs over HTTPS, with TLS interception by the standalone proxy | `msc-drawer-conformance-keycloak`: see README, then `python3 evaluation/oracle_eval.py --tls && python3 evaluation/fidelity_eval.py --tls` | `evaluation/oracle-results-tls.md`, `evaluation/fidelity-results-tls.md` |
| §7.5, Table 12 | 316 traces: whole trace vs browser-visible part vs single-message baseline; 318 expected deviations of the profile, plus 10 coverage controls inside the ID Token | `msc-drawer-conformance-keycloak`: `python3 evaluation/channels_baseline.py` | `evaluation/channels-baseline.md`, `evaluation/channels-baseline.json` (per trace: expected and reported codes of the three checks) |
| §7.5, Fig. 7 | CSRF run on Keycloak 26 and its report | `frontend/msc-logger-2`: `java -cp msc-logger-2.jar eu.fbk.msclogger.conformance.Checker config/reference-oidc-code-confidential.json ../../docs/msc-drawer-conformance-keycloak/runs/fig-csrf/events.jsonl` | standard output (C3, C7); the chart is the web app rendering of the same events |

Recorded inputs: `msc-drawer-conformance-keycloak/runs/*/events.jsonl` (captured events; `runs/oracle-*/browser.log` holds
the requests of the browser driver and the outcome of the test Client), `msc-drawer-conformance-dex/runs/`, and
`msc-drawer-user-study/data/`. Test credentials are generated locally in `.env` and are never committed.
