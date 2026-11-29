# MSC Drawer: visual and automated conformance analysis of IdM protocol traces

Code, data, and evaluation material of the paper *MSC Drawer: Visual and Automated Conformance Analysis of Identity
Management Protocol Traces* (submitted to Computers & Security). MSC Drawer reconstructs a Message Sequence Chart (MSC)
of an OAuth 2.0 / OpenID Connect run from the HTTP messages captured on the browser and on the back channel of the
Client, labels each message with its protocol role, and checks the run against a reference model of the protocol.

The file [`docs/msc-drawer-replication.md`](docs/msc-drawer-replication.md) maps each table and figure of the paper to
the command and the output that regenerate it.

## Layout

```
frontend/
  msc-drawer/                         MSC Drawer web app: renders the MSC (used in the 2019 study and with MSC Logger 2)
  pentesting-tools/                   original MSC Logger (Burp extension), used in the 2019 study
  msc-logger-2/                       MSC Logger 2: capture, classification and enrichment, conformance checker, tests
    config/reference-oidc-code-confidential.json   reference model of the paper (Table 9)
docs/
  msc-drawer-replication.md           table/figure -> command -> output
  msc-drawer-user-study/              Section 6: data/ (anonymized answers), analysis/ (R scripts and outputs),
                                      rubric.md, study-material.md
  msc-drawer-conformance-keycloak/    Sections 7.2, 7.3, 7.5, 7.6: Keycloak 26 (docker-compose*.yml, tls/),
                                      mig-s1/ (vulnerable Keycloak 7), webapp/ (MSC Drawer web app), rp/ (test
                                      Client), drivers (run_scenario*.sh, verify_flow.py), runs/ (captured events),
                                      evaluation/ (scripts, expected deviations, results, per-run reports)
  msc-drawer-conformance-dex/         Section 7.4: frozen model v1, configuration, runs, results
```

## Requirements

- JDK 11 or later (MSC Logger 2 and the checker have no external dependencies)
- Python 3.9 or later (evaluation scripts, standard library only)
- Docker (Keycloak, Dex, and the MSC Drawer web app)
- R with `lme4` for the user-study analyses (versions in `docs/msc-drawer-user-study/analysis/sessionInfo.txt`)

## Quick start

Build MSC Logger 2 and run its tests, then check a recorded run against the reference model (the CSRF run of Fig. 7):

```
cd frontend/msc-logger-2 && ./build.sh
java -cp msc-logger-2.jar eu.fbk.msclogger.conformance.Checker \
     config/reference-oidc-code-confidential.json \
     ../../docs/msc-drawer-conformance-keycloak/runs/fig-csrf/events.jsonl
```

Recompute the results of the paper from the recorded runs, without new captures:

```
cd docs/msc-drawer-conformance-keycloak
python3 evaluation/mutate.py && python3 evaluation/evaluate.py        # Table 10
python3 evaluation/oracle_eval.py --reuse                             # Table 12 (add --tls for HTTPS)
python3 evaluation/fidelity_eval.py                                   # capture fidelity (add --tls for HTTPS)
python3 evaluation/channels_baseline.py                               # Table 13
cd ../msc-drawer-user-study && Rscript analysis/analysis.R && Rscript analysis/sensitivity.R   # Tables 6-7, Fig. 6
```

New live runs need the deployments: see [`docs/msc-drawer-conformance-keycloak/README.md`](docs/msc-drawer-conformance-keycloak/README.md)
and [`docs/msc-drawer-conformance-dex/README.md`](docs/msc-drawer-conformance-dex/README.md). Test credentials are
generated locally in `.env` and are never committed; the released event logs come from test deployments with test
users and secrets.

## Components

- [MSC Logger 2](frontend/msc-logger-2/README.md): standalone proxy (HTTP, and HTTPS with a test certificate) or Burp
  extension, one listener per sending actor; configuration format; reference model and checker output.
- [MSC Drawer web app](docs/msc-drawer.md) and [original MSC Logger](docs/msc-logger.md).
- [User study](docs/msc-drawer-user-study/README.md): data, analyses, questions, and rubric of the 2019 study.

The rest of the repository (dashboard, pentesting plugins, STIX visualizer, vulnerable deployments) belongs to the
Micro-Id-Gym toolkit and is not needed to reproduce the paper.

## License
Copyright 2019-2020, Fondazione Bruno Kessler

Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at

```
http://www.apache.org/licenses/LICENSE-2.0
```

Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions and limitations under the License.

Developed within [Security & Trust](https://stfbk.github.io/) Research Unit at [Fondazione Bruno Kessler](https://www.fbk.eu/en/) (Italy)
