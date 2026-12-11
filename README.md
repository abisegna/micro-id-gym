# MSC Drawer: passive conformance testing of identity management protocols

Code, data, and evaluation material of the paper *MSC Drawer: Passive Conformance Testing of Identity Management
Protocols* (submitted to Computers & Security). MSC Drawer reconstructs a Message Sequence Chart (MSC)
of an OAuth 2.0 / OpenID Connect run from the HTTP messages captured on the browser and on the back channel of the
Client, labels each message with its protocol role, and checks the run against a reference model of the protocol.

The file [`docs/msc-drawer-replication.md`](docs/msc-drawer-replication.md) maps each table and figure of the paper to
the command and the output that regenerate it.

## Layout

```
frontend/
  msc-drawer/                         MSC Drawer web app: renders the MSC (used in the 2019 study and with MSC Logger 2)
  pentesting-tools/                   original MSC Logger (Burp extension), used in the 2019 study
  msc-logger-2/                       MSC Logger 2: capture, classification and enrichment, MSC Checker, tests
    config/reference-oidc-code-confidential.json   reference model of the paper (Table 1)
docs/
  msc-drawer-replication.md           table/figure -> command -> output
  msc-drawer-user-study/              Section 6: data/ (anonymized answers), analysis/ (R scripts and outputs),
                                      rubric.md, study-material.md
  msc-drawer-conformance-keycloak/    Sections 5.2-5.4: Keycloak 26 (docker-compose*.yml, tls/),
                                      mig-s1/ (vulnerable Keycloak 7), webapp/ (MSC Drawer web app), rp/ (test
                                      Client), drivers (run_scenario*.sh, verify_flow.py), runs/ (captured events),
                                      evaluation/ (scripts, expected deviations, results, per-run reports)
  msc-drawer-conformance-dex/         Section 5.2: frozen model v1, configuration, runs, results
```

## Requirements

- JDK 11 or later (MSC Logger 2 and MSC Checker have no external dependencies)
- Python 3.9 or later (evaluation scripts, standard library only)
- Docker (Keycloak, Dex, and the MSC Drawer web app)
- R with `lme4` for the user-study analyses (versions in `docs/msc-drawer-user-study/analysis/sessionInfo.txt`)

## Quick start

Build MSC Logger 2 and run its tests, then check a recorded run against the reference model (the CSRF run of Fig. 5):

```
cd frontend/msc-logger-2 && ./build.sh
java -cp msc-logger-2.jar eu.fbk.msclogger.conformance.Checker \
     config/reference-oidc-code-confidential.json \
     ../../docs/msc-drawer-conformance-keycloak/runs/fig-csrf/events.jsonl
```

Recompute the results of the paper from the recorded runs, without new captures:

```
cd docs/msc-drawer-conformance-keycloak
python3 evaluation/mutate.py && python3 evaluation/evaluate.py        # Section 5.2
python3 evaluation/oracle_eval.py --reuse                             # Table S7 (add --tls for HTTPS)
python3 evaluation/fidelity_eval.py                                   # capture fidelity (add --tls for HTTPS)
python3 evaluation/channels_baseline.py                               # Table 2
cd ../msc-drawer-user-study && Rscript analysis/analysis.R && Rscript analysis/sensitivity.R   # Section 6, Table S21
```

New live runs need the deployments: see [`docs/msc-drawer-conformance-keycloak/README.md`](docs/msc-drawer-conformance-keycloak/README.md)
and [`docs/msc-drawer-conformance-dex/README.md`](docs/msc-drawer-conformance-dex/README.md). Test credentials are
generated locally in `.env` and are never committed; the released event logs come from test deployments with test
users and secrets.

## Protocol CVEs of 2025-2026: Client/SP and IdP side

MSC Drawer was run on every protocol-level vulnerability (OAuth 2.0, OpenID Connect, SAML) published in the GitHub
Advisory Database between January 2025 and December 2026 whose affected and fixed releases can be deployed locally:
14 on the Client/SP side and 15 on the IdP side. Each case runs the affected and the fixed release, 5 attack runs and
5 conforming logins each, through the MSC Logger proxy; MSC Checker reports the violated requirement. One jar
(`docs/msc-drawer-idp/tools/msc-logger-v3.jar`) is used for both sides: on the Client/SP captures it gives the same
verdicts as the Client-side jar in all 560 run checks (`docs/msc-drawer-unseen/evaluation/recheck_unified.py`).

![MSC Drawer on an attack run against Authorizer 2.0.1 (CVE-2026-54072)](docs/msc-drawer-full-coverage/screenshot/authorizer-54072-attack.png)

*Attack run on Authorizer 2.0.1 (CVE-2026-54072). Left: the MSC drawn by MSC Drawer from the capture; the
authorization request carries an unregistered `redirect_uri` and the IdP sends the tokens there. Right: the MSC
Checker report of the same capture (requirements C1 and I1 violated). Regenerate with
`docs/msc-drawer-full-coverage/screenshot/make_screenshot.py`.*

| Side | Protocol | Cases | Requirement violated on the affected release | Affected / fixed |
|---|---|---|---|---|
| Client | OIDC / OAuth | fastapi-users, Authlib (state cache, nonce), roadiz, Airflow, Mattermost, Feathers, Auth.js, Vikunja | C7, C9, C21, C23, C26, C27 | 5/5 · 0/5 each |
| SP | SAML | GPUStack, lightsaml, SimpleSAMLphp, simplesamlphp/saml2 (2 Artifact CVEs) | C21, C23 | 5/5 · 0/5 each |
| IdP | OIDC / OAuth | Pocket ID (3), Tinyauth, Authorizer, Authlib server (3), Spring Authorization Server, node-oauth2-server, better-auth, Backstage, Medplum | I1, I3, I5, I7, I13 | 5/5 · 0/5 each |
| IdP | SAML | Admidio (2) | I1, I11 | 5/5 · 0/5 each |

Per-case results: `docs/msc-drawer-unseen/RESULTS.md` and `evaluation/*-results-v2.md` (Client/SP),
`docs/msc-drawer-idp/evaluation/*-results.md` (IdP). Case list, requirements and predictions:
`docs/msc-drawer-full-coverage/` (`PROTOCOL.md`, `PREDICTIONS.md`, `PREDICTIONS-IDP.md`, `FROZEN-v2.json`,
`FROZEN-v3.json`).

Comparison with other tools on the same releases (a tool detects a CVE when the verdict of one of its tests about the
flaw differs between the affected and the fixed release; n.a. cases excluded):

| Tool | Tests | Detected / applicable |
|---|---|---|
| MSC Drawer | Clients/SPs and IdPs; OAuth, OIDC, SAML | 34 / 34 |
| MoScan | OAuth/OIDC Clients | 5 / 13 |
| PrOfESSOS | OIDC Clients | 5 / 12 |
| OpenID Foundation Conformance Suite 5.3.5 | OIDC Clients (RP plan) and IdPs (OP plans) | 0 / 23 |
| OAuch | OAuth/OIDC IdPs | 3 / 13 |

None of the four tools tests SAML (8 of the 34 CVEs). The other tools generate their own test runs; MSC Drawer checked
recorded runs of the attack of each advisory, and most of its requirements were written after reading the advisories.
Full table: `docs/msc-drawer-full-coverage/FINAL-TABLE.md`; per-tool results and raw outputs:
`docs/msc-drawer-related-tools/` (`CLIENT-RESULTS.md`, `CLIENT-OIDF-RESULTS.md`, `IDP-RESULTS.md`).

### Running the CVE evaluation

Requirements: macOS or Linux, JDK 11 or later, Python 3.12, Docker, Node.js 22 for the Node-based IdPs (path in the
`NODE` variable), about 15 GB of free disk.
No credential is stored in the repository: every test password and client secret is read from two environment
variables that you choose (use a password with upper and lower case letters, a digit and a symbol; some applications
enforce it):

```
export MSC_TEST_PASSWORD='<a test password of your choice>'
export MSC_TEST_SECRET='<a random string, e.g. from: openssl rand -hex 24>'
```

1. Keycloak 26.4 (identity provider of the Client/SP cases) on `http://localhost:8080`, realm `msc-study`:

   ```
   cd docs/msc-drawer-conformance-keycloak && cp .env.example .env && python3 make_realm.py && docker compose up -d
   ```

2. Python environment of the browser driver and of the test Clients:

   ```
   cd docs/msc-drawer-conformance-clients
   python3.12 -m venv .venv && .venv/bin/pip install authlib flask requests requests-oauthlib django mozilla-django-oidc
   ```

3. Client/SP side (each script starts the affected and the fixed release, the MSC Logger on ports 8081/8082, runs
   5 attack and 5 conforming logins per release, and prints the summary):

   ```
   cd docs/msc-drawer-unseen
   MSC_PROFILE=v2 python3 evaluation/fastapi_users_eval.py      # likewise: authlib_cache, authlib_nonce, roadiz,
                                                                 # airflow, mattermost, feathers, nextauth, vikunja,
                                                                 # gpustack, lightsaml, simplesamlphp, saml_artifact
   ```

4. IdP side (the scripts start the IdP releases themselves; Docker images, Maven, npm packages, Python
   environments and the Playwright browser of the SPA-based IdPs are fetched into `docs/msc-drawer-idp/.deps/`, which is not versioned):

   ```
   cd docs/msc-drawer-idp
   ../msc-drawer-conformance-clients/.venv/bin/python evaluation/authorizer_eval.py   # likewise: authlib_as, spring_as,
                       # node_oauth2_server, better_auth_oauth_provider, backstage_as, pocketid, tinyauth, admidio, medplum_as
   bash evaluation/run_all_v3.sh                                                      # all 15, in two parallel lanes
   ```

5. Recompute the verdicts from the recorded runs, without new captures:

   ```
   cd docs/msc-drawer-unseen && python3 evaluation/recheck_unified.py           # Client/SP, 560 checks
   cd docs/msc-drawer-idp && python3 evaluation/recheck_redacted.py             # IdP side
   ```

6. See the MSC live: start the MSC Drawer web app (`docs/msc-drawer-conformance-keycloak/webapp`,
   `docker compose up -d --build`, then `http://localhost:5001`) and set `webapp` in the MSC Logger configuration;
   each captured message is drawn as it arrives.

Recorded runs are redacted: authorization codes, tokens, cookies and secrets are replaced by `redacted:` and the first
16 hex digits of their SHA-256, so equal values stay equal and the verdicts are unchanged.

## Components

- [MSC Logger 2](frontend/msc-logger-2/README.md): standalone proxy (HTTP, and HTTPS with a test certificate) or Burp
  extension, one listener per sending actor; configuration format; reference model and MSC Checker output.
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

Developed within Cybersecurity Center at [Fondazione Bruno Kessler](https://www.fbk.eu/en/) (Italy)
