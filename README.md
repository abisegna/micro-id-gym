# MSC Drawer

MSC Drawer is the part of the Micro-Id-Gym tool that detects protocol implementation vulnerabilities of Identity
Management protocols (OAuth 2.0, OpenID Connect, SAML 2.0) by passive conformance testing.

From one recorded login it captures the browser traffic and the server-to-server messages between Client and
Identity Provider (IdP), draws the login as a Message Sequence Chart (MSC), and reports which requirements of a
declared profile the run violates, in which message, and by which party.

This repository contains the code and the evaluation material of the paper *Detecting Identity Management Protocol
Implementation Vulnerabilities by Passive Conformance Testing*.

Developed at the Center for Cybersecurity, [Fondazione Bruno Kessler](https://www.fbk.eu/en/) (Italy).

![MSC Drawer on an attack run against Authorizer 2.0.1 (CVE-2026-54072)](docs/msc-drawer-full-coverage/screenshot/authorizer-54072-attack.png)

*Attack run on Authorizer 2.0.1 (CVE-2026-54072). Left: the MSC of the recorded login; the authorization request
carries a redirection URI that is not registered, and the IdP sends its response there. Right: the report, with the
violated requirements.*

## Result

MSC Drawer was run on 36 vulnerabilities of Clients and IdPs, each reproduced on its affected and on its fixed
release. For all 36, a requirement of the profile is violated on the affected release and not on the fixed one.

| Tool | What it tests | Detected / applicable |
|---|---|---|
| MSC Drawer | Clients and IdPs; OAuth, OpenID Connect, SAML | 36 / 36 |
| MoScan | OAuth and OpenID Connect Clients | 5 / 13 |
| PrOfESSOS | OpenID Connect Clients | 5 / 12 |
| OpenID Foundation Conformance Suite 5.3.5 | OpenID Connect Clients and IdPs | 0 / 23 |
| OAuch | OAuth and OpenID Connect IdPs | 3 / 13 |

The full table, one row per vulnerability, is in
[`docs/msc-drawer-full-coverage/FINAL-TABLE.md`](docs/msc-drawer-full-coverage/FINAL-TABLE.md).

## Repository

| Path | Content |
|---|---|
| `frontend/msc-logger-2/` | MSC Logger: the proxy that records a login, and the Checker that reports the violated requirements |
| `frontend/msc-drawer/` | MSC Web App: draws the MSC of a recorded login |
| `docs/msc-drawer-unseen/` | 14 Client vulnerabilities: deployments, attack scripts, recorded runs, reports |
| `docs/msc-drawer-related-tools/spid-cie/` | 2 Client vulnerabilities of SAML (SPID and CIE libraries for ASP.NET Core): models, recorded runs, reports |
| `docs/msc-drawer-idp/` | the 15 IdP vulnerabilities: deployments, attack scripts, recorded runs, reports |
| `docs/msc-drawer-known-cves/` | the 5 development cases (fastapi-sso, Authlib, better-auth, python-social-auth, authentik) |
| `docs/msc-drawer-related-tools/` | runs of MoScan, PrOfESSOS, the OpenID Foundation Conformance Suite, and OAuch on the same releases |
| `docs/msc-drawer-full-coverage/` | selection of the vulnerabilities, requirements, and final table |
| `docs/msc-drawer-conformance-keycloak/` | Keycloak deployment used as IdP of the Client cases; test Client; evaluation of the reports |
| other `docs/msc-drawer-*` directories | conforming logins of unmodified software and the other measurements of the paper |

The remaining directories (`backend/`, `dashboard/`, the other folders of `frontend/`) belong to the rest of
Micro-Id-Gym and are not needed here.

## Requirements

- macOS or Linux, Docker, about 15 GB of free disk
- JDK 11 or later
- Python 3.12
- Node.js 22 (only for the IdPs written in Node.js)

No credential is stored in the repository. The test password and the client secret are read from two environment
variables that you choose:

```
export MSC_TEST_PASSWORD='<a test password: upper and lower case letters, a digit, a symbol>'
export MSC_TEST_SECRET='<a random string, for example from: openssl rand -hex 24>'
```

## Check a recorded login (no deployment needed)

Build the MSC Logger and check a recorded attack run against the reference model:

```
cd frontend/msc-logger-2 && ./build.sh
java -cp msc-logger-2.jar eu.fbk.msclogger.conformance.Checker \
     config/reference-oidc-code-confidential.json \
     ../../docs/msc-drawer-conformance-keycloak/runs/fig-csrf/events.jsonl
```

The output lists the violated requirements, each with its message.

Recompute the reports of all the recorded runs of 29 vulnerabilities of the screening:

```
cd docs/msc-drawer-unseen && python3 evaluation/recheck_unified.py     # Clients
cd docs/msc-drawer-idp && python3 evaluation/recheck_redacted.py       # IdPs
```

## Reproduce a scenario

Each script deploys the affected and the fixed release, starts the MSC Logger, records five conforming logins and
five attack runs on each release, and prints the requirement violated in each run.

**1. Set up (once)**

```
cd docs/msc-drawer-conformance-keycloak
cp .env.example .env && python3 make_realm.py && docker compose up -d      # Keycloak on http://localhost:8080

cd ../msc-drawer-conformance-clients
python3.12 -m venv .venv
.venv/bin/pip install authlib flask requests requests-oauthlib django mozilla-django-oidc
```

**2. A Client vulnerability**

```
cd docs/msc-drawer-unseen
MSC_PROFILE=v2 python3 evaluation/fastapi_users_eval.py
```

| Script in `docs/msc-drawer-unseen/evaluation/` | Client | Protocol |
|---|---|---|
| `fastapi_users_eval.py` | fastapi-users | OpenID Connect |
| `authlib_cache_eval.py`, `authlib_nonce_eval.py` | Authlib (two vulnerabilities) | OpenID Connect |
| `roadiz_eval.py` | roadiz/openid | OpenID Connect |
| `airflow_eval.py` | Airflow Keycloak provider | OpenID Connect |
| `mattermost_eval.py` | Mattermost | OpenID Connect |
| `feathers_eval.py` | Feathers | OAuth |
| `nextauth_eval.py` | Auth.js | OpenID Connect |
| `vikunja_eval.py` | Vikunja | OpenID Connect |
| `gpustack_eval.py` | GPUStack | SAML |
| `lightsaml_eval.py` | lightsaml | SAML |
| `simplesamlphp_eval.py` | SimpleSAMLphp | SAML |
| `saml_artifact_eval.py` | simplesamlphp/saml2 (two vulnerabilities) | SAML |

**3. An IdP vulnerability**

```
cd docs/msc-drawer-idp
../msc-drawer-conformance-clients/.venv/bin/python evaluation/authorizer_eval.py
```

| Script in `docs/msc-drawer-idp/evaluation/` | IdP |
|---|---|
| `pocketid_eval.py` | Pocket ID (three vulnerabilities) |
| `tinyauth_eval.py` | Tinyauth |
| `authorizer_eval.py` | Authorizer |
| `admidio_eval.py` | Admidio (two vulnerabilities, SAML) |
| `authlib_as_eval.py` | Authlib server (three vulnerabilities) |
| `spring_as_eval.py` | Spring Authorization Server |
| `node_oauth2_server_eval.py` | node-oauth2-server |
| `better_auth_oauth_provider_eval.py` | better-auth OAuth provider |
| `backstage_as_eval.py` | Backstage |
| `medplum_as_eval.py` | Medplum |

`bash evaluation/run_all_v3.sh` runs all the IdP scenarios.

**4. The development cases and the other tools**

See [`docs/msc-drawer-known-cves/README.md`](docs/msc-drawer-known-cves/README.md) and
[`docs/msc-drawer-related-tools/README.md`](docs/msc-drawer-related-tools/README.md).

**5. See the MSC**

```
cd docs/msc-drawer-conformance-keycloak/webapp && docker compose up -d --build
```

Open `http://localhost:5001`: each message of the login is drawn as the MSC Logger records it.

## Recorded runs

The recorded runs are redacted: authorization codes, tokens, cookies, and secrets are replaced by `redacted:` and the
first 16 hex digits of their SHA-256, so equal values stay equal and the reports do not change.

## License

Copyright 2019-2026, Fondazione Bruno Kessler

Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
specific language governing permissions and limitations under the License.
