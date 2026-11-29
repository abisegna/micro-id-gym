This repository has been migrated to a new URL. Please visit the following link for the latest updates: [new URL](https://github.com/stfbk/mig).

# Micro-Id-Gym (MIG)

## MSC Drawer paper (Computers & Security submission)

The material of the paper *MSC Drawer: Visual and Automated Conformance Analysis of Identity Management Protocol Traces* is on this branch (`msc-logger-2`). Start from the manifest [`docs/msc-drawer-replication.md`](docs/msc-drawer-replication.md), which maps each table and figure to the command and the output that regenerate it. Layout:

```
frontend/
  msc-drawer/                         MSC Drawer web app (original, used in the 2019 study; renders the current events too)
  pentesting-tools/                   original MSC Logger (Burp extension, 2019 study)
  msc-logger-2/                       current MSC Logger: capture, Phases 1-2, conformance checker (Phase 4), tests
    config/reference-oidc-code-confidential.json   reference model of the paper (Table 9)
docs/
  msc-drawer-replication.md           manifest: each table and figure -> command -> output
  msc-drawer-user-study/              Section 6: data/ (anonymized answers), analysis/ (R scripts and outputs),
                                      rubric.md, study-material.md
  msc-drawer-conformance-keycloak/    Sections 7.2, 7.3, 7.5, 7.6: Keycloak 26 (docker-compose*.yml, tls/),
                                      mig-s1/ (vulnerable Keycloak 7), webapp/ (MSC Drawer web app), rp/ (test
                                      Client), drivers (run_scenario*.sh, verify_flow.py), runs/ (captured events),
                                      evaluation/ (scripts, expected deviations, results, per-run reports)
  msc-drawer-conformance-dex/         Section 7.4: frozen model v1, configuration, runs, results
```

Test credentials are generated locally in `.env` and are never committed.


Micro-Id-Gym (MIG) aims to assist system administrators and testers in the deployment and pen-testing of IdM protocol instances.

## Features

- Setup and deploy a custom SSO solution based on SAML and OIDC/OAuth
- Run automated tests to discover vulnerabilities in the implementation of SSO based on SAML and OIDC/OAuth
- Graphically represents the authentication flow as message sequence chart and deeply inspect it
- Access Cyber Threat Intelligence (CTI) information to assess how a vulnerability can be exploited and how severe it is

## Dependencies

To be able to run MIG framework you will need to install:
- [NodeJs](https://nodejs.org/en/download/)
- [Java](https://www.java.com/it/download/)
- a browser (Chrome, Firefox)
- [Docker](https://docs.docker.com/get-docker/)


## Download

You can download MIG framework by cloning this git repository:

```
git clone https://github.com/stfbk/micro-id-gym/
```


## Usage

Open a new terminal, reach the dashboard folder and install the necessary packages with the command:

```
npm install
```

Run then the dashboard with the command:

```
node app
```
Visit `localhost:2020` to start using MIG framework webapp.
A dashboard for the configuration is presented. Here you can customize the ports where the System Under Test (SUT) and the tools will run.
At the end of the configuration, click on the button *Download scenario and tools* to generate a folder with the customized SUT and tools.
Following the instructions provided by the webapp and available also in the `README` file inside the folder, you can run the testing environment.

The instructions to use the frontend components are available at the following links: <br>
**MSC Drawer:**
- [MSC Logger Plugin](./docs/msc-logger.md)
- [MSC Webapp](./docs/msc-drawer.md)
- [MSC Logger 2 (implements the paper pipeline and the automated conformance check)](./frontend/msc-logger-2/README.md)
- [MSC Drawer user study: data and analysis](./docs/msc-drawer-user-study/README.md)
- [Conformance check with a frozen model on Dex](./docs/msc-drawer-conformance-dex/README.md)
- [Conformance check on Keycloak](./docs/msc-drawer-conformance-keycloak/README.md)

**STIX Visualizer:**
- [Webapp](./docs/stix.md)

**Pentesting tools:**
- [MIG - OAuth/OIDC](./docs/oauth-plugin.md)
- [MIG - SAML SSO](./docs/saml-plugin.md)


## Credits

MIG framework exists thanks to the following projects:

- [SAML](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-tech-overview-2.0.html)[3]
- [OAuth](https://tools.ietf.org/html/rfc6749)[2]
- [OpenID Connect](https://openid.net/connect/)[4]
- [STIX](https://oasis-open.github.io/cti-documentation/)[1]
- [Shibboleth](https://wiki.shibboleth.net/confluence/display/IDP30/Home)
- [MITREid](https://github.com/mitreid-connect)
- [Keycloak](https://github.com/keycloak)
- [Burpsuite Community Edition](https://portswigger.net/burp/communitydownload)
- [cti-stix-visualization](https://github.com/oasis-open/cti-stix-visualization)
- [JS Sequence Diagrams](https://github.com/bramp/js-sequence-diagrams)


## References

[1] [OASIS Cyber Threat Intelligence (CTI) TC](https://www.oasis-open.org/committees/cti) <br>
[2] [Security Considerations OAuth (accessed june 23, 2020)](https://tools.ietf.org/id/draft-bradley-oauth-jwt-encoded-state-08.html#rfc.section.6) <br>
[3] [Security Assertion Markup Language (SAML) V2.0 Technical Overview](http://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-tech-overview-2.0.html) <br>
[4] [OpenID Connect](https://openid.net/connect/) <br>

## License
Copyright 2019-2020, Fondazione Bruno Kessler

Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at

```
http://www.apache.org/licenses/LICENSE-2.0
```

Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions and limitations under the License.

Developed within [Security & Trust](https://stfbk.github.io/) Research Unit at [Fondazione Bruno Kessler](https://www.fbk.eu/en/) (Italy)
