# codice/saml-conformance on the MSC Drawer SAML population: no IdP case to run

Tool: codice/saml-conformance (SAML Conformance Test Kit), a black-box tester of SAML 2.0 Identity Providers.
Pin: tag `saml-ctk-1.0`, commit d59c6fc6e37e382b01f8017c4eb30cea161dffe6 (see `tool-pin.json`).
Tests IdP conformance only, not Clients or Service Providers. Client-only and SP-only advisories are not counted.

## Result table

| Advisory | Release pair (affected -> fixed) | Affected verdict | Fixed verdict | Distinguishes | Failing check |
|---|---|---|---|---|---|

The table has no rows. No advisory in the population has an IdP as the vulnerable party in a SAML flow, and
none of the SAML cases with a built deployment is an IdP case, so no run was made. Zero verdicts were
produced, so none is counted as "does not detect" and none as "detects".

## Why the population is empty for this tool

Checked in `_rs-work/list/SCREENING-V2.md` (window 2017-01-01 to 2026-12-09, reviewed advisories):

- The rows whose protocol column starts with SAML number 61. Their party column is SP, SP library, SP (Dex
  SAML connector), SP (GoTrue), SP (OpenAM), SP (authentik SAML source), SP / broker (Keycloak), or three
  WCF service rows (BORDERLINE, WS-Security SAML token, not web SSO). None is IdP.
- The WS-Federation rows are RP-side (passport-wsfed-saml2).
- The IdP-party rows that are INCLUDE are OAuth/OIDC (Keycloak, OpenAM, authentik OIDC, and others). None is SAML.
- The Keycloak advisories involving SAML (CVE-2018-14637, CVE-2019-10201, CVE-2024-8698, CVE-2026-2092) are
  broker/SP-side (Keycloak as Service Provider or broker).

Built SAML deployments under `_rs-work/` (all SP or RP side; codice cannot test them):

- saml-php: case1-onelogin-cve-2016-1000253, case2-lightsaml-cve-2018-1000165, case3-saml2-cve-2025-27773,
  case4-saml2-cve-2018-7644. Keycloak appears only as the test IdP fixture in realm `msc-rs-saml-php`, not as
  the vulnerable party.
- saml-py: case1-cve-2017-11427, case2-cve-2021-21239, case3-cve-2020-5390 (SP containers).
- saml-ruby: case-45409, case-25291-25292 (ruby-saml src).
- saml-node2: case1-samlify-cve-2017-1000452, case2-samlify-cve-2025-47949, case3-saml2js-cve-2017-11429,
  case4-wsfed-cve-2025-46572 (sp).
- saml-jvm: 1-spring-saml-5407, 3-armeria-saml-1735, 4-keycloak-saml-core-8698, 5-spid-aspnetcore-24894
  (SP side); 2-openam-37471 (SP side, the case was not run: the configurator stage was not reached).
- saml-js: node-saml, passport-saml, crewjam-saml. saml-go: crewjam-41912, gosaml2-29509, dex-26290,
  fleet-27509, ssoready-47832 (not run in their own CASE.md).
- Top level: wsfed-16897 (passport-wsfed-saml2, RP), simplesamlphp-16-9955 (SAML validator on the Client side).

## Not-run list (reasons)

| Item | Reason |
|---|---|
| Whole SAML population (61 protocol rows) | Party is SP, RP or WCF service, not IdP. The tool tests only IdP conformance, so the criterion cannot be applied. |
| The built deployments listed above | Same reason: SP or RP side. Keycloak in `saml-php` is a fixture IdP, not the vulnerable party. |
| Keycloak at 127.0.0.1:8080 (msc-drawer-conformance-keycloak) as an IdP | Not run. It is not a case of the population, so a run would give no per-advisory verdict. The tool has a built-in Keycloak plugin, but no population advisory targets it as IdP. Nothing was configured or touched. |
| Building the tool (gradle 4.9 wrapper, `gradlew build`, or `gradlew build docker`) | Not run. No case required it. |

## Leftovers

- No containers, images, networks or realms were created or started by this run.
- The source clone is in `/private/tmp/claude-501/s/326614501222/scratchpad/codice/src` (source only, not built, outside the repo).
- No run.json files exist, because no run was made.
