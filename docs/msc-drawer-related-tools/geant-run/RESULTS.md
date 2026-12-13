# GEANT simplesamlphp-module-conformance: run results (tag geant)

## Tool and build
- Module: https://github.com/cicnavi/simplesamlphp-module-conformance, commit 31dcb683d8451a1f92690401d055efba5ab659a2 (2024-04-30), LGPL-2.1. No tags in the repository.
- Nuclei: v3.2.9 (linux_arm64, sha256 of zip e048f9e2de56a68250edeafeddd197dc7526c1b3b81c89c481e2eca6d2f35863). v3.2.9 is the last Nuclei release that accepts the `-dialer-timeout` flag used by the module; v3.11.1 was rejected.
- Build: own image `msc-geant-idp:build` from php:8.3-apache with SimpleSAMLphp 2.1.* (composer `--no-security-blocking`), pdo_mysql, zip, gmp, Debian chromium (for `-headless`), MariaDB 11.4 for the module DB. No Docker file exists in the module; this image is ours.
- Docker support: the module publishes no container image and no Docker instructions. It runs on SimpleSAMLphp with a database, Nuclei and Chromium, with no licence or paid key. We ran it locally on Docker Desktop.
- Lab patches to the module copy (outside the repo, scratchpad only): P1 removes `-restrict-local-network-access` (it blocks docker-network addresses); P2 passes `CONFORMANCE_IDP_HOSTNAME` so Nuclei does not contact the GEANT public host. Patches P3 and P4 (template path and unauthenticated test setup) exist only in the supplementary arm; they are not used in the verdicts below.
- Host names: the lab uses `idp.msc-geant.test` and `sp.msc-geant.test` on a private docker network; ports 127.0.0.1:10800 only.
- Note: one early debug run (before the lab host names were fixed) sent requests from the template to the GEANT public host `conformance-idp.maiv1.incubator.geant.org`. Those runs are not used for any verdict.

## Verdicts

| Case | Affected | Fixed | Distinguishes | Failing check / evidence |
|---|---|---|---|---|
| saml-py case1 CVE-2017-11427 (python3-saml 1.3.0 / 1.4.0) | run, see runs/py-case1-cve-2017-11427/affected-1.3.0/run.json | run, see runs/py-case1-cve-2017-11427/fixed-1.4.0/run.json | no | Raw template: `[failed]` on both (ACS POST sent to `/https://sp.../acs`, see Known defects). Headless template: 4 `[matched]` on both (noSignature, invalidSignature for the two runs). The SP returns 401 "not signed" pages on both, and the matcher only checks for absence of the words error/exception. |
| saml-py case2 CVE-2021-21239 | not run | not run | - | Needs the lab IdP metadata (IDP_METADATA_B64); not built in this pass. |
| saml-py case3 CVE-2020-5390 | not run | not run | - | As case2. |
| saml-php cases 1-4, saml-node2 cases 1-4 (case4 only has an SP harness), saml-ruby 2, saml-jvm 1-5, saml-go crewjam-41912 | not run | not run | - | No SP harness built for this pass. Not attempted, so no verdict. |
| saml-go dex-26290, fleet-27509, gosaml2-29509, ssoready-47832; saml-jvm 2-openam-37471, 5-spid-aspnetcore-24894; saml-ruby case-25291-25292 | not run | not run | - | No deployment (CASE.md only, or Dockerfile.old only). |

Totals: 23 SAML SP advisory cases in scope. 1 pair run (2 runs, both 'does not distinguish'). 22 not run.

## Known defects of the tool as published (raw evidence in the run.json files)
1. Raw template: the test-setup request is sent without a token (`-secret-file` bearer is not applied to raw requests in nuclei 3.2.9 and in the source checked up to v3.11.1). The IdP answers 500 "Token not provided" unless the admin token is supplied via the module API.
2. Raw template: the ACS POST is built as `POST /https://<host>/acs` (full URL merged as a path), so the SP returns 404. Same family in the headless template: navigate to `.../test/setup?...` is built with malformed escaping (`%!A(MISSING)`).
3. Headless template: the only matchers are "not contains error/exception" and "TEST_CASE is not standardResponse", so it matches any non-error page, including the SP's correct rejection page.

Because of defects 1-2, the raw template cannot test the SP's response on the affected or fixed release. The headless matches are not evidence of detection.

## Not run and why
See the table above. The brief rule applies: not run is not 'does not detect'.

## Leftovers
See the cleanup note in the final report (containers, network and images removed; base images kept).
