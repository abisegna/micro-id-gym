# cxf-run - CXF SAML SSO wrapping, GHSA-3336-h95j-hvvf (CVE-2015-5253), new run with the shipped jar

Verdict: **DETECTED by S26** (5/5 affected attack, 0/5 fixed attack, 0/10 conforming), criterion of
`../CRITERION-DECISION.md`. This is a new capture (20 live runs, 2026-12-14), not a recomputation: it is the run
that `../bc/C9-signed-subject/CASE.md` required before the recomputed 5/5 - 0/5 could count.

No `**` mark: the signed Assertion of every attack run is the genuine one that a Keycloak issued and signed in
that run; no local throw-away signer produced or re-signed any Assertion. What is reconstructed is stated below
(the SP application and the attack shape), as in runA78.

## Advisory and releases
- GHSA-3336-h95j-hvvf / CVE-2015-5253, org.apache.cxf:cxf-rt-rs-security-sso-saml: the SAML Web SSO module accepts
  a crafted Response that carries a valid signed Assertion (signature wrapping). Affected (advisory): <= 2.7.17,
  3.0.0-3.0.6, 3.1.0-3.1.2; patched 2.7.18, 3.0.7, 3.1.3.
- Run pair: 3.1.2 (last affected of the 3.1 line) / 3.1.3 (first fixed), both from Maven Central (the builds made
  by runA78 on 2026-12-13, classes and dependency jars reused unchanged).

## What was run
- Harness: the runA78 harness (`harness/`: run_case.py, saml_driver.py, make_model.py, kc_realm.py, clients.json;
  `cxf-5253/case.json`, `cxf-5253/sp.sh`; SP source `harness/sp-Main.java`, `harness/sp-pom.xml`).
  saml_driver.py is byte-identical to the runA78 driver (attack transform `prepend-sv` unchanged).
- Logger proxy and Checker: the shipped `frontend/msc-logger-2/msc-logger-2.jar`, SHA-256
  1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d (same hash before and after the run; not
  rebuilt, not copied). runA78 had used the older reference jar b8bfd6fa.
- Model: the shipped `frontend/msc-logger-2/config/reference-saml-sso.json` with deployment values only
  (`cxf-5253/models/reference-saml-sso.deploy.json`): realm name in the paths, S1 values (ACS URL), S20 map,
  trustedSigners (fingerprint of the realm certificate). Checked: the constraint ids are the same and only S1 and
  S20 differ from the shipped file. No criterion, model constraint or Logger code was changed.
- 5 conforming + 5 attack logins per release; every run completed at the first attempt (no retry).

## Differences from the runA78 harness (all deployment, none in the attack or the checks)
1. IdP: runA78 used a realm on the shared Keycloak of port 8080, which this run must not touch. Here the IdP is
   an own container of the same image (quay.io/keycloak/keycloak:26.4.0, start-dev) on 127.0.0.1:13980, realm
   msc-rs-runa78 created by kc_realm.py with the same client definition (assertion-only signing, NameID = email).
   Admin and test-user credentials were generated for the run and kept in the scratch directory only.
2. Ports: SP 13976 (was 12451), Logger proxy 13977 (was 12460), IdP 13980 (was 8080).
3. SP truststore: re-created with the signing certificate of the new realm (the SP classes are unchanged).
4. Paths: the scripts take the scratch directory and the Python interpreter from the environment
   (CXF_SCRATCH, CXF_PY) and locate the shipped jar and model relative to the repository.

## Reconstruction (as in runA78)
- SP: a minimal CXF JAX-RS SSO application built for the run (SamlRedirectBindingFilter on /app,
  RequestAssertionConsumerService at /racs/sso, enforceAssertionsSigned=false, enforceKnownIssuer=false);
  /app/me returns the served SAML subject as JSON. Not an application published by the vendor.
- Attack `prepend-sv`: an UNSIGNED sender-vouches copy of the Assertion naming victim@example.test is placed
  before the genuine signed bearer Assertion of the same login. It is a reconstruction of the advisory's wrapping,
  not a published proof of concept.

## Counts (recounted from each run's raw `cxf-5253/runs/<release>-<scenario>-<n>/checker-report.json`)
Number of runs out of 5 in which the requirement has status `fail`.

| cell | S26 | S22 | S23 | S29 | S30 | S20 | S21 | served account (driver.log) | T3.SignedSubjectNameID |
|---|---|---|---|---|---|---|---|---|---|
| 3.1.2 affected, attack     | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | victim@example.test     | samltester@example.test |
| 3.1.3 fixed, attack        | 0/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | samltester@example.test | samltester@example.test |
| 3.1.2 affected, conforming | 0/5 | 0/5 | 0/5 | 0/5 | 0/5 | 5/5 | 5/5 | samltester@example.test | samltester@example.test |
| 3.1.3 fixed, conforming    | 0/5 | 0/5 | 0/5 | 0/5 | 0/5 | 5/5 | 5/5 | samltester@example.test | samltester@example.test |

Every other requirement of the model passes in all 20 runs, except S31 and S32, `not evaluable` in all 20.
S26 has status `pass` (evaluated, not skipped) in the 5 fixed-attack runs and in the 10 conforming runs.

S26 messages, verbatim from the reports:
- affected attack: `S26 violated: expected T4.@response.username = T3.SignedSubjectNameID; observed
  T4.@response.username = 'victim@example.test', T3.SignedSubjectNameID = 'samltester@example.test'`
- fixed attack: `T4.@response.username = T3.SignedSubjectNameID` (pass)

In the attack runs the ACS message is recorded with AssertionCount 2, AssertionSignatureStatus valid,
IdentityOutsideSignature 3, SignedSubjectNameID samltester@example.test (events.jsonl of each run).

## Reading under the criterion
- S26 separates: 5/5 on the affected attack, 0/5 on the fixed attack. DETECTED.
- S22 and S23 do NOT separate: they fail 5/5 on both attack cells, because the wrapped Response (two Assertions,
  identity content outside the signed element) is on the wire and access is granted on both releases; 3.1.3 does
  not refuse the message, it serves the signed principal. The same holds for S29/S30 (the forged Assertion's
  sender-vouches confirmation method). Of the three requirements named for this advisory only S26 separates.
- Conforming runs are not clean. Reported apart as limits of this deployment/model, not of the advisory's check:
  S20 (T3.Issuer = T1.Destination; the CXF AuthnRequest carries no Destination) and its consequence S21 fail in
  all 20 runs; the field check `field:T2.ResponseSignature` (the IdP signs the Assertion only, not the Response)
  is reported in all 20 runs. Both were present in the runA78 reports too.

## Comparison with the earlier results
- runA78 (jar b8bfd6fa): S26 5/5 on both attack cells, NOT-DETECTED. Superseded by this run.
- bc/C9 recomputation (jar 0d51b74f, stored events with fields replaced): S26 5/5 - 0/5. Confirmed here by live
  captures with the shipped jar; the S22/S23 and S20/S21 counts are the same as in that table.

## Not run
- The 2.7.x and 3.0.x lines (2.7.17/2.7.18, 3.0.6/3.0.7): only the 3.1.2 / 3.1.3 pair of the harness was run.
- No published exploit or vendor sample application exists for this advisory; SP and attack are reconstructions.

## Files
`cxf-5253/`: case.json, sp.sh, models/reference-saml-sso.deploy.json, summary.json, runs/ (20 directories:
config.json, events.jsonl, checker-report.json, driver.log, proxy.log). `harness/`: the scripts and the SP source.
SP builds, truststore, IdP certificate, credentials and the genuine Responses are in the scratch directory only.

## Leftovers
None. Containers started by this run (msc-cxfrun-kc, msc-cxfrun-sp) removed; ports 13976, 13977, 13980 free.
The shared Keycloak (8080) and port 8765 were not contacted.
