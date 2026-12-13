# CVE-2015-5253 / GHSA-3336-h95j-hvvf -- Apache CXF JAX-RS SAML Web SSO (cxf-rt-rs-security-sso-saml)

Verdict: NOT-DETECTED (cause below). Advisory's check per plan: reference-saml-sso.json S22, S23, S26.

## Advisory and releases
- GHSA-3336-h95j-hvvf (read from api.github.com 2026-12-13): the SAML Web SSO module accepts a crafted SAML
  response with a valid signed assertion (XML signature wrapping), bypassing authentication. Affected
  cxf-rt-rs-security-sso-saml <=3.1.2 (line 3.1.x); first fixed 3.1.3. Both on Maven Central.
- Fix (SAMLSSOResponseValidator.validateSamlResponse): the assertion consumed is the one that passed subject
  validation (validAssertion.getDOM()), not samlResponse.getAssertions().get(0) as in <=3.1.2.

## Harness (built here, reconstruction of the SP)
- Minimal CXF JAX-RS SSO SP (scratch/runA78/cxf): SamlRedirectBindingFilter on /app, RequestAssertionConsumerService
  at /racs/sso, MemorySPStateManager, enforceAssertionsSigned=false (library default; the vulnerable condition),
  enforceKnownIssuer=false (deployment value), signaturePropertiesFile=crypto.properties (truststore with the
  Keycloak signing cert). Protected /app/me returns JSON {"username": SAML-subject-served}. Built in
  maven:3.8-eclipse-temurin-8 for cxf.version 3.1.2 (affected) and 3.1.3 (fixed); one container at a time on 12451.
- IdP: own Keycloak realm msc-rs-runa78 (client urn:runa78:cxf-sso-sp, assertion-only signing, NameID=email).
- Reference jar msc-logger-2-ref.jar (SHA-256 b8bfd6fa...), shipped reference-saml-sso.json (deploy values only).
- Proxy 12460. 5 conforming + 5 attack per release (20 runs), verdict from each run's raw checker-report.json.

## Attack (marked: reconstruction of the advisory's wrapping)
transform `prepend-sv` (added to the driver copy): an UNSIGNED sender-vouches Assertion naming the victim is placed
BEFORE the genuine signed bearer Assertion. Both pass CXF SAMLProtocolResponseValidator (sender-vouches needs no
signature; a plain unsigned bearer clone is rejected by wss4j requireBearerSignature, and a reference-wrapped
signature is rejected by OpenSAML SAMLSignatureProfileValidator -- this is the only shape 3.1.2 accepts). The
genuine bearer supplies the valid subject; cxf-sso 3.1.2 then serves assertions.get(0) (the forged one).
Confirmed manually: 3.1.2 /app/me -> victim@example.test; 3.1.3 /app/me -> samltester@example.test (genuine).

## Counts (raw checker-report.json of each run; CRITERION-DECISION.md)
| cell | S26 fail | S22 fail | S20 fail | served |
|---|---|---|---|---|
| 3.1.2 affected, conforming (5) | 0 | 0 | 5 | samltester |
| 3.1.2 affected, attack (5)     | 5 | 5 | 5 | victim |
| 3.1.3 fixed, conforming (5)    | 0 | 0 | 5 | samltester |
| 3.1.3 fixed, attack (5)        | 5 | 5 | 5 | samltester |

No shipped requirement is violated 5/5 on the affected attack and 0/5 on the fixed attack.
- S26 (served account = signed Subject NameID) fails 5/5 on BOTH attack cells, so it does not separate the releases.
- S22 (one Assertion, valid signature) fails 5/5 on BOTH attack cells (both carry 2 Assertions on the wire).
- S20 (Issuer = Destination) fails 5/5 in every cell: the CXF AuthnRequest carries no Destination attribute
  (T1.Destination missing). A uniform deployment/model artefact, unrelated to the advisory.

## Cause of NOT-DETECTED (honest)
1. The fix is not visible in the HTTP messages. The attack payload POSTed to the ACS (T3) is byte-identical on
   both releases (the driver builds it release-independently); 3.1.3 does not reject it, it serves the GENUINE
   subject. The only wire difference is T4.username (victim on 3.1.2, samltester on 3.1.3).
2. S26 would separate them only if it could compare T4.username to the true signed subject. The shipped Logger
   derives SignedSubjectNameID from the FIRST Assertion only, and only if a valid signature covers it
   (Saml.java:430 child(root,"Assertion"); Saml.java:448). In this wrapping the first Assertion is the forged
   UNSIGNED one, so T3.SignedSubjectNameID is missing on both releases, and S26 fails identically (served vs
   missing) in both attack cells.
Contrast with the detected SAML-SP wrapping cases (saml-jvm spring/armeria/keycloak-saml-core): there the FIXED
release REJECTS (no account served -> S26 not evaluable -> 0 fail). CXF 3.1.3 instead accepts and serves the
genuine account, which the first-Assertion SignedSubjectNameID cannot expose.

## Files
case.json, sp.sh, models/reference-saml-sso.deploy.json, runs/ (20: config.json, events.jsonl,
checker-report.json, driver.log each), summary.json. SP sources and builds in the scratchpad (scratch/runA78/cxf).
