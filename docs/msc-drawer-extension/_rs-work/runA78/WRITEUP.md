# runA78 -- class A groups A7 (JVM SAML/WS-Fed/OIDC clients) and A8 (authentik SP)

Tag runA78. Ports 12450-12499 (SP 12451, proxy 12460). Reference jar msc-logger-2-ref.jar (SHA-256 b8bfd6fa...,
copied from the scratchpad; the working-tree jar is being rebuilt by another agent and was not used). Shipped
reference-saml-sso.json (unchanged). IdP where used: own Keycloak realm msc-rs-runa78 (deleted, HTTP 204).
Verdicts from each run's raw checker-report.json per CRITERION-DECISION.md. No model/Logger/Checker/jar changed.

## Results per advisory

1. CVE-2015-5253 / GHSA-3336-h95j-hvvf -- org.apache.cxf:cxf-rt-rs-security-sso-saml 3.1.2 / 3.1.3 (Maven Central).
   RUN (full 20 runs). PoC: reconstruction -- minimal CXF JAX-RS SSO SP built here (SamlRedirectBindingFilter +
   RequestAssertionConsumerService, enforceAssertionsSigned=false), attack `prepend-sv` (unsigned sender-vouches
   Assertion before the genuine signed one; the only shape 3.1.2 accepts). Manually confirmed: 3.1.2 serves
   victim@example.test, 3.1.3 serves the genuine samltester@example.test.
   Counts: S26 fail 5/5 affected-attack AND 5/5 fixed-attack, 0/10 conforming; S22 fail 5/5 both attack cells;
   S20 fail 5/5 every cell (CXF AuthnRequest has no Destination). STATUS: NOT-DETECTED.
   Cause: the fix is not visible on the wire -- the wrapped ACS POST is byte-identical on both releases and 3.1.3
   serves the genuine subject (does not reject); the only difference is the served account (T4.username). S26
   would separate them only via the signed subject, but the Logger derives SignedSubjectNameID from the FIRST
   Assertion only (Saml.java:430,448), which is the forged UNSIGNED one, so it is missing on both and S26 fails
   identically. (Detected SAML-SP wrapping cases work because the fixed release REJECTS; CXF 3.1.3 serves genuine.)
   See cxf-5253/CASE.md. Folder cxf-5253/.

2. CVE-2011-1411 / GHSA-qwwj-qj3f-9hv7 -- org.opensaml:opensaml. STATUS: NOT-RUN.
   Cause: affected 2.4.x / 2.5.0 are not on Maven Central (2.4.2=404, 2.4.3=404, 2.5.0=404; only fixed 2.5.1=200);
   they live only on the Shibboleth repository, which is not an allowed registry. Per the STATUS-TABLE note this
   is EXCLUDED-REVIEW (no runnable affected artifact from an official registry).

3. GHSA-hx5q-v6pj-533r (no CVE) -- com.linecorp.centraldogma:centraldogma-server-auth-saml 0.64.2 / 0.64.3
   (ghcr.io/line/centraldogma, both present). STATUS: NOT-RUN.
   Cause: this advisory is the Central Dogma packaging of armeria-saml CVE-2024-1735 (patched by bumping Armeria to
   1.27.2) -- the SAME unsigned-SAML-Response defect already DETECTED by S26 in saml-jvm/3-armeria-saml-1735.
   Running Central Dogma itself requires a heavy multi-container SAML-login deployment whose served identity is
   handed to the browser via localStorage (sessionId), not in an HTTP response body, so S26 (served account) is
   not observable in the flow; plus the amd64 image runs under emulation and disk was at the 12 GiB floor.

4. CVE-2016-4464 / GHSA-qpwj-mvv7-v3m9 -- org.apache.cxf.fediz:fediz-spring/-spring2 1.3.0 / 1.3.1 (libs on Maven
   Central). STATUS: NOT-RUN.
   Cause: the check is W3/W4 (AudienceRestriction). The w8/fediz harness is a springWebapp example WAR built for
   the 1.4.x line; the Fediz example WAR is not published on Maven Central for 1.3.x
   (fediz-example-spring-1.3.x.war = 404), and no official RP artifact for 1.3.x exists in an allowed registry, so
   a 1.3.0/1.3.1 RP could not be stood up without building one from scratch.

5. CVE-2017-7661 / GHSA-whw7-h25v-9qvx -- fediz-jetty8/-jetty9/-spring2 1.3.1 / 1.3.2 (libs on Maven Central).
   STATUS: NOT-RUN.
   Cause: this is the same WS-Federation login-CSRF check (W8/W9) already DETECTED for the sibling CVE-2017-12631
   in w8/fediz (1.4.2 / 1.4.3, W9 5/5 affected, 0/5 fixed). The 1.3.1/1.3.2 example RP WAR is not on Maven Central
   (same obstacle as row 4), so the specific release pair could not be deployed from an allowed registry.

6. CVE-2026-47201 / GHSA-c3m2-jqmq-pvp3 -- goauthentik.io, authentik as SAML SP. Pair 2026.2.3 (affected) /
   2026.2.4 (fixed) on ghcr (2026.5.1 is missing on ghcr). STATUS: NOT-RUN.
   Cause: disk free fell to the 12 GiB floor the shared brief sets as a hard stop; authentik needs a 4-container
   amd64-emulated stack (server+worker+postgres+redis) plus a SAML-Source + flow + cert configuration
   (reconstruction of the XSW), i.e. multiple GB of further pulls. Not started, to avoid the disk-full crash the
   brief warns about.

## Leftovers
None running. Containers/realm created by this task removed (msc-runa78-cxf; realm msc-rs-runa78 deleted 204).
Image ghcr.io/line/centraldogma:0.64.3 (pulled by this task) removed. Pre-existing images kept (maven, keycloak,
postgres, redis, authentik). Keycloak, port 8765, and other agents' dirs untouched. SP sources/builds, m2 cache,
keystores and secrets are in the scratchpad only (scratch/runA78), not in the repo.
