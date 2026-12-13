# runA78 - class A groups A7 (CXF/OpenSAML/CentralDogma/Fediz) and A8 (authentik)

Tag runA78. Ports 12450-12499. Shipped models, reference jar b8bfd6fa, Checker eu.fbk.msclogger.conformance.Checker.
IdP where needed: own Keycloak realm msc-rs-runa78 on the shared Keycloak 127.0.0.1:8080 (deleted at the end).

## Advisories and availability (checked against registries 2026-12-13)

- A7 CVE-2015-5253 GHSA-3336-h95j-hvvf  org.apache.cxf:cxf-rt-rs-security-sso-saml  affected 3.1.2 / fixed 3.1.3
  (both on Maven Central). Wrapping (valid signed assertion). reference-saml-sso.json S22/S23/S26.
- A7 CVE-2011-1411 GHSA-qwwj-qj3f-9hv7  org.opensaml:opensaml  affected 2.4.x/2.5.0 / fixed 2.4.3;2.5.1.
  Maven Central: 2.4.2=404 2.4.3=404 2.5.0=404 2.5.1=200. Affected artifacts only on the Shibboleth repo
  (not an allowed registry). => NOT-RUN (EXCLUDED-REVIEW by the STATUS note's own rule).
- A7 GHSA-hx5q-v6pj-533r (no CVE)  com.linecorp.centraldogma:centraldogma-server-auth-saml  affected 0.64.2 /
  fixed 0.64.3 (ghcr.io/line/centraldogma both OK). Unsigned SAML Response (armeria-saml <1.27.2 bundled).
- A7 CVE-2016-4464 GHSA-qpwj-mvv7-v3m9  fediz-spring/-spring2  affected 1.3.0 / fixed 1.3.1 (Maven Central OK).
  AudienceRestriction not matched. reference-wsfed-sso.json W3/W4. Example RP war NOT on Maven Central.
- A7 CVE-2017-7661 GHSA-whw7-h25v-9qvx  fediz-jetty8/-jetty9/-spring2  affected 1.3.1 / fixed 1.3.2 (MC OK).
  Login CSRF (W8/W9) - same class as CVE-2017-12631 already DETECTED in w8/fediz (1.4.2/1.4.3). Example RP war
  NOT on Maven Central at the examples path.
- A8 CVE-2026-47201 GHSA-c3m2-jqmq-pvp3  goauthentik.io  fixed 2026.5.1/2026.2.4/2025.12.6. ghcr server:2026.5.1
  MISSING; use pair 2026.2.3 (affected) / 2026.2.4 (fixed), both OK. XSW in SAML Source ACS. S22/S23/S26.
