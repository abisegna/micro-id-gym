# nr6 g5 - NOT-RUN advisories, verdicts

Jar: shipped frontend/msc-logger-2/msc-logger-2.jar at HEAD 9ae472f5,
SHA-256 1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d. No Logger/model/jar modified.

- GHSA-r4v8-9hgx-vm6m (CVE-2018-11047, UAA, A11): NOT-VERIFIABLE. War IS on Maven Central
  (cloudfoundry-identity-uaa 4.10.1/4.10.2); deployed both on tomcat:8.5-jre8; attack reproduces at HTTP
  (refresh token -> 200 on 4.10.1, 401 on 4.10.2). But the shipped Logger derives presented_token.kind="other"
  for both the UAA access and refresh token (UAA sets no token_use, no at+jwt typ, no Refresh typ claim; only a
  jti "-r" suffix the Logger does not read), so R9 fires 5/5 in every cell and cannot discriminate. 20 runs in
  runs/. Counts: R9 5/5 all four cells; R6 5/5 (aff conf), 5/5 (aff att), 5/5 (fix conf), 0/5 (fix att).
- GHSA-v436-q368-hvgg (CVE-2023-0091, keycloak-core, C3): NOT-VERIFIABLE. Needs a presented_token.active
  (introspection/revocation) field + a new R-id, neither in the shipped Logger nor the shipped model; editing
  them is forbidden. Not deployed (verdict would not change). Shared Keycloak untouched.
- GHSA-fr88-w35c-r596 (CVE-2026-30967, parse-server, C7): NOT-VERIFIABLE. Needs the token subject value
  compared to the claimed authData.id; the shipped Logger records presented_token.sub as presence only and the
  shipped model has no such equality requirement; editing them is forbidden. Not deployed (verdict would not change).

Nothing left running. No volumes/images pruned; only the containers/network/image this pass created were removed.
