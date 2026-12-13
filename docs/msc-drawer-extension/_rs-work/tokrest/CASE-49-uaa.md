# Case 49 - GHSA-r4v8-9hgx-vm6m (CVE-2018-11047) - Cloud Foundry UAA (A11) - NOT-RUN

- Product: org.cloudfoundry.identity:cloudfoundry-identity-server (UAA). Patched field: first_patched
  4.19.2 (branch 4.13.0..<4.19.2); pairing 4.19.1 / 4.19.2.
- Advisory: the UAA admin endpoints (/Users, /Groups, ...) accept a valid REFRESH token in lieu of an
  ACCESS token. In scope; requirement R9 (presented_token.kind must be in acceptedKinds=["access"]),
  discriminator R6.
- This pass: not deployable in this environment. UAA 4.19.1/4.19.2 (2018) has no runnable public image
  (Docker Hub lists only attestation blobs); the only route is a cloudfoundry-identity-server Gradle war
  built against 2018 dependencies + Tomcat + a UAA datastore - a large, fragile build with no ready
  harness in any sibling folder.
- Open discrimination question even if built: R9 depends on the shipped Logger deriving kind="refresh"
  for a UAA refresh-token JWT. UAA marks refresh tokens with a UAA-specific jti "-r" suffix /
  granted_scopes rather than RFC 9068 typ=at+jwt; whether the unmodified Logger derives kind=refresh is
  unverified (Class A: the Logger must not be changed). If kind is not derived the requirement is not
  evaluable -> class B (Logger extension).
- Status: NOT-RUN (cause: no runnable 4.19.x artifact; 2018 Gradle war/Tomcat harness not built; plus the
  R9 kind-derivation question above). Requirement mapping (R9) confirmed in scope.
- Leftovers: none.
