# Case 49 - GHSA-r4v8-9hgx-vm6m (CVE-2018-11047) - Cloud Foundry UAA

- Product: org.cloudfoundry.identity:cloudfoundry-identity-server (UAA).
- Patched-versions field (read first): affected 4.13.0..<4.19.2 (and earlier branches);
  first_patched 4.19.2. runA1112 pairing: affected 4.19.1 / fixed 4.19.2.
- Advisory: the UAA admin endpoints (/Users, /Groups, ...) incorrectly authorize a request that
  presents a valid REFRESH token in lieu of an ACCESS token. Refresh tokens live longer, so the
  holder authenticates longer than intended.
- Class: A (token presentation). In scope (condition 1): a resource server (UAA admin API) accepts
  a token of the wrong kind.
- Matching requirement in the shipped model: R9 (presented_token.kind must be in acceptedKinds).
  For an admin endpoint acceptedKinds=["access"]; presenting a refresh token violates R9, and R6
  (notServedIfViolated) separates affected (serves 200) from fixed (rejects). Spec basis already in
  R9's description: RFC 9068 S4 (typ at+jwt), RFC 6749 S1.5, RFC 8725 S3.12.
- Attack: reconstruction (**) from the advisory text - present the login's refresh-token JWT as a
  Bearer token to /Users. No published PoC.
- Verdict counts: none (NOT-RUN).
- Status: NOT-RUN.
  Cause (two independent blockers):
  1. Deployment infeasible in this environment: UAA 4.19.1/4.19.2 (2018) has no runnable public
     image; the only route is a cloudfoundry-identity-server Gradle war + Tomcat + UAA datastore.
     That build/image exceeds the ~2 GiB disk headroom above the 12 GiB hard stop on a shared machine.
  2. Open discrimination question even if run: R9 depends on the Logger deriving kind="refresh" for a
     UAA refresh-token JWT. UAA marks refresh tokens with a UAA-specific jti "-r" suffix /
     granted_scopes, not the generic markers the shipped Logger uses; whether kind is derived as
     "refresh" is unverified and the Logger must not be modified (Class A). If kind is not derived,
     the requirement is effectively not evaluable -> would be class B (Logger extension needed).
- Commit: see tokrest commit. Leftovers: none (nothing started).
