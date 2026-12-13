# Case 54 - GHSA-mcgx-2gcr-p3hp (CVE-2023-25574) - jupyterhub-ltiauthenticator (A12)

- Product: jupyterhub-ltiauthenticator (pip). Patched-versions field: affected = 1.3.0;
  first_patched 1.4.0. Pairing: affected 1.3.0 / fixed 1.4.0.
- Advisory: LTI13Authenticator (new in 1.3.0) did not validate the JWT signature of the LTI launch
  id_token, allowing a forged token to authenticate as any user. (validator.py L122-164.)
- Matching requirement: R5 (presented_token.signature must verify under the issuer's JWKS). R6
  separates affected (authenticates / spawns) from fixed (rejects).
- Scope caveat (why STATUS marks it BORDERLINE/L): the launch is IMS LTI 1.3, which is layered on
  OIDC but is not among the specifications the brief's condition 1 enumerates (RFC 6749/6750/7662/
  9068/8707, OIDC Core, SAML). The signature requirement itself is an OIDC-Core one; the flow is not.
- Attack: reconstruction (**) - POST an id_token signed with an untrusted key (bad signature) to the
  LTI13 launch callback. No published PoC.
- Verdict counts: none (NOT-RUN).
- Status: NOT-RUN. Cause: JupyterHub requires configurable-http-proxy (node) to start, and node is
  broken on this host ('node -v' -> Abort trap: 6); the hub cannot come up to receive the launch POST
  over HTTP, so the presentation cannot be recorded in the normal flow. (Secondary: scope is
  borderline, see above.)
- Commit: see tokrest commit. Leftovers: none.
