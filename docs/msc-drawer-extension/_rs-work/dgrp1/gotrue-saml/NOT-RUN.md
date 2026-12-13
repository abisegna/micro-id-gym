# netlify gotrue SAML auth bypass — NOT-RUN

GHSA-433w-mm6h-rv9p. Class D reconstruction (**).

- Product: Go module github.com/netlify/gotrue, SAML auth provider. Affected: < 1.0.0. Fixed: 1.0.0
  (first_patched; advisory: "upgrade to v1.0.0 or commit a2b4dd6bc4ef7562d1df044098b303f564eefa90").
- Advisory: the SAML auth provider is affected by two upstream flaws it depends on:
  goxmldsig "Signature Validation Bypass" (GHSA-q547-gmf8-8jr7) and gosaml2 "Authentication Bypass"
  (GHSA-xhqq-x44f-9fgg) — the same go-xml / XML signature-wrapping class as the dex case.
- No official Docker images: Docker Hub netlify/gotrue returns no usable tags; both the affected (pre-1.0.0)
  and the fixed (v1.0.0) releases would have to be built from the archived Go source.

## Why NOT-RUN (honest, no fabrication)
Same structural requirements as the dex SAML case, plus a source build of two gotrue releases:
1. Build affected (pre-1.0.0) and fixed (1.0.0) gotrue from source (archived repo) with their SAML provider.
2. A signing SAML IdP whose key gotrue trusts (for conforming runs); no XML-signing tooling on the host.
3. A stateful SP-initiated flow so the SAMLResponse carries a valid InResponseTo gotrue accepts.
4. A goxmldsig/gosaml2 signature-wrapping payload engineered to be accepted by the affected build and
   rejected by 1.0.0.

This could not be completed and verified within this task's budget. Reported as NOT-RUN rather than present an
unverified or non-faithful attack as the advisory's. Intended model: reference-saml-sso.json, detection
requirement S23.

Status: NOT-RUN (no official images; source build + stateful signing SAML flow + version-distinguishing XSW
not completed within budget; root-cause class confirmed from the advisory).
