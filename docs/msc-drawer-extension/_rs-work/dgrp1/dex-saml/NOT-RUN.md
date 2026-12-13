# dex SAML signature-validation bypass — NOT-RUN

GHSA-2x32-jm95-2cpx = CVE-2020-27847 (aliases CVE-2020-26290, GHSA-m9hp-7r99-94h5). Class D reconstruction (**).

- Product: Go module github.com/dexidp/dex, SAML connector. Affected: < 2.27.0. Fixed: 2.27.0 (SEMVER
  first_patched). Official images pulled and available locally: ghcr.io/dexidp/dex:v2.26.0 (affected),
  v2.27.0 (fixed) — 29 MB each.
- Advisory: "A vulnerability exists in the SAML connector ... used to process SAML Signature Validation. This
  flaw allows an attacker to bypass SAML authentication." (go encoding/xml round-trip / XML signature
  wrapping, the Mattermost go-xml disclosure).
- Root cause CONFIRMED from the shipped release source (connector/saml/saml.go, v2.26.0 vs v2.27.0 diff):
  the fix adds `mattermost/xml-roundtrip-validator` (`xrv.Validate(rawResp)`) on the raw SAML Response before
  processing. Affected has no such check: goxmldsig validates the signature while encoding/xml extracts the
  subject/attributes from a different, attacker-controlled part of the document (round-trip discrepancy / XSW).

## Why NOT-RUN (honest, no fabrication)
dex here is the SAML *SP* that consumes an assertion from an upstream SAML IdP inside its OIDC flow.
A faithful reconstruction requires, together:
1. A signing SAML IdP with a key dex trusts (caData), producing XML-signed Responses for the conforming runs.
   No XML-signing tool is available on the host (xmlsec1 absent); this needs a bespoke Go signer
   (goxmldsig/crewjam-saml) built and run as a stateful service.
2. A stateful SP-initiated flow: a dex OIDC client must start the flow so dex emits an AuthnRequest with an
   ID; the SAMLResponse POST to dex's /callback must carry the matching InResponseTo, or dex rejects it before
   any signature check. So the Response cannot be forged fully offline.
3. A go-xml round-trip / XSW payload engineered to be accepted by v2.26.0 and rejected by v2.27.0's
   xml-roundtrip-validator (the exact bypass of CVE-2020-27847), built on top of a validly signed base
   assertion.

This multi-tier stateful reproduction plus a version-distinguishing XSW payload could not be completed and
verified within this task's budget. It was NOT run rather than present an unverified or non-faithful attack
as the advisory's (honesty-first rule). Model mapping, if run, would be reference-saml-sso.json with the
detection requirement S23 (no access after a Response without a trusted signature); S26 (@response.username)
would likely be not-evaluable because dex serves by issuing an OIDC code, not an app page naming the principal.

Status: NOT-RUN (reconstruction not completed within budget; images and root-cause confirmed).
