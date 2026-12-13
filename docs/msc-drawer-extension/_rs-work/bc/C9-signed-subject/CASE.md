# C9 - Logger: SignedSubjectNameID from the Assertion the signature covers

Coordinator addition to the tail of Class C. Named run targets: Apache CXF GHSA-3336 (xc6m-...),
samlify GHSA-r683. Model requirements affected: S26 (reference-saml-sso) and W7 (reference-wsfed-sso),
`equal(T4.@response.username, T3.SignedSubjectNameID)`.

## Problem

In `Saml.signatures()` (the SAML Response path) SignedSubjectNameID, and the whole assertion-signature
analysis, were taken from the *first* Assertion (`child(root, Assertion)`). Under XML signature wrapping the
first Assertion is the forged one and the genuinely signed Assertion sits elsewhere, so the Logger reported
the forged principal as if it were signed. (The WS-Federation path `wsFedSignatures` already searched for the
assertion a valid signature covers; the SAML path did not.)

## Change (Logger only, no model)

`signatures()` now mirrors `wsFedSignatures`: it scans every Assertion for one whose own direct-child Signature
validly covers it, records that Assertion's AssertionSignature* fields, and passes it to `coverage()` /
`identityOutsideSignature()` so SignedSubjectNameID is the principal of the signed Assertion. If no Assertion
self-signs, the first Assertion is kept (a valid Response signature over the whole root covers every Assertion,
so the first names the principal) - identical to the previous behaviour for cleartext, Response-signed flows.

## Gate

- Tests: `bc/test.sh` PASS 375 -> 377. New SamlTest check: a Response with a forged Assertion (NameID admin)
  first and the genuinely signed Assertion (NameID alice) second now yields AssertionSignatureStatus valid,
  AssertionCount 2, IdentityOutsideSignature != 0, and SignedSubjectNameID = alice (not admin).
- Regression: `regress-C9.json`, pinned HEAD jar 6ae59d5a vs the rebuilt jar, the tree's 14 models both sides,
  --ids S26,W7. (The stored corpus holds Logger-enriched events, so re-checking them exercises the Checker,
  which is unchanged; the Logger change alters event generation and is exercised by the unit test and by the
  live runs below.) RESULT: 36190 comparisons (14 models), 0 differ, 0 unexplained. The already-valid captures
  are unchanged, as required.
- Jar rebuilt (Logger changed): SHA-256 579509749f0e7e9ae4a42f73de96912b1d356409ca3e4b088c450218026ccb8d.

## Runs

Reference jar: HEAD 6ae59d5a (recorded in runs/*/jar.sha256 when produced).

- samlify GHSA-r683-v43c-6xqv (CVE-2025-47949, "SAML Signature Wrapping", affected < 2.10.0, fixed 2.10.0):
  NOT-VERIFIABLE in this batch. The advisory gives no wire-format detail ("allowing an attacker to forge a SAML
  Response to authenticate as any user"; precondition "a signed XML document by the identity provider"); a live
  5+5 run needs a samlify-based SP on 2.9.x and 2.10.0, a SAML IdP that issues a signed Response, and the
  product-specific XSW payload (the public PoC is not in the advisory). No such harness exists in the repo and
  the build was not completed within the disk/time budget of this batch.
- CXF GHSA-3336: NOT-VERIFIABLE - the id does not resolve in the GitHub Advisory database (searches for
  "GHSA-3336", "Apache CXF SAML signature" returned no advisory with that prefix; the closest Apache CXF entry
  is GHSA-33j8-j763-4fv5, a WS JSON first-signature-entry trust issue, not SAML XSW). The exact advisory and
  version pair could not be identified; the correct GHSA id is needed before a run can be scoped.

The Logger change this item adds - reading SignedSubjectNameID (and the assertion-signature analysis) from the
Assertion a valid signature covers rather than the first - is verified by the SamlTest check above, which
reproduces the "forged Assertion first, signed Assertion second" shape and shows the signed principal (alice),
not the forged one (admin), is reported. That is the behaviour on which S26/W7 separate a vulnerable SP (serves
the forged principal: served username != SignedSubjectNameID) from a fixed one.
