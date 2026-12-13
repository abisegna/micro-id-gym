# runA56 — Class A groups A5 (Node SAML / WS-Federation SP) and A6 (Python SAML SP)

Tag `runA56`. All work under `_rs-work/runA56/`. Reference MSC Logger jar
`frontend/msc-logger-2/msc-logger-2.jar`, SHA-256 prefix `e81bdc65b3e743f1` (HEAD 74edc8e0); no model,
Logger, Checker or jar was modified. Ports 11750–11799 only. Shared Keycloak was not touched; a single own
realm `msc-rs-runa56` was created and deleted at the end. Build trees (node_modules, images) kept in the
session scratchpad, never in the repo. 5 conforming + 5 attack runs per release (20 per case). Verdicts come
only from the raw `runs-*/<cell>/checker-report.json`.

Criterion (CRITERION-DECISION.md): the advisory's requirement must fail 5/5 on the affected attack and 0/5
on the fixed attack; other conforming-run violations are reported separately.

## Summary

| # | Advisory | Package | Affected → Fixed | Requirement | Status |
|---|---|---|---|---|---|
| 15 | GHSA-ppjq-qxhx-m25f / CVE-2022-23505 | passport-wsfed-saml2 | 4.6.1 → 4.6.3 | W7 | **DETECTED** (reconstruction) |
| 16 | GHSA-8gqj-226h-gm8r / CVE-2025-46573 | passport-wsfed-saml2 | 4.6.3 → 4.6.4 | W7 | **NOT-VERIFIABLE** |
| 17 | GHSA-m837-g268-mmv7 / CVE-2025-54369 | @node-saml/node-saml | 5.0.1 → 5.1.0 | S22/S23/S26 | **NOT-VERIFIABLE** |
| 18 | GHSA-4mxg-3p6v-xgq3 / CVE-2025-54419 | @node-saml/passport-saml | 5.0.1 → 5.1.0 | S22/S23/S26 | **NOT-VERIFIABLE** |
| 19 | GHSA-f4g9-h89h-jgv9 / CVE-2021-21238 | pysaml2 | 6.4.1 → 6.5.0 | S22/S23/S26 | **NOT-VERIFIABLE** |
| 20 | GHSA-vq6g-g6c7-5f2j / CVE-2026-57175 | social-auth-core | <5.0.0 → 5.0.0 | S2/S3/S8 | **NOT-RUN** (not built this session) |

All affected/fixed releases are the advisories' own patched-versions fields. For #15 the advisory's
`vulnerable_version_range < 4.6.3` with `first_patched 4.6.3`; npm has no 4.6.2, so the last affected release
is **4.6.1**.

## #15 GHSA-ppjq-qxhx-m25f (CVE-2022-23505) — DETECTED by W7

- Releases: affected **4.6.1**, fixed **4.6.3** (npm; 4.6.2 does not exist). Harness: the WS-Federation
  harness of `saml-node2/case4` (own Node IdP `idp/idp.js`, SP `sp/app.js`, driver `driver/wsfed_browser.py`),
  ports 11750/11751/11752. Model: shipped `reference-wsfed-sso.json` (W1–W7), fitted only (W1 = SP reply URL,
  W2 = IdP issuer, trustedSigners = SHA-256 of the throw-away IdP cert).
- Reconstruction (the advisory publishes no PoC; marked as reconstruction). The CVE-2022-23505 fix IS the
  one-Assertion guard added in `wsfederation.js` 4.6.3 (`foundAssertions.length > 1 → error`). The attack is
  a signature-relocation wrapping with two Assertion elements (transform `relocate-sig`): a forged outer
  Assertion carries NameID=`alice`; the genuine signed Assertion (minus its signature) is nested in the
  outer Assertion's Advice; the genuine `ds:Signature` (valid over the genuine content by enveloped+exc-c14n)
  is moved to a direct child of the forged outer Assertion. 4.6.1 (no guard) validates the signature and
  serves the forged NameID; 4.6.3 rejects with "A RequestedSecurityToken can contain only one Assertion
  element." The attacker's forged token reaches the SP over HTTP in the normal flow (passive scope: in).
- Verdict from raw `runs-ppjq/<cell>/checker-report.json` (W7 = served account == signed Subject):
  4.6.1-conforming 0/5, **4.6.1-attack 5/5** (served `alice`), 4.6.3-conforming 0/5, **4.6.3-attack 0/5**
  (rejected). W7 separates cleanly. Separately: on the 4.6.1 attack W5/W6 also fail (same wire message); on
  the 4.6.3 attack W5 fails with `missing:T4` (the SP refused, no app access). No conforming run violates
  anything.

## #16 GHSA-8gqj (CVE-2025-46573) — NOT-VERIFIABLE on the WS-Fed / SAML-P passive path

Attribute/NameID smuggling. Analysis of the installed 4.6.3 vs 4.6.4 source: the fix narrows the attribute
and NameID xpaths from `.//AttributeStatement/Attribute` / `.//Subject/NameID` to `//Assertion[1]/…`. In the
4.6.3 WS-Fed path the token handed to the reader is `RequestedSecurityToken.firstChild` (the single
Assertion), and a one-Assertion guard (the CVE-2022-23505 fix, present since 4.6.1) rejects any second
Assertion; the SAML-P path (`samlp.js`) has the identical one-Assertion guard. An attribute/NameID can
therefore only be read from inside the single genuine Assertion, which is fully covered by the signature, so
forged attributes cannot reach the reader without invalidating the signature or tripping the guard
(confirmed empirically: a sibling `AttributeStatement` inside the RST is not read; `relocate-nested` with a
second Assertion is rejected). The advisory's exact PoC is not shipped in the npm artifact and could not be
reconstructed to reproduce the 4.6.3-accept / 4.6.4-reject separation on the passive path. (An
email-claim-keyed SP variant `sp/app_email.js` and a `smuggle-attr` transform were built for the attempt.)

## #17 GHSA-m837 (CVE-2025-54369) / #18 GHSA-4mxg (CVE-2025-54419) — NOT-VERIFIABLE

Both: @node-saml/node-saml and @node-saml/passport-saml 5.0.1 → 5.1.0 (built; xml-crypto is 6.4.0 in both,
so the differentiator is node-saml's own code). Source diff confirms the flaw/fix: 5.0.1 processes
`assertions[0].toString()` read from the raw (unsigned) document; 5.1.0 adds `getVerifiedXml` /
`getSignedAssertion` and processes only the canonical, signature-verified content. The advisory example is
"remove any character from the username". We could not build a wire message that separates the two releases
through the Logger: a comment inside the signed NameID is stripped by exclusive-c14n, so the signature stays
valid but the raw `textContent` is unchanged (no truncation); multi-root / two-assertion wrapping is rejected
by the hardened `@xmldom/xmldom` on both releases; `validateSignature` requires the signature to be a
self-referencing descendant of `assertions[0]` and rejects duplicate IDs, so a forged assertion cannot carry
a borrowed signature. The character-level divergence between the raw DOM and the c14n output that the
advisory exploits depends on the exact PoC vector, which is not published and not shippable from permitted
sources. Harness scaffolding (SP, driver with a `comment` transform) is in the scratchpad.

## #19 GHSA-f4g9 (CVE-2021-21238) — NOT-VERIFIABLE

pysaml2 6.4.1 → 6.5.0 (SP images built from `saml-py/case2/sp`). Source diff confirms the fix: 6.5.0 adds
XML-schema validation of the signed node (`_schema.validate(str(item))` in `sigver.py`). The advisory's
attack is a schema-invalid signature-wrapping document. The affected release 6.4.1 already carries the
CVE-2020-5390 fix (the signature Reference URI must equal the enclosing Assertion's own ID), so the plain
XSW of `saml-py/case3` is already rejected on 6.4.1; the distinct CVE-2021-21238 schema-wrapping PoC is not
shipped in the pysaml2 PyPI sdist (no `tests/` directory) and the GitHub repository source is outside the
permitted download set, so the exact wire message could not be obtained, and reconstructions could not be
validated to reproduce the 6.4.1-accept / 6.5.0-reject separation.

## #20 GHSA-vq6g (CVE-2026-57175) — NOT-RUN

social-auth-core SAML backend accepts a Response on the ACS without matching a previously issued
AuthnRequest (missing InResponseTo binding); fix 5.0.0 validates against stored AuthnRequest IDs. This is
in scope (the forged Response reaches the ACS over HTTP) and class A — the shipped SAML model already states
the checks S3 ("the Response answers the AuthnRequest the SP sent") and S8 ("no app access for a Response that
does not answer the SP's AuthnRequest"). It needs a bespoke social-auth-app-django deployment (social_core is
framework-agnostic and ships no runnable app); building and wiring that app was out of budget for this run.
No run folder was produced.

## Left running / leftovers

Nothing. All `msc-rs-runa56-*` containers removed; the two `msc-rs-runa56-pysaml2-*` images I built were
removed; the realm `msc-rs-runa56` was deleted. Base images (`node:24-bookworm`, `python:3.9-slim`) pre-existed
and were kept. node_modules build trees and the credentials file live only in the session scratchpad.
Recorded `events.jsonl` redact the token (`wresult`), carry no cookies, keys, certificates, passwords or
absolute paths.
