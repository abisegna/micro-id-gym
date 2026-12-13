# recheck5 — re-verification of the five cases runA56 left NOT-VERIFIABLE / NOT-RUN

Tag `recheck5`. All work under `_rs-work/recheck5/`. Reference jar
`frontend/msc-logger-2/msc-logger-2.jar`, SHA-256 prefix `e81bdc65b3e743f1` — not modified; no model,
Logger, Checker or jar changed. Ports 12100–12149 only. Shared Keycloak, port 8765 and other agents' dirs
untouched. New-evidence lever (per brief): the regression test / fixtures that each fix commit adds are the
published PoC, and the upstream test suite at the fixed tag is a permitted source — a source runA56 did not
fully use.

| # | Advisory / CVE | Package | Affected→Fixed | runA56 | recheck5 |
|---|---|---|---|---|---|
| 1 | GHSA-8gqj-226h-gm8r / CVE-2025-46573 | passport-wsfed-saml2 | 4.6.3→4.6.4 | NOT-VERIFIABLE | **NOT-VERIFIABLE** (sources exhausted) |
| 2 | GHSA-m837-g268-mmv7 / CVE-2025-54369 | @node-saml/node-saml | 5.0.1→5.1.0 | NOT-VERIFIABLE | **VECTOR FOUND, NOT-RUN** |
| 3 | GHSA-4mxg-3p6v-xgq3 / CVE-2025-54419 | @node-saml/passport-saml | 5.0.1→5.1.0 | NOT-VERIFIABLE | **VECTOR FOUND, NOT-RUN** |
| 4 | GHSA-f4g9-h89h-jgv9 / CVE-2021-21238 | pysaml2 | 6.4.1→6.5.0 | NOT-VERIFIABLE | **DETECTED (S23, S26)** |
| 5 | GHSA-vq6g-g6c7-5f2j / CVE-2026-57175 | social-auth-core | <5.0.0→5.0.0 | NOT-RUN | **VECTOR FOUND, NOT-RUN** |

## Case 4 — DETECTED (full detail in `case4/CASE.md`)

Fix commit `IdentityPython/pysaml2@1d8fd268` ships `tests/test_xsw.py` + `tests/xsw/*.xml`. Fetched from the
v6.5.0 tree; empirical replay against both built SPs isolated the one fixture that separates the releases:
`tests/xsw/signed-xsw-assertion-in-assertion-first-sig.xml` (genuine inner Assertion `the-name-id` nested in
a forged outer Assertion `attack-name-id`). 6.4.1 serves `attack-name-id` (200); 6.5.0 rejects ("Invalid
document format"). Full SP-initiated flow through the reference proxy, own pysaml2 IdP signing conforming
responses with the same test key (RSA-SHA256). Raw counts from `case4/runs/*/checker-report.json`:
S23 and S26 fail 5/5 affected-attack, 0/5 fixed-attack, 0/10 conforming (the detection); S22 fails on both
attack cells (two assertions); S27/S28/S3/S4/S8 fire on the affected attack only (incidental to the static
fixture's timestamps/InResponseTo, reported separately per CRITERION-DECISION.md). Reconstruction via the
official fix-commit PoC fixture. Images `msc-rs-recheck5-pysaml2:{6.4.1,6.5.0}` (removed at end).

## Cases 2 & 3 — VECTOR FOUND, NOT-RUN

Shared fix commit `node-saml/node-saml@31ead941` (passport-saml 5.1.0 pulls node-saml 5.1.0). Flaw: the
assertion is read from the unsigned original document, not the signature-verified content ("remove any
character from the username"). The fixed-tag test suite (`v5.1.0/test/tests.spec.ts`,
`test/test-signatures.spec.ts`, fixtures under `test/static/{valid,invalid}/`) carries the concrete PoCs,
e.g. the inline OneLogin Response with "extra unsigned & altered assertion" and the `<ds:Object>`-nested
assertion, and `response.root-resigned-by-attacker-assertion-unsigned-attackers-cert-at-keyinfo.xml`; the
regression asserts 5.1.0 rejects with /Invalid signature/. So a PoC exists in a permitted source — contrary
to runA56's "not published / not shippable". Not run here: each needs a node-saml / passport-saml SP harness
and both npm releases built (saml-node2 ships only samlify and saml2-js SPs, no reuse), which exceeded this
session after case 4. In scope, class A (S22/S23/S26).

## Case 5 — VECTOR FOUND, NOT-RUN

Fix PR `python-social-auth/social-core#1794`, commit `5c72f711`. `social_core/backends/saml.py` now stores
the AuthnRequest id in the session (`{name}_{idp_name}_authn_request_id`) and in `auth_complete` compares it
to the Response `InResponseTo` with `constant_time_compare`, raising "SAML login failed: invalid
InResponseTo" / "missing AuthnRequest ID" (lines 282–382). Vector: a SAML Response posted to the ACS whose
`InResponseTo` is absent or does not match the SP's issued AuthnRequest, accepted for account association by
<5.0.0. Maps to the shipped SAML requirements S3 (`T3.InResponseTo == T1.ID`) and S8 (no app access if S3
violated). Not run: social_core is framework-agnostic and ships no runnable app; it needs a bespoke
social-auth-app-django deployment with a SAML IdP, which exceeded this session after case 4. In scope, class A.

## Case 1 — NOT-VERIFIABLE (every permitted source checked)

Attribute/NameID smuggling. Fix commit `auth0/passport-wsfed-saml2@e5cf3cc2` (per advisory). Sources checked
for a vector, each lacking it: (a) the GitHub repository — `github.com/auth0/passport-wsfed-saml2` returns
404 (not public), so repo source, tags `v4.6.3/v4.6.4`, the fix commit and any test suite are unreachable
(`raw.githubusercontent.com` 404 for `main`/`HEAD`/`v4.6.4`/the commit sha); (b) the npm 4.6.4 tarball ships
only `lib/`, `README`, `package.json`, `LICENSE` — no `test/`, spec or XML fixture; (c) the advisory text
(`api.github.com/advisories/GHSA-8gqj-226h-gm8r`) and NVD publish no PoC payload. runA56 additionally
diffed the installed 4.6.3→4.6.4 `lib` (xpath narrowed to `//Assertion[1]/…`) and ran the WS-Fed / SAML-P
passive path, where the pre-existing one-Assertion guard (the CVE-2022-23505 fix) already blocks a second
Assertion, so forged attributes cannot reach the reader without breaking the signature. With the PoC
unavailable in every permitted source, the 4.6.3-accept / 4.6.4-reject separation cannot be reproduced.

## Left running / leftovers

Nothing running. All `msc-rs-recheck5-*` containers removed; the two `msc-rs-recheck5-pysaml2` images I built
were removed. Base image `python:3.7-slim` pre-existed and was kept. Build tree, the pysaml2 public test
key/cert and package caches live only in the session scratchpad (never in the repo). Recorded `events.jsonl`
carry only synthetic NameIDs (`name-id`, `attack-name-id`) and the public pysaml2 test cert — no private key,
cookie, password or absolute path.
