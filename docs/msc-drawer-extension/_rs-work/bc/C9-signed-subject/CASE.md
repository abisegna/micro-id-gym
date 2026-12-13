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

A second shape is handled too (samlify): the valid signature was moved and its Reference names an element
elsewhere in the document (ResponseSignatureCovers = other). `signatures()` then resolves the element the Reference
names by its unique ID and reads SignedSubjectNameID from that Assertion, or from the only Assertion inside it. The
Covers fields are unchanged.

## Gate

- Tests: `bc/test.sh` PASS 375 -> 378. SamlTest: (a) forged Assertion (admin) first, signed Assertion (alice)
  second -> AssertionSignatureStatus valid, AssertionCount 2, IdentityOutsideSignature != 0, SignedSubjectNameID
  alice; (b) moved Response signature over a nested genuine Response -> valid/other, SignedSubjectNameID alice.
- Regression `regress-C9.json` (pinned HEAD jar 6ae59d5a vs rebuilt jar, the tree's 14 models, --ids S26,W7):
  37240 comparisons, 0 differ, 0 unexplained. The stored corpus holds Logger-derived fields, not the messages, so
  this shows the Checker and the models are unchanged; the Logger change shows only where a message is read again.
- Jar: first part 57950974... (commit ceead5e5); with the moved-signature part
  SHA-256 0d51b74f6bc0b650cb1830fdf159cc515641c06690b504d0b6806067bf073e88.

## samlify GHSA-r683-v43c-6xqv (CVE-2025-47949), 2.9.1 affected / 2.10.0 fixed: DETECTED by S26

The stored rerun3 captures cannot be recomputed (they do not hold the SAMLResponse), and the stored crafted messages
had expired. New run with the rerun3 harness unchanged (same sp.js, craft.js, fitted model, throw-away keys;
`samlify/driver.sh`, SP without a published port, Logger in its network namespace), Logger and Checker = jar 0d51b74f.
Raw: `samlify/runs/<release>-<scenario>-<n>/checker-report.json`; table `samlify/verdicts.txt`.

| cell | S26 | S22 | S23 | served | SignedSubjectNameID |
|---|---|---|---|---|---|
| 2.9.1 attack | 5/5 | 5/5 | 5/5 | attacker-admin | rs-tester |
| 2.9.1 conforming | 0/5 | 0/5 | 0/5 | rs-tester | rs-tester |
| 2.10.0 attack | 0/5 | 5/5 | 5/5 | rs-tester | rs-tester |
| 2.10.0 conforming | 0/5 | 0/5 | 0/5 | none (SP refuses, as in rerun3) | rs-tester |

S26 is violated 5/5 on the affected attack and 0/5 on the fixed attack and on the conforming runs. S22/S23 fail on
both attack cells (two Assertions on the wire, access granted) and do not separate. Limits, reported apart:
missing:T1/T2 in every cell (no live IdP leg); 2.10.0 refuses the conforming Response-level signature
(unexpected:Error, missing:T4), so that cell has no served account.

## CXF GHSA-3336-h95j-hvvf (CVE-2015-5253): S26 separates on the RECOMPUTED captures (not a new run)

Id verified on github.com/advisories: org.apache.cxf:cxf-rt-rs-security-sso-saml, affected <= 2.7.17, 3.0.0-3.0.6,
3.1.0-3.1.2; patched 2.7.18, 3.0.7, 3.1.3. runA78 ran 3.1.2 / 3.1.3 against a realm of the shared Keycloak, which this
tag must not touch, so no new run was made. `cxf/recompute.py` rebuilds the message of each of the 20 runA78 runs from
the genuine Response its driver saved (attack = the same prepend-sv transform), derives the fields with the C9 Logger
and replaces in the stored ACS event only the fields that differ (`cxf/recomputed/<run>/field-diff.json`), then runs
the Checker (jar 0d51b74f, model of runA78). Conforming runs: no field differs (the rebuilt message reproduces the
stored fields). Attack runs: AssertionSignatureStatus/Covers/Signer and SignedSubjectNameID appear (the signed second
Assertion), IdentityOutsideSignature 0 -> 3.

| cell | S26 | S22 | S23 | served | SignedSubjectNameID |
|---|---|---|---|---|---|
| 3.1.2 attack | 5/5 | 5/5 | 5/5 | victim@example.test | samltester@example.test |
| 3.1.2 conforming | 0/5 | 0/5 | 0/5 | samltester@example.test | samltester@example.test |
| 3.1.3 attack | 0/5 | 5/5 | 5/5 | samltester@example.test | samltester@example.test |
| 3.1.3 conforming | 0/5 | 0/5 | 0/5 | samltester@example.test | samltester@example.test |

This is a recomputation over stored events with five fields replaced, not a capture: it must be confirmed by a run of
the runA78 harness with this jar before it is counted as DETECTED. S20/S21 fail in all four cells (model limit of
that harness, present in the runA78 reports too).
