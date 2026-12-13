# runDrec: the 11 class-D "attack not given by the allowed texts" advisories (BACKLOG hold)

Tag `runDrec`. Task (user approval 2026-12-13): run the eleven class-D rows of `NOT-RUN-PLAN.md` marked
"attack not given by the allowed texts", building the attack from the advisory's own description, each marked
`**` as a reconstruction; if the reconstruction cannot be built from the description, say so with the reason
and do not write it from memory of a PoC. Ports 12600-12649 only. Reference jar `b8bfd6fa1b395a73`
(git 371e9ad0), extracted read-only from history into the scratchpad (HEAD jar is now `e81bdc65`, maintained by
agent bc; not used here). Advisory texts: `adv/` (api.github.com and github/advisory-database raw).

Release pairs are taken from each advisory's own `first_patched_version`; the affected release is the release
just below it. **Every one of the eleven advisories has a fixed release** (no NO-FIX case).

## One-line verdict table

| # | Advisory | Product | affected -> fixed | Status |
|---|---|---|---|---|
| 1 | GHSA-5684-g483-2249 | gosaml2 | v0.4.0 -> v0.5.0 | NOT-VERIFIABLE (mechanism not in the allowed text; class reconstruction rejected by the library) |
| 2 | GHSA-xhqq-x44f-9fgg (CVE-2020-29509) | gosaml2 | v0.5.0 -> v0.6.0 | NOT-VERIFIABLE (same; encoding/xml byte-level quirk) |
| 3 | GHSA-2x32-jm95-2cpx (CVE-2020-27847) | dex | <2.27.0 -> 2.27.0 | NOT-VERIFIABLE (same goxmldsig/gosaml2 mechanism; not in the allowed text) |
| 4 | GHSA-m9hp-7r99-94h5 (CVE-2020-26290) | dex | <2.27.0 -> 2.27.0 | NOT-VERIFIABLE (bundles goxmldsig + 3 encoding/xml CVEs via external refs) |
| 5 | GHSA-433w-mm6h-rv9p | netlify/gotrue | <1.0.0 -> 1.0.0 | NOT-VERIFIABLE (only bundles the gosaml2 + goxmldsig sub-advisories) |
| 6 | GHSA-j2hr-q93x-gxvh (CVE-2024-47832) | ssoready | <7f92a06 -> 7f92a06 | NOT-VERIFIABLE (advisory states the mechanism is deliberately withheld) |
| 7 | GHSA-52jx-g6m5-h735 (CVE-2025-27509) | fleetdm/fleet | 4.64.1 -> 4.64.2 | NOT-RUN (no wire mutation named; needs full MySQL+Redis+Fleet stack) |
| 8 | GHSA-4vc4-m8qh-g8jm (CVE-2025-25291) | ruby-saml | <1.12.4 -> 1.12.4 | NOT-VERIFIABLE (REXML/Nokogiri parser differential; divergent XML not in text) |
| 9 | GHSA-754f-8gm6-c4r2 (CVE-2025-25292) | ruby-saml | 1.17.0 -> 1.18.0 | NOT-VERIFIABLE (same parser differential; not reproduced earlier with period-correct parsers) |
| 10 | GHSA-9v8j-x534-2fx3 (CVE-2025-66567) | ruby-saml | <=1.12.4 -> 1.18.0 | NOT-VERIFIABLE (incomplete-fix of the same parser differential) |
| 11 | GHSA-hw46-3hmr-x9xv | omniauth-saml | 2.2.0 -> 2.2.3 (and 2.1.3, 1.10.6) | NOT-VERIFIABLE (thin wrapper of ruby-saml; same parser differential) |

No advisory in this set reached a DETECTED/NOT-DETECTED verdict, because in every case the concrete wire-level
mutation that the advisory relies on is **not contained in any allowed text** (it lives in a referenced
non-allowed advisory or PoC, is a byte-level parser/canonicalisation quirk, or is explicitly withheld). The one
family that fits the existing lightweight SP harness (gosaml2) was built and run to prove this empirically
rather than assert it.

## Cases 1-2: gosaml2 (built and run on the saml-go SP harness)

I deployed a gosaml2 SP (sources `sp/main.go`, `sp/keys.go`; `RetrieveAssertionInfo`, signature validation on,
served account echoed at `/app` as JSON), the shared Keycloak with my own realm `msc-rs-runDrec` (SAML client,
one test user; realm deleted at the end), and the reference-jar MSC Logger + Checker, exactly as the `saml-go`
crewjam case that was DETECTED by S26. Module resolution (confirms the release pairs):

- gosaml2 v0.4.0 -> goxmldsig `v0.0.0-20180430223755` (pre-1.0, the release vulnerable to CVE-2020-15216).
- gosaml2 v0.5.0 -> goxmldsig v1.1.0 (signature-fixed; this is the fix for GHSA-5684) but **no**
  xml-roundtrip-validator (so v0.5.0 is the affected release for GHSA-xhqq / CVE-2020-29509).
- gosaml2 v0.6.0 -> goxmldsig v1.1.0 **+** mattermost xml-roundtrip-validator (the fix for GHSA-xhqq).

### Why the reconstruction cannot be built from the description

The allowed texts give only the class, never the wire mutation:
- GHSA-5684: "modify the document, bypassing signature validation ... pass off the altered document as a signed
  one"; it defers to the goxmldsig advisory GHSA-q547-gmf8-8jr7, whose own text is likewise only "with a
  carefully crafted XML file, an attacker can completely bypass signature validation".
- GHSA-xhqq (CVE-2020-29509): "mutate the XML document in such a way that gosaml2 will trust a different portion
  of the document than was signed". The concrete mechanism (Go `encoding/xml` attribute-namespace-prefix
  instability) is described only in the Mattermost `xml-roundtrip-validator` write-up, which is not an allowed
  source.

The description-derivable reconstructions of the class ("signature wrapping / trust a different portion than
signed"), marked `**`, were built and run against the affected release v0.4.0 (reference jar `b8bfd6fa`,
evidence in `evidence/`):

- `**multi**` (two Assertions: genuine signed first, forged unsigned copy with Subject=`victim-forged`): the
  library returns `error validating response: invalid to have both signed and unsigned assertions` -> HTTP 401,
  no account served. Checker: S22 fail, **S26 not evaluable** (nothing served), `missing:T4`.
- `**wrap**` (genuine signed Assertion hidden in a Response-level `Extensions`, forged unsigned Assertion as the
  Response's Assertion): the library returns `found assertion with unexpected parent element: Extensions` ->
  HTTP 401. Same checker outcome.
- conforming: HTTP 200, `/app` serves `tester`, **no violation** (S20-S26 all pass).

So the only reconstructions that follow from the description are rejected by gosaml2's own checks
(`validateAssertionSignatures`: assertions must be direct children of the Response and a Response may not mix
signed and unsigned Assertions). The actual CVEs exploit goxmldsig's reference resolution (CVE-2020-15216) and
Go's `encoding/xml` re-serialisation (CVE-2020-29509): a byte-level crafted document that is not derivable from
the one-sentence advisory text and that the brief forbids reconstructing from a PoC. Hence **NOT-VERIFIABLE**.
S26, the constraint that would detect a served-forged-account, cannot even be exercised because the attack never
produces a served account on the affected release.

## Cases 3-5: dex, gotrue (Go, same mechanism)

- dex CVE-2020-27847 (GHSA-2x32) and CVE-2020-26290 (GHSA-m9hp) are the dex SAML connector hit by the **same**
  goxmldsig signature bypass plus the three Go `encoding/xml` instabilities (CVE-2020-29509/29510/29511). The
  GHSA-m9hp text names the classes but points to the goxmldsig advisory and the Mattermost write-ups for the
  mechanism; GHSA-2x32 says only "SAML Signature Validation ... bypass". The concrete mutation is not in any
  allowed text, so it is NOT-VERIFIABLE for the same reason as the gosaml2 cases (dex would additionally need a
  full dex server with an upstream SAML IdP, but the verdict does not depend on that).
- gotrue GHSA-433w has no mechanism of its own: its text only bundles the gosaml2 and goxmldsig sub-advisories.
  NOT-VERIFIABLE (inherits the unreconstructable gosaml2/goxmldsig mutation).

## Case 6: ssoready CVE-2024-47832

The advisory text states explicitly: the mechanism "exploits differential behavior between XML parsers" and
"the reporter and I have agreed to not disclose it in detail publicly at this time." The mechanism is withheld
by the advisory itself, so no attack can be built from the description. NOT-VERIFIABLE.

## Case 7: fleet CVE-2025-27509

The text says an attacker can "craft a specially-formed SAML response to forge authentication assertions"
(class: forged/wrapped SAML assertion), but names no wire-level mutation, and Fleet requires its full runtime
(MySQL + Redis + the Fleet server) to exercise SSO. With no concrete mutation in the allowed text and a heavy
stack on a shared, disk-constrained host, this is reported as NOT-RUN (deployment weight; mutation not named).

## Cases 8-11: ruby-saml x3 + omniauth-saml

All four are the REXML-vs-Nokogiri parser differential: "the parsers can generate entirely different document
structures from the same XML input ... Signature Wrapping". The advisory gives the class but not the concrete
XML that makes the two Ruby parsers diverge; that divergent document is the whole PoC and is absent from the
text. A prior agent (`saml-ruby/RUBY.md`, BACKLOG) already could not reproduce the bypass with period-correct
parsers. The concrete mutation cannot be built from the description, so NOT-VERIFIABLE (omniauth-saml is a thin
wrapper of ruby-saml and inherits the same mechanism).

## Files

- Harness (path-clean, no `/Users`, no secrets): `lib.py`, `kc_admin.py`, `kc_setup.py`, `driver.py`,
  `runner.py`, `summary.py`, `build_go.sh`; SP source `sp/main.go`, `sp/keys.go`, `sp/go.mod`, `sp/go.sum`,
  `sp/modules-*.txt`; model `models/reference-saml-sso.deploy.json`.
- Evidence (gosaml2 v0.4.0, reference jar b8bfd6fa): `evidence/v0.4.0-conforming.report.json`,
  `evidence/v0.4.0-attack-multi.report.json`, `evidence/v0.4.0-attack-wrap.report.json`,
  `evidence/driver-outcomes.txt`.
- Advisory texts: `adv/`.
- Not in the repo (scratchpad, cleared at session end): the three SP binaries, the extracted reference jar,
  the full smoke run directories (events/proxy/driver logs), the Go module/build caches.

## Leftovers

Nothing running. Realm `msc-rs-runDrec` created and deleted (204 then 404). All `msc-rs-runDrec-sp` containers
removed. No image built; `golang:1.22-alpine` (the shared Go base used by the saml-go harness) was pulled and
left in place deliberately, since removing a shared base image would disrupt other agents. The shared Keycloak,
port 8765 and all other agents' folders were not touched.
