# dgrp3 — ruby-saml parser-differential signature-wrapping advisories (class D)

Date 2026-12-13. Tag `dgrp3`. No git-tracked file modified. No containers left running. No Keycloak
touched (no realm created: the reproduction was done offline in a throw-away ruby container, so no IdP was
needed). Ports 13400-13449 were not needed (offline harness only).

Checker jar pinned: SHA-256 `6ae59d5a414ac834…` (commit `637b5188`, the jar the task names). HEAD had since
advanced one commit (`716fc899`, `eb84f584…`, EncryptedAssertion) — that change post-dates this task, so the
named pin `6ae59d5a` was used. Recorded in `jar_sha256.txt`. The jar was NOT exercised (see below): with no
reproduced bypass there is no wire trace to feed the Checker, so no `checker-report.json` was produced and no
detection verdict is claimed.

## The four advisories all reduce to ONE ruby-saml flaw, fixed in 1.18.0

| GHSA | CVE | product | affected → fixed | mechanism (from advisory) |
|---|---|---|---|---|
| GHSA-4vc4-m8qh-g8jm | CVE-2025-25291 | ruby-saml | 1.17.0 (`>=1.13.0,<1.18.0`) → 1.18.0 | **DOCTYPE** parser differential (REXML vs Nokogiri) → signature wrapping |
| GHSA-754f-8gm6-c4r2 | CVE-2025-25292 | ruby-saml | 1.17.0 (`>=1.13.0,<1.18.0`) → 1.18.0 | **namespace** parser differential → signature wrapping |
| GHSA-9v8j-x534-2fx3 | CVE-2025-66567 | ruby-saml | `<1.18.0` → 1.18.0 | "incomplete fix for CVE-2025-25292" — same namespace parser-differential class |
| GHSA-hw46-3hmr-x9xv | (none) | omniauth-saml | 2.2.0-2.2.2 → 2.2.3 | **wrapper**: "upgrade the ruby-saml requirement to v1.18.0". No distinct wire mechanism. |

All advisories point at the same two ruby-saml fix commits (`e9c1cdbd`, `e76c5b36`) and the same release
(1.18.0). omniauth-saml GHSA-hw46 only bumps its ruby-saml dependency constraint; the vulnerable behaviour
lives entirely in ruby-saml. CVE-2025-66567 ("incomplete fix for 25292") is a later-disclosed residual of
the same namespace-differential class, also fixed only in 1.18.0. So the attack is reconstructed once and the
verdict is shared.

Reconstruction (**): built from the advisory text only (the GitHub/PortSwigger write-ups publish the working
payload as images only — outside the allowed sources; the brief permits only the GitHub advisory API). The
prior `saml-ruby` agent confirmed no payload text exists in the advisories, GHSL write-up, or the ruby-saml
test suite.

## Verdict: NOT-VERIFIABLE (attack not fully reproducible from allowed sources)

A **real** parser differential WAS reconstructed and empirically confirmed to defeat the wrapping-specific
guards that ruby-saml 1.17.0 relies on — advancing well beyond the prior agent's four failed probes — but the
always-on XSD structure check (`validate_structure`) blocks a complete `is_valid?` bypass with any construct
derivable from the text. No "affected release accepts and serves the victim" cell exists, so the paper's
5-attack / 5-conforming detection experiment cannot be run. Reported honestly as a miss; no runs fabricated.

### The reproduced differential (period-correct rexml 3.2.6, nokogiri 1.16.5 / libxml2 2.12.7)

ruby-saml 1.17.0 resolves the signed element two ways (`lib/xml_security.rb#validate_signature`,
`lib/onelogin/ruby-saml/response.rb`):
- signature digest + duplicate-ID guard: Nokogiri `document.xpath("//*[@ID=$id]")`, reject if `length > 1`;
- served identity: REXML `/p:Response/a:Assertion[@ID=$id]/a:Subject/a:NameID`.

Winning primitive (`probe3.rb`, log in `diff-evidence.log`): a forged victim `<saml:Assertion>` whose ID
attribute is written `e:ID="ID_GEN"` with the prefix bound to the **empty namespace URI** `xmlns:e=""`.
- Nokogiri/libxml2 treats `e:ID` as a prefixed (namespaced) attribute → `//*[@ID]` does **not** match it →
  count = 1 (only the genuine) → duplicate-ID guard passes, digest over the genuine assertion verifies.
- REXML treats `e:ID` under the empty URI as the null-namespace attribute `ID` → `[@ID='ID_GEN']` matches the
  forged → served NameID = **VICTIM**.

This is faithful to CVE-2025-25292's "namespace handling parser differential" and reproduces the advisory's
core claim ("the parsers generate entirely different document structures from the same XML input").

### What it defeats, and the wall

End-to-end validation with a throw-away IdP key (`sv2.rb`, `diag.rb`; keys generated at run time, never
stored):
- conforming (single signed assertion): `is_valid? = true`, `name_id = ATTACKER` on BOTH 1.17.0 and 1.18.0 —
  harness is correct.
- attack, 1.17.0: the **signature path is bypassed** — `name_id = VICTIM`, and the signature error is ABSENT
  (on 1.18.0 the same payload yields "Invalid Signature on SAML Response": the 1.18.0 `safe_load_xml` fix
  defeats the differential). The duplicate-ID guard and `validate_num_assertion` can also be evaded (by hiding
  the genuine assertion from REXML's `//a:Assertion` count with the same empty-prefix trick on its element).
- Remaining blocker: `validate_structure` (XSD `saml-schema-protocol-2.0.xsd`) is always in the validation
  list and validates Nokogiri's full tree. Every wrapping element visible to Nokogiri breaks the schema
  (`Assertion` requires a real `xs:ID`); hiding the forged from Nokogiri entirely requires the
  tokenization/DOCTYPE payload that is published only as images. So `is_valid?` is `false` on BOTH releases
  (1.17.0 via XSD + num_assertion; 1.18.0 via its stricter parse) — no separation, no served victim on the
  wire.
- DOCTYPE route (CVE-2025-25291) is additionally dead in this codebase: `xml_security.rb` sets
  `REXML::Document::entity_expansion_limit = 0`, so the internal-subset entity primitive cannot materialise
  forged markup in REXML.

## Per-advisory status

- CVE-2025-25291 / GHSA-4vc4-m8qh-g8jm (ruby-saml 1.17.0 → 1.18.0): **NOT-VERIFIABLE** — DOCTYPE differential
  reconstruction not reproduced (entity expansion disabled in-library; working payload image-only).
- CVE-2025-25292 / GHSA-754f-8gm6-c4r2 (ruby-saml 1.17.0 → 1.18.0): **NOT-VERIFIABLE** — namespace
  differential reconstructed and confirmed at the signature/guard layer, but full `is_valid?` bypass blocked
  by always-on XSD validation; no affected "serves victim" cell.
- CVE-2025-66567 / GHSA-9v8j-x534-2fx3 (ruby-saml `<1.18.0` → 1.18.0): **NOT-VERIFIABLE** — same namespace
  class, same mechanism and wall.
- GHSA-hw46-3hmr-x9xv (omniauth-saml 2.2.0-2.2.2 → 2.2.3): **NOT-VERIFIABLE** — dependency-bump wrapper of the
  above; no independent wire mechanism.

## Files
- `probe2.rb`, `probe3.rb` — parser-differential probes (REXML vs Nokogiri views).
- `sign_validate.rb`, `sv2.rb` — offline IdP signer + real `is_valid?` on 1.17.0 and 1.18.0.
- `diag.rb` — `collect_errors` diagnostic (which guard stops the attack).
- `diff-evidence.log` — captured output of the above.
- `Dockerfile.probe` — period-correct image recipe (ruby:3.3-slim + rexml 3.2.6 + nokogiri 1.16.5 +
  ruby-saml 1.17.0/1.18.0).
- `jar_sha256.txt` — pinned Checker jar hash.

## Cleanup
- Probe image `msc-dgrp3-probe:1` removed. Base image `ruby:3.3-slim` was pre-existing → kept.
- All containers were `--rm`; nothing left running. No Keycloak realm created. No ports held.
