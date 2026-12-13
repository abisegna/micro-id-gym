# runA34 — Class A groups A3 (Ruby SAML SP) and A4 (PHP SAML SP)

Date 2026-12-13. Tag `runA34`. Ports 11700-11749. No git-tracked file modified; no state-changing git command run.

Class A: the shipped SAML model `frontend/msc-logger-2/config/reference-saml-sso.json` (constraints S1, S20-S32)
is used unchanged, fitted only in deployment values (S1 ACS URL, S20 issuer map, `trustedSigners` fingerprint).
No model, Logger, Checker or jar was changed. Checker command and `--json` output per BRIEF.md.

Logger/Checker jar actually shipped at HEAD (`df77ba39`): `frontend/msc-logger-2/msc-logger-2.jar`
SHA-256 `e81bdc65b3e743f15b39eefddfe964a72eca7e4a562f3242a1503ae59f4e995c`. NOTE: BRIEF.md still prints the
older reference prefix `b8bfd6fa1b395a73` (the jar at commit `371e9ad0`); the shipped jar at HEAD is a
superset (adds R8/R9/S27-S32) and leaves S20-S26 unchanged. Per the brief ("do not change the jar; use the
shipped one") the shipped HEAD jar was used.

Detection criterion (CRITERION-DECISION.md): an advisory is DETECTED if the requirement for its check is
violated in 5/5 attack runs on the affected release and 0/5 on the fixed release; conforming-run violations on
other requirements are reported separately as model limits. 5 attack + 5 conforming runs per release (20/case).

IdP: shared Keycloak 26.4.0 (127.0.0.1:8080), own realm `msc-rs-runA34` (user `tester`, SAML clients signed,
HTTP-POST, nameid=username). The realm is deleted at cleanup. Test password generated at run time, never stored
in the repo and verified absent from every recorded file.

## Summary

| # | Advisory | CVE | Product | affected → fixed | Attack | Separator (5/5 aff, 0/5 fix) | Verdict |
|---|---|---|---|---|---|---|---|
| 6 | GHSA-94hm-8q65-rmxm | CVE-2017-11430 | omniauth-saml | 1.9.0 → 1.10.0 | XML comment in NameID (PoC) | S26 | DETECTED |
| 7 | GHSA-x2fr-v8wf-8wwv | CVE-2017-11428 | ruby-saml | 1.6.0 → 1.7.0 | XML comment in NameID (PoC) | S26 | DETECTED |
| 8 | GHSA-cvp8-5r8g-fhvq | — | omniauth-saml | 2.1.0 → 2.1.2 | signature wrapping, CVE-2024-45409 (PoC) | S23, S26 | DETECTED |
| 9 | GHSA-x4h9-gwv3-r4m4 | CVE-2025-66568 | ruby-saml | 1.17.0 → 1.18.0 | libxml2 empty-canonicalization | — | NOT-VERIFIABLE |
| 10 | GHSA-7gh2-8q93-87hp | CVE-2018-5387 | gogentooss/samlbase | 1.2.6 → 1.2.7 | XML comment in NameID | — | NOT-VERIFIABLE |
| 11 | GHSA-g888-g2pp-82hf | CVE-2018-7711 | simplesamlphp/saml2 | 3.1.3 → 3.1.4 | openssl error-code bypass | — | NOT-VERIFIABLE |
| 12 | GHSA-r8v4-7vwj-983x | CVE-2016-9814 | simplesamlphp/saml2 | 2.3.2 → 2.3.3 | return-value→bool bypass | — | NOT-VERIFIABLE |
| 13 | GHSA-ww7x-3gxh-qm6r | CVE-2023-49087 | simplesamlphp/saml2 | 5.0.0-alpha.12 → 5.0.0-alpha.13 | SignedInfo non-canonical validate | — | NOT-VERIFIABLE |
| 14 | GHSA-5j8p-438x-rgg5 | — | onelogin/php-saml | 4.3.0 → 4.3.1 | xmlseclibs empty-canonicalization | — | NOT-VERIFIABLE |

Version pairs are the advisory's own ranges: last affected vs `first_patched_version` (all 9 have a fix; none
is NO-FIX). Deviations from NOT-RUN-PLAN version picks are noted per case below.

## A3 — DETECTED cases (raw per-cell codes; source `ruby/src/caseN/<cell>/checker-report.json`, `caseN/summary.json`)

### Case 7 — ruby-saml CVE-2017-11428 (GHSA-x2fr-v8wf-8wwv). DETECTED. PoC.
Affected 1.6.0 / fixed 1.7.0 (`first_patched_version` 1.7.0). SP = shipped `ruby/src/app.rb` (onelogin/ruby-saml
direct), period image on `ruby:2.4` (nokogiri 1.8.5) — modern REXML on Ruby 3.3 rejects ruby-saml 1.6's signature
XPath, so a period base is required; genuine logins validate correctly on it. Attack `commentxml`: an XML comment
is inserted into the signed NameID text. Exclusive C14N (comments excluded) leaves BOTH signatures valid, so S22
passes; ruby-saml < 1.7.0 reads the NameID with REXML `.text` returning only the first text node, so the SP serves
a truncated account (`tes`) that differs from the signed subject (`tester`). This is the exact DOM-traversal/
canonicalization mechanism the advisory names (a faithful PoC, not a reconstruction).

| cell | S-fails (×5) | served |
|---|---|---|
| 1.6.0 conforming | none | tester |
| 1.6.0 attack | **S26** | tes |
| 1.7.0 conforming | none | tester |
| 1.7.0 attack | none | tester |
S26 (served account = signed-subject NameID) violated 5/5 affected-attack, 0/5 fixed-attack, 0 conforming
violations → criterion met. Separator S26.

### Case 6 — omniauth-saml CVE-2017-11430 (GHSA-94hm-8q65-rmxm). DETECTED. PoC.
Affected 1.9.0 / fixed 1.10.0. SP = own OmniAuth-SAML Rack app (`omniauth/src/app_omni.rb`, same /login,/acs,/app
routes). The omniauth-saml fix is a mandated ruby-saml floor bump, so ruby-saml is pinned to the period
deployment: affected 1.9.0 + ruby-saml 1.6.0; fixed 1.10.0 + ruby-saml 1.7.0 (both on `ruby:2.4`). Same
`commentxml` attack.

| cell | S-fails (×5) | served |
|---|---|---|
| 1.9.0 conforming | none | tester |
| 1.9.0 attack | **S26** | tes |
| 1.10.0 conforming | none | tester |
| 1.10.0 attack | none | tester |
Separator S26 (5/5 aff, 0/5 fix, 0 conforming).

### Case 8 — omniauth-saml GHSA-cvp8-5r8g-fhvq (CVE-2024-45409 downstream). DETECTED. PoC.
The advisory is "ruby-saml signature wrapping (≤1.16.0); omniauth-saml bumped ruby-saml to 1.17". Fixed releases
are 1.10.5 / 2.1.2 / 2.2.1. The NOT-RUN-PLAN pair 2.1.1 → 2.1.2 is NOT reproducible as affected: omniauth-saml
2.1.1 (and 1.10.4) gemspecs already require ruby-saml ~>1.17 (the fix), so they cannot carry a vulnerable
dependency. The last release in the advisory's 2.x affected range (>=2.0.0,<2.1.2) whose gemspec still allows a
vulnerable ruby-saml is **2.1.0**. Used: affected 2.1.0 + ruby-saml 1.16.0; fixed 2.1.2 + ruby-saml 1.17.0 (on
`ruby:3.3-slim`, nokogiri 1.16.5). Attack = the `wrap45409` transform of saml-ruby/case-45409 (forged floating
`<ds:Reference>`, victim NameID), reused unchanged.

| cell | S-fails (×5) | served |
|---|---|---|
| 2.1.0 conforming | none | tester |
| 2.1.0 attack | S22, **S23**, **S26** | victim-impersonated |
| 2.1.2 conforming | none | tester |
| 2.1.2 attack | S22 | (rejected) |
S22 fails on both (the wrapped wire is malformed) — not separating. S23 (no app access after untrusted-signature
Response) and S26 separate: 5/5 affected-attack, 0/5 fixed-attack, 0 conforming violations → criterion met.
Separators S23, S26.

Conforming-run violations on other requirements: none observed in any DETECTED case (all conforming cells 0/5).

## NOT-VERIFIABLE cases — exact cause

- **9 — ruby-saml CVE-2025-66568.** Fix 1.18.0 exists (not NO-FIX). The attack forces libxml2 canonicalization to
  return an empty string so the digest is computed over "" (or replays a signature over the empty canonical form).
  The advisory publishes NO payload and does not characterise the malformed input concretely; reproduction was not
  achieved. Consistent with the prior saml-ruby agent's miss on the sibling parser-differential CVE-2025-25291/25292.
  Reported as a miss (reconstruction, not achieved), not a NOT-DETECTED.
- **10 — samlbase CVE-2018-5387.** Fix 1.2.7 exists. Fails selection condition 3 (runnable locally): the affected
  (1.2.6) and fixed (1.2.7) releases cannot be downloaded from any official source — the Packagist dist zipball
  404s and both upstream repos (github.com/GoGentoOSS/SAMLBase, github.com/Wizkunde/SAMLBase) return 404. No
  artifact. (No unofficial mirror was used, per the download policy.)
- **11 — saml2 CVE-2018-7711.** Fix 1.10.6/2.3.8/3.1.4. Bypass depends on a native signature-validation call
  returning the error code -1 being interpreted as the boolean true (period OpenSSL behaviour on a malformed
  signature). No wire payload published; reconstruction would need the exact period native-lib error path, and the
  passive scope forbids a mutation corpus. The sibling error-path case (saml-php/case4, CVE-2018-7644) was already
  not reproduced. Not reproducible.
- **12 — saml2 CVE-2016-9814.** Fix 1.8.1/1.9.1/1.10.3/2.3.3. Same error-path family (improper conversion of a
  return value to boolean in `validateSignature`). No published payload. Not reproducible (as 11).
- **13 — saml2 CVE-2023-49087.** Fix 5.0.0-alpha.13. The advisory's own reporter states: "No possibilities to
  exploit this were found during the investigation." No working exploit exists even per the discoverer; the flaw
  (validateReference uses the non-canonical SignedInfo) is only reachable if a separate PHP canonicalization bug is
  also present. No reproducible attack.
- **14 — php-saml GHSA-5j8p-438x-rgg5.** Fix 4.3.1 (forces patched xmlseclibs, CVE-2025-66475). Same
  empty-canonicalization mechanism as case 9, in xmlseclibs. No published payload. Not reproducible.

## Harness / reproduce

- Ruby: `ruby/src/rs_eval.py` (copied from saml-ruby/src, patched realm `msc-rs-runA34`, ports 11700/11701/11702,
  image prefix `msc-runa34-sp`) + `ruby/src/driver.py` (added `commentxml` transform, pure-Python comment
  injection). Period images: `Dockerfile.rs16`/`Gemfile.rs16` (ruby-saml 1.6.0), `Dockerfile.rs17`/`Gemfile.rs17`
  (1.7.0). Run: `MIG_REPO=<repo> RS_TEST_PW=<pw> RS_REPS=5 RS_TRANSFORM=commentxml RS_RUNS=caseN python3 -I
  rs_eval.py <aff> <fix>`.
- OmniAuth: `omniauth/src/app_omni.rb` + `Dockerfile`(ruby:2.4)/`Dockerfile.modern`(ruby:3.3-slim) with the
  per-release Gemfiles. Images retagged to `msc-runa34-sp:<rel>` so `rs_eval.py` drives them unchanged.
- Verdicts read only from `caseN/<cell>/checker-report.json` (raw). `caseN/summary.json` aggregates per cell.

## Cleanup

Realm `msc-rs-runA34` deleted. All `msc-runa34-sp:*` / `msc-runa34-omni:*` images removed; pulled base images
`ruby:2.4` and the samlbase scratch install removed; `ruby:3.3-slim`, `composer:2` were pre-existing and kept.
No container left running on 11700-11749. Shared Keycloak (realm msc-study, port 8080/8765) untouched.
