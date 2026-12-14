# nr7: four previously NOT-RUN advisories

All runs use the shipped MSC Logger (`frontend/msc-logger-2/msc-logger-2.jar`, SHA-256 prefix
`1a3175d7ea831c18`) and the shipped reference models, with only deployment values substituted
(`W1`/`W2`/`trustedSigners` for WS-Fed; `S1`/`S20` endpoints/`trustedSigners` for SAML). No jar or
model logic was changed. 5 conforming + 5 attack runs per release; each cell's verdict is read from
the per-run `checker-report.json` (archived under `*/runs/`).

Detection criterion (from `../CRITERION-DECISION.md`): an advisory is DETECTED when the separating
requirement is violated in 5/5 attack runs on the affected release AND 0/5 on the fixed release, with
the conforming runs clean (other-requirement violations in conforming runs would be model limits).
Attacks whose token is signed by a reconstructed local signer/IdP (not the real vendor) are marked `**`.

Summary:

| # | GHSA / CVE | component | pair (affected -> fixed) | verdict |
|---|---|---|---|---|
| 1 | GHSA-qpwj-mvv7-v3m9 / CVE-2016-4464 | Apache CXF Fediz spring2Webapp | 1.3.0 -> 1.3.1 | **NOT-VERIFIABLE** |
| 2 | GHSA-whw7-h25v-9qvx / CVE-2017-7661 | Apache CXF Fediz spring2Webapp | 1.3.1 -> 1.3.2 | **DETECTED** (W9) `**` |
| 3 | GHSA-m837-g268-mmv7 / CVE-2025-54369 | @node-saml/node-saml | 5.0.1 -> 5.1.0 | **NOT-DETECTED** `**` |
| 4 | GHSA-4mxg-3p6v-xgq3 / CVE-2025-54419 | @node-saml/passport-saml (+node-saml) | 5.0.1 -> 5.1.0 | **NOT-DETECTED** `**` |

---

## 1. GHSA-qpwj-mvv7-v3m9 (CVE-2016-4464) - AudienceRestriction not matched - NOT-VERIFIABLE

Affected 1.3.0, fixed 1.3.1 (the plugins "do not match SAML AudienceRestriction values against
configured audience URIs"). RP: official Apache CXF Fediz `spring2Webapp` war (Maven Central) on
Tomcat 8.5 / Temurin JDK 8, context `/fedizhelloworld`. IdP: local WS-Fed passive requestor minting a
signed SAML 2.0 token (throwaway CA-signed key). Attack = a victim-initiated login whose token the IdP
restricts to a foreign audience (`urn:evil:other-relying-party`); conforming uses the correct audience.
Model: `reference-wsfed-sso.json` (W1-W9); W3 = token Audience equals the request wtrealm, W4 = no app
access after W3 violated.

Runs (`fediz/runs/audience-<rel>-*`):

| release | conforming (5) | attack: foreign audience (5) `**` |
|---|---|---|
| 1.3.0 affected | fails=[] | W3 fail, W4 fail (served, HTTP 200) |
| 1.3.1 fixed    | fails=[] | W3 fail, W4 fail (served, HTTP 200) |

Both releases serve the foreign-audience token (app HTTP 200): there is **no affected/fixed
separation** on this RP, so the 5/5-vs-0/5 contrast the criterion needs cannot be produced.

Root cause, verified from the deployed bytecode:
- The CVE-2016-4464 fix is in fediz-core `SigninHandler` (upstream commit `0006581e...`: it now
  enforces `validateAudienceRestrictions(...)` and returns `null` on mismatch). `SigninHandler` is the
  servlet-filter handler; `validateAudienceRestrictions` -> `FedizContext.getAudienceUris()` exists in
  both 1.3.0 and 1.3.1.
- The `spring2Webapp` authenticates via `FederationAuthenticationProvider` ->
  `FedizProcessor.processRequest` (`FederationProcessorImpl`), which only *reads* `getAudience()` and
  never compares it to `audienceUris` in either release. No class of `fediz-spring2-1.3.x` references
  audience at all, and nothing in the spring2 plugin calls `SigninHandler`.

So the spring2Webapp provider path never enforces AudienceRestriction in either release; the fix does
not touch this path. MSC Drawer's **W3 does flag the audience mismatch on the wire** (W3 fail 5/5 in
both attack cells), i.e. the anomaly is visible to the Logger; the part that cannot be shown is a fixed
release that rejects it, which is an RP-example limitation, not a Logger limitation. A SigninHandler-
based RP (a servlet/valve plugin deployment) would be required to exercise the fix; it was not run
because the advisory/task names the spring2Webapp.

---

## 2. GHSA-whw7-h25v-9qvx (CVE-2017-7661) - WS-Federation login CSRF - DETECTED (W9)

Affected 1.3.1, fixed 1.3.2. Same RP/IdP as case 1. Model `reference-wsfed-sso.json`; W8 = the sign-in
response answers the sign-in request of this session (its wctx equals the request wctx), W9 = no app
access after W8 violated. Attack = the login CSRF: the victim starts a sign-in (the RP stores a saved
context with its request state V), then the attacker's sign-in response (user `bob`, the attacker's own
state A) is injected into the victim's session; the posted state A does not match V.

Runs (`fediz/runs/csrf-<rel>-*`):

| release | conforming (5) | attack: login CSRF (5) `**` |
|---|---|---|
| 1.3.1 affected | fails=[] (W8 pass, W9 pass) | **W8 fail, W9 fail** (served as `bob`, HTTP 200) |
| 1.3.2 fixed    | fails=[] (W8 pass, W9 pass) | W8 fail, **W9 pass** (RP rejects, HTTP 500, no access) |

**W9 is the discriminator** and meets the criterion: violated 5/5 on 1.3.1 attack, 0/5 on 1.3.2 attack,
0/10 conforming. W8 fires in both attack cells (5/5 and 5/5): the honest statement that MSC Drawer flags
the unbound sign-in response on the wire whether or not the RP catches it (same pattern as the existing
w8 result on fediz-spring 1.4.2 -> 1.4.3, and as A13's W5).

Fix verified from bytecode: 1.3.2 adds `FederationAuthenticationFilter.verifySavedState(request)`, which
throws `BadCredentialsException("The received state does not match the state saved in the context")`
when the session's saved context state differs from the received `wctx`/`RelayState`; 1.3.1 has no such
check. Note: `verifySavedState` *skips* when the session or saved context is null (the ineffective
variant, as in 1.4.2 / CVE-2017-12631), so a fresh-browser CSRF with no victim context is served by both
1.3.1 and 1.3.2; the separation above uses the victim-has-saved-context variant that 1.3.2 does reject.

---

## 3. GHSA-m837-g268-mmv7 (CVE-2025-54369) - @node-saml/node-saml - NOT-DETECTED

Affected 5.0.1, fixed 5.1.0. SP: a node-saml service provider (SP-initiated SAML 2.0 POST). IdP: local
SAML IdP (throwaway signer, xml-crypto); xml-crypto pinned contemporary to each release (5.0.1 with
xml-crypto 6.0.1, 5.1.0 with xml-crypto 6.1.2). Attack = XML signature wrapping via a processing
instruction: the signed NameID text `fakeadmin` is rewritten `>fakeadmin<` -> `><?x fake?>admin<`.
xml-crypto's exclusive-C14N folds the PI into the signed text, so the digest over `fakeadmin` still
verifies; the DOM re-serialisation that 5.0.1 reads drops the PI and yields `admin`, while 5.1.0 reads
the verified bytes (`getSignedReferences()`) and yields `fakeadmin`. Model: `reference-saml-sso.json`
(S20-S32); S22 = one assertion with a valid trusted signature and no identity outside the signed
element, S23 = no access after S22 violated, S26 = served username equals the signed Subject NameID.

Runs (`node-saml/runs/node-saml-<rel>-*`):

| release | conforming (5) | attack: PI signature wrapping (5) `**` | served identity (attack) |
|---|---|---|---|
| 5.0.1 affected | fails=[] (S22 valid, S26 pass) | S22 fail, S23 fail, S26 fail | `admin` (spoof succeeded) |
| 5.1.0 fixed    | fails=[] (S22 valid, S26 pass) | S22 fail, S23 fail, S26 fail | `fakeadmin` (spoof failed) |

No requirement is violated 5/5 on the affected release AND 0/5 on the fixed release, so by the criterion
the advisory is **NOT-DETECTED**.

Caveat (detection signal present, but no release separation): MSC Drawer *does* flag the PI attack as a
signature anomaly - S22 (`signedByTrusted`) fails 5/5 on the affected release. But it fails identically
on the fixed release, because the wire message is byte-identical in both: the fix is internal to the SP
(which bytes it trusts), not on the wire. The Logger's XML-DSig canonicalisation handles the PI per spec
and deems the tampered signature invalid in both cases, so `T3.SignedSubjectNameID` is *missing*; S26
therefore cannot compare it and fails on both (observed `admin` vs missing on 5.0.1, `fakeadmin` vs
missing on 5.1.0 - see each run's `checker-report.json`). The served-identity divergence (`admin` vs
`fakeadmin`) that actually distinguishes the releases is not usable once the signature is judged invalid.

---

## 4. GHSA-4mxg-3p6v-xgq3 (CVE-2025-54419) - @node-saml/passport-saml (+ node-saml) - NOT-DETECTED

Affected 5.0.1, fixed 5.1.0; same PI signature-wrapping mechanism and same node-saml core fix as case 3,
exercised through `@node-saml/passport-saml` (node-saml pinned 5.0.1 / 5.1.0 respectively via overrides).

Runs (`node-saml/runs/passport-saml-<rel>-*`):

| release | conforming (5) | attack: PI signature wrapping (5) `**` | served identity (attack) |
|---|---|---|---|
| 5.0.1 affected | fails=[] | S22 fail, S23 fail, S26 fail | `admin` (spoof succeeded) |
| 5.1.0 fixed    | fails=[] | S22 fail, S23 fail, S26 fail | `fakeadmin` (spoof failed) |

**NOT-DETECTED**, for the same reason as case 3: S22/S23/S26 fail 5/5 on both releases (identical wire
message, internal-only fix), so no requirement separates affected from fixed. The signature anomaly is
flagged on the affected release but also on the fixed one.

---

### Harness

- `fediz/idp.js` - WS-Fed 1.2 passive-requestor IdP (`&user` for the CSRF attacker, `&aud` for the
  audience attack). `fediz/driver.py` - conforming / audience / csrf scenarios. `fediz/eval.py` - starts
  the Logger listener, runs 5+5 per release, checks each run. `fediz/model-template.json` - a copy of the
  shipped `reference-wsfed-sso.json` (deployment values substituted at run time).
- `node-saml/`, `passport-saml/` - the node SP harness and runs (produced earlier).
- The spring2Webapp wars are refitted only in `WEB-INF/fediz_config.xml` (IdP issuer, clock skew,
  trustedIssuers) and by replacing the bundled `WEB-INF/classes/ststrust.jks` with the local CA trust
  anchor; the signing keys, truststores, wars and `node_modules` live in scratch and are not committed.
