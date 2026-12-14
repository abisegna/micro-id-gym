# nodesaml2: can MSC Drawer separate node-saml / passport-saml 5.0.1 from 5.1.0?

Advisories: GHSA-m837-g268-mmv7 (CVE-2025-54369, `@node-saml/node-saml`) and GHSA-4mxg-3p6v-xgq3
(CVE-2025-54419, `@node-saml/passport-saml`), affected 5.0.1, fixed 5.1.0. Starting point: `../nr7/RESULTS.md`
(NOT-DETECTED: S22/S23/S26 fail 5/5 on both releases; `T3.SignedSubjectNameID` missing).

Question: should the Logger record the Subject of the Assertion that the signature Reference names even when the
signature does not verify, and would a uniform requirement then separate the two releases?

**Verdict: NOT-DETECTED (limit of a wire-level, specification-conforming monitor).** The candidate rule was built
and measured; it does not separate the releases in the required direction, it inverts them (S26 violated 0/5 on
the affected release and 5/5 on the fixed release). The rule also contradicts SAML Core 2.3.3. The patch is kept
as a record only (`candidate-not-applied.diff`); it is not applied and must not be shipped.

## 1. What the attack message is, per specification

The IdP signs the Response (enveloped signature, exclusive C14N, one Reference to the Response ID). The attack
rewrites the signed NameID text `fakeadmin` into `<?x fake?>admin` (a processing instruction followed by text).

- Canonical XML 1.0, Section 2.3 (processing model, "Processing Instruction (PI) Nodes"): a PI node is written to
  the canonical form with its `<?`, target, string value and `?>`. Only comment nodes are dropped (in the form
  without comments). Exclusive C14N inherits this rule. So the canonical form of the tampered NameID is
  `<saml:NameID ...><?x fake?>admin</saml:NameID>`, which differs from the signed one: the digest does not match.
- XML Signature, Section 3.2 / 3.2.1: core validation requires reference validation; a digest mismatch means
  validation fails.
- xml-crypto (6.0.1 and 6.1.2, the versions under the two releases) renders any child node that has a `data`
  property as text (`lib/exclusive-canonicalization.js`, `processInner`), so the PI is canonicalised as the text
  `fake` and the digest over `fakeadmin` still matches. This is a deviation of the library from Canonical XML; it
  is present under both releases.
- node-saml 5.0.1 then reads the NameID from the parsed document (`admin`); 5.1.0 reads it from the bytes that
  xml-crypto digested (`fakeadmin`). The fix is inside the SP; the message on the wire is the same.

Under the specification the message is therefore simply a Response with an invalid signature, on both releases.
Both releases accept it and open a session: S22 and S23 are violated 5/5 on both, and that is a correct finding
on both (the fixed release still accepts a message whose signature is invalid under Canonical XML).

## 2. Specification clauses (SAML 2.0 OS, 15 March 2005; line numbers of the OASIS PDFs)

Fetched from docs.oasis-open.org (`saml-core-2.0-os.pdf`, `saml-profiles-2.0-os.pdf`). One clause is quoted; the
others are paraphrased closely, with section and line numbers so that they can be checked.

| clause | lines | content |
|---|---|---|
| Core 2.3.3 `<Assertion>` | 597-602 | If the assertion is signed, the relying party MUST verify that the signature is valid per XML Signature; if it is invalid, "the relying party MUST NOT rely on the contents of the assertion". Only if it is valid does processing continue. |
| Core 2.4.1 `<Subject>` | 648-652 | The Subject names the principal of all statements of the assertion; NameID identifies it. |
| Core 5.3 Signature Inheritance | 2899-2906 | An assertion without its own Signature, inside an enclosing signed SAML element whose signature applies to the assertion and all its children, inherits that signature. |
| Core 5.4.2 References | 2928-2935 | The signed root element MUST carry an ID; the Signature MUST contain a single Reference, a same-document reference to that ID. |
| Core 5.4.3 Canonicalization Method | 2936-2940 | Implementations SHOULD use Exclusive Canonicalization, with or without comments, as CanonicalizationMethod and as Transform. |
| Core 5.4.4 Transforms | 2941-2950 | Only enveloped-signature and exclusive C14N transforms SHOULD appear; a verifier that accepts others MUST ensure that no content of the message is excluded from the signature. |
| Profiles 4.1.4.3 Response processing | 573-587 | The SP MUST verify any signatures present on the assertion(s) or the response; an assertion that is not valid SHOULD be discarded and SHOULD NOT be used to establish a security context. |
| Profiles 4.1.4.5 POST-specific rules | 599-601 | With the HTTP POST binding the enclosed assertion(s) MUST be signed. |

Reading for the question asked:

- Core 5.4.2 says which element a Signature names. It gives a way to locate "the Assertion the signature is
  about" without verifying anything. So the extraction is technically well defined and generic.
- Core 2.3.3 says what that content is worth when the signature is invalid: nothing. A requirement of the form
  "the served account equals the NameID of an Assertion whose signature did not verify" has no basis in the
  specification: the specification gives no expected identity in that case, it requires that no session exists
  (Profiles 4.1.4.3), which is exactly S22/S23. S26 is, by its own description, about "the Assertion that a
  valid signature covers".
- No clause of SAML Core, SAML Profiles, XML Signature or Canonical XML defines `fakeadmin` as the content of
  the tampered element. `fakeadmin` exists only as the output of xml-crypto's non-conforming canonicalisation.
  A Logger that produced it would have to reproduce that library's defect, which is tuning to one
  implementation and is excluded.

## 3. How the Logger takes the signed subject today

`frontend/msc-logger-2/src/eu/fbk/msclogger/Saml.java`:

- `verify(...)`: validates a Signature with the JDK XML-DSig implementation (secure validation), records
  `<X>SignatureStatus` (valid / invalid / no key) and `<X>SignatureCovers` (root / assertion / other; "root" or
  "assertion" only if the single Reference names the element that holds the Signature, Core 5.4.2).
- `coverage(...)` (SAML 2.0 Response, POST and Redirect): `SignedSubjectNameID` = text of
  `Assertion/Subject/NameID`, recorded only if a valid signature covers the root or the Assertion.
- `signatures(...)`: for a valid signature whose Reference names another element (wrapping), the subject of the
  Assertion that the Reference names. Also only for valid signatures.
- `wsFedSignatures(...)` and the SAML 1.x path: same rule, valid signature required.

In every path the value is the DOM text content of the element (PI and comment nodes are not part of it), and
it is recorded only under a valid signature. The rule is uniform across the SAML, SAML 1.x and WS-Federation
models. Because the JDK validates the canonical form that Canonical XML defines, the Logger's "what was signed"
and the DOM text it reads cannot disagree for a PI: a PI changes the canonical form and invalidates the
signature.

## 4. Candidate and measurement

Candidate (generic, in `coverage(...)`, so it applies to every SAML 2.0 Response model): if no valid signature
covers the Assertion, record `SignedSubjectNameID` anyway when the Signature of the root, or of the Assertion,
names that element by its single Reference (Core 5.4.2). Built in scratch only (candidate jar SHA-256 prefix
`587238ecde8b2434`); the shipped jar (SHA-256 prefix `378e8b27`) and the repository sources are unchanged.

Harness: the nr7 harness (`../nr7/node-saml/eval.py`, `idp.js`, `driver.py`, SP apps), copied to scratch with
the candidate jar, ports 13950 (SP), 13951 (IdP), 13952 (Logger listener), containers `nodesaml2-*`. Shipped
`reference-saml-sso.json` with deployment values only (S1, S20 map, trustedSigners). 5 conforming + 5 attack per
release, consecutive, no retry. Counts below are read from each run's raw `checker-report.json`.

Violations per requirement (runs violated / runs):

| package | release | scenario | S22 | S23 | S26 | served | `T3.SignedSubjectNameID` |
|---|---|---|---|---|---|---|---|
| node-saml | 5.0.1 affected | conforming | 0/5 | 0/5 | 0/5 | fakeadmin | fakeadmin |
| node-saml | 5.0.1 affected | attack | 5/5 | 5/5 | **0/5** | admin | admin |
| node-saml | 5.1.0 fixed | conforming | 0/5 | 0/5 | 0/5 | fakeadmin | fakeadmin |
| node-saml | 5.1.0 fixed | attack | 5/5 | 5/5 | **5/5** | fakeadmin | admin |
| passport-saml | 5.0.1 affected | conforming | 0/5 | 0/5 | 0/5 | fakeadmin | fakeadmin |
| passport-saml | 5.0.1 affected | attack | 5/5 | 5/5 | **0/5** | admin | admin |
| passport-saml | 5.1.0 fixed | conforming | 0/5 | 0/5 | 0/5 | fakeadmin | fakeadmin |
| passport-saml | 5.1.0 fixed | attack | 5/5 | 5/5 | **5/5** | fakeadmin | admin |

No other requirement fails in any of the 40 runs. S22 detail in all attack runs: Response signature `invalid`.
S26 detail on the fixed release: served `fakeadmin`, recorded subject `admin`.

Result: with the candidate, S26 is violated 0/5 on the affected release and 5/5 on the fixed release. The
separation exists but points the wrong way: the release that the attack compromises looks consistent (it serves
what a conforming reader finds in the element), and the release that resists looks inconsistent. The detection
criterion (5/5 affected, 0/5 fixed) is not met by any requirement. For reference, with the shipped rule (nr7)
S26 failed 5/5 on both.

Why this is not an accident of the harness: the vulnerable release is vulnerable precisely because it reads the
element the way a conforming XML reader does, after a verification that did not use a conforming canonical form.
Any reference identity computed by a conforming observer equals the vulnerable release's reading.

## 5. Regression of the candidate on existing SAML captures

The stored `events.jsonl` files hold the fields that the Logger extracted at capture time; the SAML messages are
redacted (`redacted:<hash>`). The candidate changes extraction only (the Checker is untouched), so the existing
captures cannot be re-extracted; a re-run of the Checker over them is identical by construction. What can be
checked is which existing cells the candidate could reach. Over all `checker-report.json` files under this
folder that evaluate S22 or S26 (782 runs):

- conforming runs: 386 (S22 pass in 386/386; S26 pass 356, not evaluable 30 for an unobserved
  transition). The candidate branch is taken only when no valid signature covers the Assertion, so none of these
  cells can change. Conforming cells whose verdict changes: 0 (by reachability, not by replay).
- attack / other runs with S26 failing or not evaluable because the signed subject is missing: 174 (137 fail,
  37 not evaluable). These are the runs that the candidate would re-evaluate against unverified content; where
  the SP serves the forged NameID, S26 would turn from fail to pass. This is a second reason not to adopt it.

## 6. Related case that is detected, for contrast

`saml-py/case1-cve-2017-11427` (comment inside the NameID): a comment is dropped by canonicalisation without
comments, so the signature stays valid under the specification (S22 pass) and the Logger records the signed
subject; the SP that truncates at the comment serves a different account and S26 fails. That attack lives in a
gap the specification itself leaves between canonical form and DOM reading. The PI attack lives in a gap of one
library; under the specification the message is invalid.

## 7. Notes on the nr7 runs

- The nr7 `passport-saml-*` runs were produced by `../nr7/node-saml/eval.py`, which mounts
  `node-saml/sp/app.js` (the SP built directly on node-saml) over the passport-saml dependency tree; they did
  not go through the passport-saml Strategy. `../nr7/passport-saml/sp/app.js` does not start on 5.x as
  committed (it passes `cert`; 5.x requires `idpCert`). The passport-saml rows above use a scratch copy of that
  file with this one option renamed, so they do exercise the passport-saml Strategy. The nr7 verdict is not
  affected (same result, same reason).
- nr7 was run with an earlier jar (prefix `1a3175d7`); the S22/S23 results reproduce here.

## 8. Not done

- No change to the shipped jar, the sources or the models; the diff is not applied.
- The 40 candidate runs are in scratch and are not archived here (their `config.json` holds local paths).
- No replay of existing captures through the candidate extraction (messages are redacted in the event logs).
- The candidate covers the SAML 2.0 Response path only; the WS-Federation and SAML 1.x paths were not patched,
  since the rule was rejected.
- No SP-internal instrumentation: the only observable that separates the releases is the served account, and
  no specification-defined reference value exists for it once the signature is invalid.
