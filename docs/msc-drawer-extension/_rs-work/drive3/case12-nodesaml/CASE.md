# Cases 1 & 2 (drive3) — @node-saml/node-saml GHSA-m837-g268-mmv7 / CVE-2025-54369
# and @node-saml/passport-saml GHSA-4mxg-3p6v-xgq3 / CVE-2025-54419

## Status: NOT-VERIFIABLE (the located vectors do not separate the releases)

Affected -> fixed (both advisories, from the advisories' own patched-versions field, read at
`https://github.com/advisories/GHSA-m837-g268-mmv7` and `.../GHSA-4mxg-3p6v-xgq3`):
`@node-saml/node-saml` <= 5.0.1 -> 5.1.0 and `@node-saml/passport-saml` <= 5.0.1 -> 5.1.0.
Shared fix commit `node-saml/node-saml@31ead941`.

Advisory mechanism (GHSA-m837): "Node-SAML loads the assertion from the (unsigned) original response
document ... different than the parts that are verified when checking signature ... remove any character
from the SAML assertion username ... In fixing this we upgraded xml-crypto to v6.1.2 and made sure to
process the SAML assertions from only verified/authenticated contents."

## What was done

Per the brief (** reconstruction from upstream fix tests), the located vectors are the v5.1.0 test suite
fixtures that assert rejection with "Invalid signature":
- `test/tests.spec.ts`: "extra unsigned & altered assertion" (two Response-child Assertions, first unsigned
  NameID `ben@subspacesw.com`, second genuine signed `ploer@subspacesw.com`); "extra nexted assertion"
  (forged assertion nested in `ds:Signature/ds:Object`).
- `test/test-signatures.spec.ts` + `test/static/signatures/*`:
  `response.root-resigned-by-attacker-assertion-unsigned-attackers-cert-at-keyinfo.xml`,
  `response.root-signed.assertion-unsigned.xml`, and the conforming `valid onelogin` single-assertion doc.

Both npm releases were installed from the official registry inside `node:24-bookworm`. The affected cell
was additionally pinned to the pre-fix dependency `xml-crypto` (6.0.1 / 6.1.0 / 6.1.1 — the fix bumped it
`^6.1.0 -> ^6.1.2`), so the library release is the only variable. Each vector was replayed through
`SAML.validatePostResponseAsync` with a deployment-realistic SP config (idpCert = fixture signer,
`audience:false`, `wantAuthnResponseSigned:false`, `validateInResponseTo:'never'`, large clock skew so the
2014/2020 fixture timestamps reach the signature logic).

## Result (raw log: `offline/vector-replay.log`, reproducer `offline/verify3.js`)

Every located vector gives the SAME verdict on the affected release (5.0.1) and the fixed release (5.1.0):

| vector | 5.0.1 (affected, xml-crypto 6.0.1/6.1.0/6.1.1) | 5.1.0 (fixed) |
|---|---|---|
| conforming (valid onelogin) | ACCEPT ploer@ | ACCEPT ploer@ |
| extra unsigned & altered assertion | REJECT "multiple assertions" | REJECT "multiple assertions" |
| extra nested (ds:Object) assertion | REJECT "Invalid signature" | REJECT "Invalid signature" |
| root-resigned-by-attacker | REJECT "Invalid document signature" | REJECT "Invalid document signature" |
| root-signed.assertion-unsigned | ACCEPT vincent.vega@ | ACCEPT vincent.vega@ |

The affected release already rejects all of the located wrapping vectors. Reading the fix diff explains why:
`src/saml.ts` in 5.0.1 already (a) rejects a Response with more than one Response-child Assertion
("multiple assertions" guard), and `src/xml.ts`'s `validateXmlSignatureWithPemFile` already (b) requires the
single signature Reference URI to equal the validated node's `ID` and (c) rejects duplicate referenced IDs
(`totalReferencedNodes.length > 1`). The 5.1.0 change replaces the boolean `validateSignature(...)` +
`assertions[0].toString()` re-serialization with `getVerifiedXml(...)` (process only the
signature-verified bytes) and bumps xml-crypto; but none of the shipped fix-test fixtures exercises an input
that 5.0.1 accepts and 5.1.0 rejects.

## Why NOT-VERIFIABLE (honest cause)

The detection criterion requires the separating requirement violated 5/5 on the affected attack and 0/5 on
the fixed attack. That separation cannot be produced here: the located fixtures are rejected identically by
both releases, so there is no affected-attack cell that the SP accepts. recheck5 had marked these "VECTOR
FOUND, NOT-RUN"; running them (this work) shows they do not reproduce the advisory's bypass against the
affected release. A standalone PoC that 5.0.1 accepts was not published as a fixture, and the advisory's
"remove any character from the username" phrasing (a parser/canonicalization quirk in the original-document
extraction path) could not be reproduced with an embedded-comment NameID construction either (both releases
returned the full NameID). Honesty-first: no attack run was fabricated; the case is reported as a miss of the
located vectors, not as a detection.

No MSC model / Logger / Checker / jar was changed. Reference jar SHA-256 prefix `e81bdc65b3e743f1`
(unmodified). All node builds live only in the session scratchpad (never in the repo); no keys, cookies or
absolute paths are recorded here. The fixtures used are the project's own public test vectors (OneLogin test
cert / node-saml static test cert).
