# samlify CVE-2025-47949 / GHSA-r683-v43c-6xqv (rerun3)

Package samlify (npm). Affected < 2.10.0, fixed 2.10.0. Pair 2.9.1 (affected) / 2.10.0 (fixed), the pair the advisory names.

## Vector (PoC, the signature-wrapping the advisory describes; message/Response-level signature)
`craft.js` builds, with xml-crypto, the exploitable XSW for the affected release:
- outer `<samlp:Response ID=attacker>`: Issuer, Status=Success, then, in document order,
  1. a FORGED unsigned `<saml:Assertion>` with NameID `attacker-admin`,
  2. the genuine `<ds:Signature>` moved up to be a direct child of the outer Response (Reference URI = `#<genuineResponseID>`),
  3. the genuine signed `<samlp:Response ID=genuineResponseID>` nested whole (its own Signature element removed), carrying the genuine assertion NameID `rs-tester`.
Exclusive c14n + enveloped transform keep the signature valid against the nested genuine Response after relocation.
In samlify 2.9.1 `verifySignature` validates the message signature then returns `/Response/Assertion[0]` by position
(the forged one); 2.10.0 returns the assertion the signature actually covers (`getSignedReferences()`), i.e. the genuine one.

Smoke (direct, no proxy), SAME attack message:
- 2.9.1 `/acs` -> 302, `/app` = `{"authenticated":"True","username":"attacker-admin"}`  (FORGERY SUCCEEDS)
- 2.10.0 `/acs` -> 302, `/app` = `{"authenticated":"True","username":"rs-tester"}`      (fix: serves the genuine account)
So there IS a real behavioural difference between the releases.

## SP / IdP
SP `sp.js` (samlify, HTTP-POST ACS, `wantMessageSigned:true`). Self-contained throwaway IdP RSA key/cert; no Keycloak.
node:24 containers, release mounted as node_modules.

## Model / tool
Shipped Checker jar `frontend/msc-logger-2/msc-logger-2.jar` (SHA-256 e81bdc65..., current tracked jar; brief's
b8bfd6fa is stale). Model `models/model.json` = shipped `reference-saml-sso.json` fitted (S1 ACS, S20 map,
trustedSigners = throwaway cert DER SHA-256). T3 HTTP-POST.

## Verdict: NOT DETECTED (model limitation; cause below). Raw counts from each run's checker-report.json:

| cell | S22 | S23 | S26 | notes |
|---|---|---|---|---|
| 2.9.1 (affected) attack 1-5 | 5/5 | 5/5 | 5/5 | serves attacker-admin |
| 2.9.1 conforming 1-5 | 0/5 | 0/5 | 0/5 | clean |
| 2.10.0 (fixed) attack 1-5 | 5/5 | 5/5 | 5/5 | serves rs-tester (genuine) |
| 2.10.0 conforming 1-5 | 0/5 | 0/5 | 0/5 | SP rejected the Response-level signature (see below): no violations but T4 absent |

No requirement separates the releases: S22, S23 and S26 all fail 5/5 on BOTH the affected and the fixed attack, so
there is no 0/5 fixed-attack cell. The detection criterion (a requirement violated 5/5 affected and 0/5 fixed) is not met.

Cause (from the recorded fields, e.g. `runs/n291-attack-1/events.jsonl`): for the exploit the message signature's
Reference targets the NESTED genuine Response, so the Logger records `ResponseSignatureStatus=valid` but
`ResponseSignatureCovers=other` (it covers neither the document root nor the first direct-child Assertion),
`AssertionCount=2`. Therefore (a) S22 fails "the Response holds 2 Assertion elements, expected one" on both releases
(same message); (b) the Logger records NO `SignedSubjectNameID` (it is recorded only when a valid signature covers the
root Response or the first Assertion), so S26 fails as "T3.SignedSubjectNameID missing" on both releases even though the
served `username` differs (attacker-admin on 2.9.1, rs-tester on 2.10.0 - both are in the events, but S26 cannot use
them without a signed subject); (c) S23 fails on both because the SP grants access (T4 present) in both. The behavioural
difference (which account is served) is invisible to the model as it stands.

Reconstruction note / limitations: this is a genuine PoC of the advisory's signature wrapping (not a different attack).
`missing:T1`,`missing:T2` are constant in all cells (SP-focused harness, no live IdP leg). The 2.10.0 conforming
Response-level signature is rejected by 2.10.0 (`ERR_FAILED_TO_VERIFY_SIGNATURE`) even when signed with 2.10.0's own
bundled xml-crypto 6.x: 2.10.0's rewritten verifier does not accept a plain Response-level message signature in this
harness (it does accept the wrapped one, which is why the fixed attack serves the genuine account). This does not affect
the verdict, which is driven by the attack cells.

Raw data: `runs/<release>-<scenario>-<n>/{events.jsonl,checker-report.json,config.json,proxy.log}`.
