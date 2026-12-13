# C1 - Logger: EncryptedAssertion reader (XML Encryption)

Advisories in the group (NOT-RUN-PLAN Class C, C1):
- RubyGems ruby-saml 1.2.0 / 1.3.0 (GHSA-36p7-xjw8-h6f2)
- npm saml2-js 2.0.4 / 2.0.5 (GHSA-mfcp-34xw-p57x)
- quay.io/keycloak/keycloak 26.5.4 / 26.5.5 (GHSA-794g-x443-36f7)

## Change (Logger only, no model, no new requirement)

Before this reader the Logger recorded `Assertion = encrypted` for an `<saml:EncryptedAssertion>` and
could evaluate none of the SAML requirements over it (signatures, coverage, Audience, Recipient, validity).
`Saml.decryptAssertions` now replaces each EncryptedAssertion in the message with the Assertion it carries,
decrypted with an SP private key from the Logger configuration, so the rest of the analysis runs unchanged.

- `Saml.java`: `decryptAssertions` + `unwrapKey` / `decryptData` / `cipherValue` / `digestName`. XML Encryption
  (W3C 2002 + xmlenc11): content key wrapped under RSA-OAEP-MGF1(SHA-1/SHA-256) or RSA-1_5; Assertion under
  AES-128/192/256-CBC, AES-GCM or Triple-DES-CBC. New `fields(..., List<PrivateKey>)` overload; the three older
  overloads delegate with `null`, so every existing call path is byte-identical.
- `Config.java`: optional `samlDecryptionKeys` (PKCS#8 PEM RSA keys, relative to the config). Empty by default.
- `Pipeline.java`: the front-channel SAML path passes `cfg.samlDecryptionKeys`.

The key is needed only for a test deployment; this is stated in the paper (C1 note in the plan). Any deployment
without the key, and any message without an EncryptedAssertion, is analysed exactly as before.

## Gate

- Tests: `bc/test.sh` PASS 372 -> 375 (three SamlTest checks: no key -> `encrypted`; SP key -> `present`,
  Audience `msc-sp`, Recipient, SubjectInResponseTo read from the decrypted Assertion; wrong key -> `encrypted`).
  The test builds a real EncryptedAssertion (AES-128-CBC content, RSA-OAEP-MGF1(SHA-1) key wrap).
- Regression: `regress-C1.json`. Pinned HEAD jar 6ae59d5a vs the rebuilt jar, the tree's 14 models on both sides.
  35770 comparisons (14 models x 2555 captures), 0 differ, 0 unexplained. The corpus has no EncryptedAssertion
  and no config carries a decryption key, so Logger output is unchanged; the Checker is untouched.
- Jar rebuilt (Logger changed): SHA-256 eb84f584e5ef0d4c5c1e18f81720257eb4a21bf3a6883fc0fca4af0c22ad8f84.

## Runs

Reference jar for any run: HEAD 6ae59d5a (recorded in runs/*/jar.sha256 when a run is produced).

Status: the reader is verified at the unit level (above). A live 5+5 run per product requires, for each release
pair, an IdP that signs and then encrypts the Assertion to the SP key plus the advisory's signature-wrapping /
verification-bypass payload, and an SP built on the affected and fixed library release. No existing harness in the
repo emits encrypted signed assertions, so these three cases are recorded NOT-VERIFIABLE (no harness) pending a
per-product build; the capability they depend on (reading the encrypted Assertion so the existing coverage /
AssertionSignature requirements become evaluable) is the part this item adds and it is tested and regressed.
