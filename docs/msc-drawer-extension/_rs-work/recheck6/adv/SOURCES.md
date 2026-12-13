recheck6 source checks (cases where no runnable vector / not reproduced)

CASE 10 samlbase CVE-2018-5387 (GHSA-7gh2-8q93-87hp) -- NOT-VERIFIABLE (not runnable from official sources)
 Mechanism (confirmed, CERT VU#475445 https://www.kb.cert.org/vuls/id/475445): XML-comment / DOM-traversal
   canonicalization bug -- inner text after a comment in a signed node is dropped before signing, so the
   signature still validates over truncated content (same family as the DETECTED cases 6/7). Patched in 1.2.7
   (commit 482cdf8c). Fix issue ref https://github.com/GoGentoOSS/SAMLBase/issues/3 (and Wizkunde mirror).
 Official sources checked for a runnable artifact of 1.2.6 (affected) / 1.2.7 (fixed):
  - Packagist p2 metadata https://repo.packagist.org/p2/gogentooss/samlbase.json : PRESENT, lists 1.2.6/1.2.7
    with dist url = https://api.github.com/repos/GoGentoOSS/SAMLBase/zipball/<sha> (shasum empty, no Packagist
    mirror copy).
  - GitHub repo api.github.com/repos/GoGentoOSS/SAMLBase : 404 (repo deleted). Wizkunde/SAMLBase : 404.
  - GitHub dist zipball (the Packagist dist url), both 1.2.6 and 1.2.7 : HTTP 404.
  - GitHub archive codeload /archive/refs/tags/1.2.6.zip (GoGentoOSS and Wizkunde) : 404.
  - advisory references: NVD CVE-2018-5387; duo.com disclosure blog; CERT VU#475445 (loads, mechanism only, no
    payload); GitHub issue #3 and fix commit 482cdf8c : both 404.
  - Software Heritage HAS archived both origins (git visits exist) -- source survives there, but Software
    Heritage is NOT in the brief's permitted download sources (official registries / project GitHub releases),
    and the advisory lists no mirror, so it cannot be installed via composer from an official source.
 => Fails selection condition 3 (can be run locally) via any PERMITTED source. No model/Logger change could
    help: the artifact itself is unobtainable. NOT-VERIFIABLE (not runnable).

CASE 11 saml2 CVE-2018-7711 (GHSA-g888-g2pp-82hf) -- NOT-VERIFIABLE (no HTTP-observable attacker vector)
 Fix commit 4f6af7f6 : one line in src/SAML2/HTTPRedirect.php::validateSignature,
   `if (!$key->verifySignature($query,$signature))` -> `!== 1`. HTTP-REDIRECT binding (signed query string).
   No test fixture added in the fix commit.
 Upstream test at the fixed tag (tests/SAML2/HTTPRedirectTest.php, v3.1.4): testSignedRequestValidationWrongKeytype
   demonstrates the -1/error path by calling validate() with a WRONG-TYPE key ("Invalid key type") -- an
   SP/IdP-side misconfiguration, not an attacker-controlled HTTP input.
 Reasoning: (a) the vulnerable code is the HTTP-Redirect binding on the (SP->IdP) AuthnRequest / SLO query
   string, not the POST-binding login Response the MSC model observes (selection condition 2 not met for the
   observed login flow); (b) forcing openssl_verify to return -1 remotely has no published payload and is
   OpenSSL-version-dependent; the passive scope forbids a mutation corpus. Vector exists only at unit-test
   level via a misconfigured key. NOT-VERIFIABLE.

CASE 12 saml2 CVE-2016-9814 (GHSA-r8v4-7vwj-983x) -- NOT-VERIFIABLE (no remotely-triggerable attacker payload)
 Fix commit f72e98a7 (v2.3.3): one line in src/SAML2/Utils.php::validateSignature,
   `if (! $objXMLSecDSig->verify($key))` -> `!== 1`. This IS the POST-binding Response/Assertion signature path.
 Fix added a test (commit 5e12d7ec, "Add test for #81"): testVerifySignedAssertionWrongKeyDSA -- verify an
   RSA-signed assertion with a DSA public key loaded as RSA (CertificatesMock::getPublicKeyDSAasRSA); openssl
   returns -1, old code treats it as valid. This demonstrates the bug via the SP's CONFIGURED verification key
   being the wrong type -- the attacker does not control the SP's trusted cert, so it is not a remote attack
   against a correctly-configured SP. No published payload forces verify()->-1 from attacker-controlled Response
   content; constructing it is OpenSSL-version-dependent and the passive scope forbids a mutation corpus.
   Vector exists only at unit-test level. NOT-VERIFIABLE.

CASE 13 saml2 / xml-security CVE-2023-49087 (GHSA-ww7x-3gxh-qm6r) -- NOT-VERIFIABLE (unexploitable per discoverer; no later PoC)
 Flaw: SignedElementTrait::validateReference used the ORIGINAL (non-canonical) SignedInfo while the signature is
   verified over the CANONICAL SignedInfo (fix commit f509e308, alpha.13 / xml-security 1.6.12).
 Advisory impact text (Secura.com code review), verbatim: "No possibilities to exploit this were found during
   the investigation." It is only reachable "by exploiting a bug in PHP's canonicalization function".
 Later-PoC check (brief lead): GitHub advisory page (only reference = the Secura code review, no PoC/commit
   link beyond the fix), the xml-security repo advisories (2) and issues, NVD CVE-2023-49087, and web search for
   "CVE-2023-49087 PoC/exploit" -- none found. No working exploit exists even per the discoverer, and no later
   PoC was located. (Note: the "PHP canonicalization bug" it needs is the void-canon CVE-2025-66578 family, but
   that is in robrichards/xmlseclibs, a different library; no published work chains the two.) NOT-VERIFIABLE.
