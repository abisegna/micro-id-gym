# recheck6 -- deep recheck of the six runA34 NOT-VERIFIABLE SAML advisories

Tag recheck6. Ports 12150-12199. Shipped reference jar used unchanged (Checker/Logger/jar/model not modified).
Cases 9 and 14 were re-run against a fixed copy of the HEAD jar (`git show HEAD:frontend/msc-logger-2/
msc-logger-2.jar`, HEAD = 637b5188, SHA-256 6ae59d5a414ac834...; the e81bdc65 jar is the older commit
74edc8e0 and was not used). Every checker-report.json records `jar_sha256` = 6ae59d5a. Shared Keycloak, port
8765 and all ports outside the range untouched. Self-contained throwaway IdP key (generated at run time by
ruby/src/genkey.sh, never committed) for the two reproduced cases -- no live IdP, no Keycloak realm created.

Detection criterion (CRITERION-DECISION.md): requirement violated in 5/5 attack runs on the affected release,
0/5 on the fixed release, 0 on conforming runs on both. Violations other requirements report on conforming
runs are model limits, reported separately.

## Headline: two cases overturned from NOT-VERIFIABLE to DETECTED (new published vector)

runA34 called cases 9 and 14 NOT-VERIFIABLE because "no payload is published". New evidence found: the
PortSwigger research "The Fragile Lock: Novel Bypasses for SAML Authentication" (Zakhar Fedotkin, Black Hat EU
Dec 2025) https://portswigger.net/research/the-fragile-lock documents the **void canonicalization** technique
and d0ge released a working PoC (Burp extension + a Golden SAML Response sample):
  https://github.com/d0ge/XSW , https://github.com/d0ge/XSW/blob/main/samples/Golden-SAMLResponse.xml
Trigger: a relative-namespace declaration `xmlns:example="1"` makes libxml2 exclusive-c14n of the signed
element return empty; the forged Assertion signature's Reference DigestValue is sha256("") =
`47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=`; the SignedInfo is signed by the trusted IdP key. The consuming
party computes the digest over "" -> it matches -> the signature is accepted while the Assertion claims are
attacker-chosen. Reconstruction: we sign the SignedInfo with the throwaway IdP key in place of harvesting an
IdP signature over the empty canonical form (the published harvesting step). Marked reconstruction.

### Case 9 -- ruby-saml CVE-2025-66568 (GHSA-x4h9-gwv3-r4m4). DETECTED (reconstruction).
affected 1.17.0 -> fixed 1.18.0; nokogiri pinned 1.16.8 (libxml2 2.12.9, which returns "" on the relative-ns
exclusive-c14n -- verified by probe; newer libxml2 2.13.x raises instead and is not vulnerable). Only the
ruby-saml version differs between the two images. 20 runs, raw ruby/src/case9/*/checker-report.json:
  1.17.0-conforming 5x none | 1.17.0-attack 5x {S22,S23,S26} (login as victim-impersonated)
  1.18.0-conforming 5x none | 1.18.0-attack  5x {S22}        (access rejected)
Separators **S23, S26**: 5/5 affected-attack, 0/5 fixed-attack, 0/5 conforming -> criterion met.
S22 fails on BOTH attack cells (the void signature is invalid under the jar's correct Java canonicalizer) ->
model limit, not a separator.
NOTE (advisory inconsistency): the commit the advisory links (acac9e9c) is actually the CVE-2025-25293 DOS fix,
and ruby-saml's 1.18.0 changelog lists CVE-2025-25291/25292/25293, not CVE-2025-66568; the "<1.18.0 affected /
1.18.0 fixed" range is applied retroactively. Empirically 1.18.0 does reject the void-canon Response.

### Case 14 -- php-saml GHSA-5j8p-438x-rgg5 -> xmlseclibs CVE-2025-66578 (GHSA-c4cc-x928-vjw9). DETECTED (reconstruction).
affected php-saml 4.3.0 + xmlseclibs 3.1.3 -> fixed php-saml 4.3.1 + xmlseclibs 3.1.4 (the advisory's exact
pair; php-saml 4.3.1 just forces patched xmlseclibs). PHP 8.3 / libxml2 2.9.14, where DOMNode::C14N returns
false on the relative-ns element (xmlseclibs 3.1.3 digests over ""; 3.1.4 throws "Canonicalization failed").
Same Golden void-canon Response as case 9. Raw php/src/case14/*/checker-report.json:
  aff-conforming 5x none | aff-attack 5x {S22,S23,S26} (login as victim-impersonated)
  fix-conforming 5x none | fix-attack 5x {S22}         (rejected, reason "Canonicalization failed")
Separators **S23, S26**; same S22-both model limit. Full 20-run set confirmed (aff bypass / fix reject,
"Canonicalization failed").

## Cases not reproduced -- exact cause and sources checked (detail in adv/SOURCES.md)

- **10 samlbase CVE-2018-5387** NOT-VERIFIABLE (not runnable from a permitted source). XML-comment/DOM-traversal
  bug (CERT VU#475445). 1.2.6/1.2.7 unobtainable: repo GoGentoOSS + Wizkunde deleted (404), GitHub dist zipball
  404, GitHub archive 404; Packagist p2 metadata lists them but its dist url points at the dead GitHub zipball
  (no Packagist mirror copy); issue #3 and fix commit 482cdf8c both 404. Software Heritage HAS the code but is
  not an allowed download source and is not an advisory-listed mirror. Fails selection condition 3.
- **11 saml2 CVE-2018-7711** NOT-VERIFIABLE. Fix = HTTPRedirect.php `!==1` (HTTP-REDIRECT binding query-string
  signature), no fixture; the upstream test triggers the -1 path with a WRONG-TYPE key (SP/IdP misconfig, not an
  attacker HTTP input), and the binding is not the POST login Response the model observes. No remote payload.
- **12 saml2 CVE-2016-9814** NOT-VERIFIABLE. Fix = Utils.php `!==1` (POST-binding path); the fix DID add a test
  (testVerifySignedAssertionWrongKeyDSA: RSA-signed assertion verified with a DSA-as-RSA configured key ->
  openssl -1 -> accepted). That demonstrates the bug via the SP's configured key being the wrong type, which an
  attacker cannot control; no published payload forces verify()->-1 from attacker-controlled Response content.
- **13 saml2/xml-security CVE-2023-49087** NOT-VERIFIABLE. Discoverer (Secura code review) states verbatim "No
  possibilities to exploit this were found during the investigation"; reachable only "by exploiting a bug in
  PHP's canonicalization function". Later-PoC check (advisory, repo advisories/issues, NVD, web search) found
  none. (The c14n bug it needs is the void-canon family, but in xmlseclibs, a different library; no published
  chaining.)

## Harness / reproduce
ruby/src: rs6_eval.py + driver6.py + builder.rb, Dockerfile.rs (ruby:3.3-slim), Gemfile.rs17/rs18 (nokogiri
1.16.8 pinned). php/src: php6_eval.py + driverphp.py + builder.php + index.php (reused from saml-php case1),
Dockerfile.php (php:8.3-cli; composer advisory block disabled to install the affected release). Verdicts read
only from */checker-report.json (raw). Throwaway IdP key is generated at run time and is NOT committed.

## Cleanup
All msc-recheck6-rs:* and msc-recheck6-php:* images and the rc6 SP containers to be removed at end; base images
ruby:3.3-slim, php:8.3-cli, composer:2 pre-existing, kept. Keycloak and out-of-range ports untouched.
