# C2 - Logger and model: SAML 1.x (Browser/POST profile)

Advisories (NOT-RUN-PLAN Class C, C2), both SAML 1.x signature-validation bypasses:
- simplesamlphp/simplesamlphp < 1.14.17 (CVE-2017-18122, GHSA-j4qf-3w33-8cgc). Quote: "A SimpleSAMLphp
  Service Provider using SAML 1.1 will regard as valid any unsigned SAML response containing more than one
  signed assertion, provided that the signature of at least one of the assertions is valid."
- OpenAM (openidentityplatform) < 14.7.3 (CVE-2023-37471, GHSA-4mh8-9wq6-rjxg). Quote: "OpenAM ... does not
  properly validate the signature of SAML responses received as part of the SAMLv1.x Single Sign-On process."

Both are the same class: the SP accepts a SAML 1.1 Response that is not signed as a whole, trusting a signature
on one assertion while reading others. The destination site must instead verify the signature of the Response.

## Clauses (verified against the OASIS SAML 1.1 Bindings and Profiles PDF, oasis-sstc-saml-bindings-profiles-1.1)

- Section 4.1.2.4, line 730: "The SAML response MUST be digitally signed following the guidelines given in
  [SAMLCore]. Assertions included in the SAML response MAY be digitally signed."
- Section 4.1.2.7.3 (Forged Assertion), lines 830-832: "The browser/POST profile requires the SAML response
  carrying SAML assertions to be signed ... The destination site MUST verify the signature and authenticate the
  issuer."
- Section 4.1.2.5, line 770 / 4.1.2.7.2, line 825: the Response MUST include / the destination site MUST check
  the Recipient attribute set to the assertion consumer URL.

## Change

- Logger (`Saml.java`): a SAML 1.x reader. When a message is not a SAML 2.0 protocol document, it is parsed as a
  SAML 1.0/1.1 protocol document (namespace urn:oasis:names:tc:SAML:1.0:protocol). `saml1Fields` records, with
  the SAML 2.0 field names so the same requirement types apply: SAMLMessage, SAMLVersion=1.x, ID (ResponseID),
  InResponseTo, Recipient, StatusCode, and from the Assertion the analysis is about Issuer, Audience,
  ConditionsNotOnOrAfter, plus the signature analysis of `signatures()` (Response signature, the Assertion whose
  own signature validly covers it, AssertionCount, IdentityOutsideSignature, SignedSubjectNameID = the
  NameIdentifier of the covered Assertion's Subject). ResponseID/AssertionID are the ID attributes. `verify` took
  the id-attribute name as a parameter.
- Checker (`Checker.java`): `signedByTrusted` gained `"scope": "response"` - the whole Response must carry a
  valid trusted signature (a signature of an Assertion alone does not satisfy it), and several Assertions are
  allowed (the "one Assertion" rule and the Assertion-signature branch are skipped).
- Model `config/reference-saml1-post.json` (new): Q1 (signedByTrusted scope response), Q2 (absentIfViolated T2
  on Q1), Q3 (Recipient subsetOf the deployment assertion-consumer URLs, notEvaluable if empty), Q4
  (absentIfViolated T2 on Q3), Q5 (served account = SignedSubjectNameID, optional). trustedSigners empty (fitted
  per deployment).

## Gate

- Tests: `bc/test.sh` PASS 378 -> 387. Four SamlTest checks (1.x reader: unsigned Response fields; signed
  Response valid/root/signer/signed-Subject/validity; tampered Response invalid; two Assertions counted) and five
  CheckerTest checks (Q1/Q2 on a signed two-Assertion Response, invalid signature, signature over another element,
  untrusted signer, and refusal without a trusted signature).
- Regression `regress-C2.json` (pinned HEAD jar 6ae59d5a vs the rebuilt jar, 15 models): the 14 existing models
  0 differ, 0 unexplained. The new `reference-saml1-post.json` differs on 776 captures; `regress-C2-newmodel.json`
  classifies them: Q1 is `fail` on both jars for all 776 (the model ships `trustedSigners: {}`, so no signer is
  trusted and Q1 cannot pass), 0 status changes and 0 violation-code changes - only Q1's detail string differs,
  because the pinned jar has no `scope` option and prints the generic signedByTrusted message. A SAML model matches
  by transition label, so this model matches the corpus ACS events like every SAML model; transition `values`
  (SAMLVersion=1.x) are a value check, not a match gate, and raise `value:T1.SAMLVersion` on non-1.x traffic. So no
  existing output changed and the only code effect is a clearer Q1 message.
- Jar rebuilt (Logger + Checker changed): SHA-256 1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d.

## Runs

Reference jar: HEAD 6ae59d5a.

Both cases: NOT-VERIFIABLE in this batch. A live 5+5 run needs a SAML 1.1 IdP and a SAML 1.1 SP for each product
(simplesamlphp 1.14.16/1.14.17 with SAML 1.1 enabled; OpenAM 14.7.2/14.7.3 SAMLPOSTProfileServlet). No folder in the
repo provides a SAML 1.1 IdP (the plan marks C2 as the highest cost for this reason), and the existing PHP SAML
harness (_rs-work/saml-php) is SAML 2.0 only. The capability this item adds - the Logger reading SAML 1.x Responses
and the model requiring the whole Response to carry a trusted signature - is verified at the unit level by the five
CheckerTest cases, which reproduce the advisories' shape: a Response that is not signed as a whole (a signature only
on one of several Assertions, or a signature over another element) fails Q1, while a Response signed as a whole by a
trusted certificate passes; Q2 then withholds access on Q1's violation. These are the conditions on which the two
releases separate.
