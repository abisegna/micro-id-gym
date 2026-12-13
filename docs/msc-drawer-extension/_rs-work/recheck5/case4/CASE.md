# Case 4 (recheck5) — GHSA-f4g9-h89h-jgv9 / CVE-2021-21238 (pysaml2, schema validation of the signed node)

## Verdict: DETECTED. Separating requirements **S23** and **S26** (S22 fails on both attack cells).

Affected **6.4.1** → fixed **6.5.0** (PyPI, the advisory's own ranges). Reference jar
`frontend/msc-logger-2/msc-logger-2.jar` SHA-256 prefix `e81bdc65b3e743f1` (unmodified). Shipped
`config/reference-saml-sso.json`, only deployment VALUES fitted (S1 = ACS `https://example.org/acs/post`,
S20 map `{http://localhost:12102/sso: urn:mace:example.com:saml:roland:idp}`, trustedSigners =
SHA-256 of the pysaml2 test signing cert `9774942ca89a4f75fbf022f4160caaa064d8e95470eff9b6d3431ac8e1b1bf84`).
No model / Logger / Checker / jar change. Ports 12100 (SP), 12102 (IdP), 12103 (proxy/User-Agent).

| release | scenario | runs | S22 | S23 | S26 | S27 | S28 | S3 | S4 | S8 | served /app |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 6.4.1 (affected) | conforming | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | `name-id` (200) |
| 6.4.1 (affected) | attack | 5 | **5** | **5** | **5** | 5 | 5 | 5 | 5 | 5 | `attack-name-id` (200, impersonation) |
| 6.5.0 (fixed) | conforming | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | `name-id` (200) |
| 6.5.0 (fixed) | attack | 5 | **5** | 0 | 0 | 5 | 0 | 5 | 5 | 0 | — (401, "Invalid document format") |

S23 (no app access after a Response without a trusted single-assertion signature) and S26 (served account =
signed Subject) each fail 5/5 on the affected attack, 0/5 on the fixed attack, 0/10 conforming — the detection.
S22 (one assertion, valid trusted signature, no identity outside the signed element) fails in both attack
cells (two Assertion elements / identity outside the signed node), so it does not separate. S27/S28 (assertion
within validity) and S3/S4/S8 (InResponseTo/ID binding) also fail on the affected attack: these are incidental
to the static PoC fixture's fixed `InResponseTo="id-abc"` and 2020 timestamps, reported separately per
CRITERION-DECISION.md, not as the case's detection. No conforming run violates anything.

Raw evidence: `runs/<rel>-<scenario>-<n>/{checker-report.json,events.jsonl,config.json,browser.log}`.

## Advisory facts and the vector (new evidence vs runA56)

- Advisory `https://api.github.com/advisories/GHSA-f4g9-h89h-jgv9`: "pysaml2 <= 6.4.1 does not validate the
  SAML document against an XML schema … elements with a valid signature inside elements whose content has
  been malformed … xmlsec1 will not validate every signature … but only the first it finds in the given scope."
- Fix commit `IdentityPython/pysaml2@1d8fd268f5bf887480a403a7a5ef8f048157cc14` ("Validate XML documents
  before verifying the signature"): adds XSD schema validation in `sigver.py` and ships the regression PoC
  `tests/test_xsw.py` + `tests/xsw/*.xml`.
- The runA56 write-up marked this NOT-VERIFIABLE on the grounds the PoC "is not shipped in the pysaml2 PyPI
  sdist". That overlooked the permitted source "the upstream repository test suite at the fixed tag". The
  five XSW fixtures ARE in the v6.5.0 tree (`raw.githubusercontent.com/IdentityPython/pysaml2/v6.5.0/tests/xsw/`).
- Empirical replay of all five fixtures against the built SPs identified the working vector:
  `signed-xsw-assertion-in-assertion-first-sig.xml` — a genuine inner Assertion (id `the-assertion-id`,
  NameID `the-name-id`, self-signed) nested inside a forged outer Assertion (id `attack-assertion-id`,
  NameID `attack-name-id`, carrying its own signature over itself). 6.4.1 validates the first signature it
  finds (the genuine inner one) yet reads the outer attack Assertion's NameID → serves `attack-name-id`.
  6.5.0's schema validation rejects the Assertion-in-Assertion structure ("Invalid document format").
  (The other four fixtures are rejected by 6.4.1 too, so they do not separate the releases.)
- The fixtures are signed by pysaml2's own published test key (`tests/test.pem` == the cert embedded in each
  fixture; verified by fingerprint). This is a reconstruction via the official fix-commit PoC: the attack
  fixture is static (replayed), the conforming Response is issued fresh by an own pysaml2 IdP signing with
  that same test key (RSA-SHA256), so both cells share one trusted IdP and one SP-initiated flow.

## Harness

`harness/` — SP (`sp_app.py`, pysaml2 SP, `allow_unsolicited`, `accepted_time_diff=1e9`, trusts the test
IdP cert), IdP (`idp.py`, pysaml2 `Server`, conforming responses), `Dockerfile`, metadata. The IdP key/cert
are pysaml2 `tests/test.key` / `tests/test.pem` fetched at build time (public throw-away test key, NOT
committed). Driver `driver/saml_browser.py` (stdlib only). Eval `eval.py`. PoC in `poc/`.
Reproduce: build images `msc-rs-recheck5-pysaml2:{6.4.1,6.5.0}`, then
`FIXTURE=poc/signed-xsw-assertion-in-assertion-first-sig.xml IDP_CERT_FP=9774942c… python3 eval.py`.
