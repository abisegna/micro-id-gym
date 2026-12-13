# A12 / authlib GHSA-fch4-3c6x-j4gc (CVE-2026-114618)

- Product: authlib (authorization server, RFC 7523 JWT-bearer grant).
- Versions run: affected 1.8.0, fixed 1.9.0 (PyPI). Advisory: < 1.9.0 affected, 1.9.0 fixed.
- Check: the default JWT-bearer grant leaves get_audiences() empty, so verify_claims only requires an
  `aud` claim to be present, not to equal this AS. An assertion for any audience, signed by the trusted
  issuer key, is accepted. Message constraint R1 (aud; RFC 7523 S3 / RFC 9068 S4). Discriminator R6.
- Reconstruction (from the advisory text, NOT a published PoC): minimal Authlib AS that does not override
  get_audiences() (the documented-vulnerable default). Assertion presented as the form param `assertion`
  in POST /token; signed by the local IdP key the AS trusts. Conforming aud = AS token endpoint, attack
  aud = http://other.example/token.
- Model model.json: presentation.to=AS, path /token, param assertion; R1 aud, R6. Discriminator R6.
- Verdict (raw checker-report.json, R6): affected-attack R6 fail 5/5 (HTTP 200, token issued);
  fixed-attack R6 fail 0/5 (HTTP 400 invalid_grant); conforming: no violation on either release.
  R1 violated in both attack cells by construction.
- Conforming-side note (reported separately, not a case failure): the fix is a breaking default-hardening;
  on 1.9.0 with no audiences configured the AS rejects EVERY assertion, so fixed-conforming returns HTTP 400.
  A conforming token violates nothing, so this produces no checker violation and R6 passes.
- Status: DETECTED.
- Run: venv/bin/python a12-authlib/driver.py (authlib venvs under scratchpad/runA1112/al-1.8.0, al-1.9.0)
