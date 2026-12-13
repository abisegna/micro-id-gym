# Case 54 - GHSA-mcgx-2gcr-p3hp (CVE-2023-25574) - jupyterhub-ltiauthenticator - DETECTED

- Product: jupyterhub-ltiauthenticator (PyPI jupyterhub-ltiauthenticator), LTI 1.3 tool authenticator
  (LTI13Authenticator), run inside JupyterHub (container node:24-bookworm; configurable-http-proxy
  5.4.0; JupyterHub 3.1.1; SimpleLocalProcessSpawner; PyJWT 1.7.1 affected / 2.15.1 fixed).
- Patched-versions field: affected = 1.3.0; first_patched = 1.4.0.
- Advisory: LTI13Authenticator (new in 1.3.0) did not validate the id_token JWT signature. Confirmed
  in source: validator.jwt_verify_and_decode is called with verify=False and returns
  jwt.decode(id_token, verify=False) (no signature check, JWKS not even fetched).
- Releases run:
  * affected 1.3.0 (the vulnerable code).
  * fixed 1.5.1 as the functional, signature-validating fix. NOTE: the advisory's named patch 1.4.0
    did NOT add a check - its CHANGELOG states it "remove[s] the non-functional LTI13 class introduced
    in 1.3.0"; the module ltiauthenticator.lti13 is absent in 1.4.0, so the vulnerable endpoint cannot
    be configured at all (a fortiori the forged token is never served). LTI 1.3 was reintroduced WITH
    signature verification in 1.5.0+/1.5.1 (validator.verify_and_decode_jwt, verify_signature=True when
    a jwks_endpoint is set). 1.5.1 is therefore the apples-to-apples signature-validating release.
- Requirement: R5 (presented_token.signature verifies under the issuer JWKS). Discriminator R6
  (notServedIfViolated), per CRITERION-DECISION.md.
- Presentation: the LTI launch id_token is the `id_token` form-body parameter of
  POST /hub(/lti13)/oauth_callback (presentedTokens.params=["id_token"], jwks = the trusted issuer).
  Model model_jhub.json: to=RS, R1-R5 kept, R1 aud=[jhub-client], R2 iss=[the IdP], servedStatus=3\d\d
  (login success = 302 to /hub/spawn). All claim validation (version/roles/message_type/resource_link/
  context/nonce/state) is satisfied in every run so R5 is the only requirement that differs.
- Attack: reconstruction (**), no published PoC - an id_token with a corrupted (invalid) signature,
  same kid as the trusted key. Conforming: a correctly signed id_token. 5 attack + 5 conforming per
  release = 20 runs (runs-54/).
- Verdict counts (from each run's raw checker-report.json; R6):
  * affected 1.3.0 conforming: R6 pass 5/5 (HTTP 302 served; R5 valid).
  * affected 1.3.0 attack:     R6 FAIL 5/5 (HTTP 302 served despite R5='invalid'): DETECTED on affected.
  * fixed 1.5.1 conforming:    R6 pass 5/5 (HTTP 302 served; R5 valid).
  * fixed 1.5.1 attack:        R6 pass 0/5 fail (HTTP 400 rejected; R5='invalid' but not served).
  Raw R5 message (affected-attack): "signature = 'invalid'"; R6: "response 302 ... served". No
  conforming violations on either release.
- Status: DETECTED (R6 fail 5/5 on the affected attack, 0/5 on the fixed attack; conforming clean on both).
- Scope caveat: LTI 1.3 is IMS LTI (OIDC-based third-party-initiated launch); the signature check is an
  OIDC-Core requirement but LTI itself is not among the brief's enumerated specs (STATUS marks L/BORDERLINE).
- jar_commit 74edc8e0, jar_sha256 e81bdc65... (recorded in every result.json). Leftovers: none
  (container msc-rs-tokrest-jhub removed; node:24-bookworm pre-existing image kept).
