# HashiCorp Vault CVE-2024-5798 / GHSA-32cj-5wx4-gq8p (JWT auth method, aud check)

- Advisory versions: `go github.com/hashicorp/vault` affected `1.16.0-rc1..<1.16.3` (also `0.11.0..<1.15.9`,
  `1.17.0-rc1`); fixed `1.16.3` (and `1.15.9`, `1.17.0`). Releases run: affected `1.16.2`, fixed `1.16.3`.
- Reconstruction (from the FIX, vault-plugin-auth-jwt PR #295 "invalidate JWT with single non-empty string
  aud on empty bound audiences"; NOT a published PoC, and NOT the advisory's own array-aud prose, which the
  code diff contradicts). A JWT auth role with NO bound_audiences (bound_subject set only, since Vault
  requires one bound constraint). Attack token aud = single string "other-service": affected 1.16.2 skips
  the audience check and login succeeds; fixed 1.16.3 rejects it ("audience claim found in JWT but no
  audiences bound to the role"). Conforming token has no aud at all (served on both).
- Model: presentation.to=RS, path /v1/auth/jwt/login, token in JSON body field `jwt`; R1 aud (value "vault",
  the party's own identifier; no missing:fail so the no-aud conforming token is not-evaluable on R1), R2 iss,
  R3, R4, R5, R6. Discriminator R6.
- Verdict (raw checker-report.json, R6): affected-attack 5/5 fail (HTTP 200), fixed-attack 0/5 (HTTP 400),
  conforming 0/5 on both (HTTP 200). R1 (aud) is violated in both attack cells by construction.
- Status: **DETECTED**.
- Run: `venv/bin/python vault/driver.py` (Vault 11607, IdP 11600, Logger 11610).
