## Discussion (written after the runs)

- No mismatch with the pre-registered predictions; nothing to classify.
- For none of the three CVEs did the suite give a different verdict to the affected and the fixed release:
  0 of 14 modules differ for fastapi-sso, for Authlib (as is and with the filtered JWK Set), and for
  social-core. This is expected from the plan's design: the OIDCC RP modules never alter the `state` and
  use a single browser session, so a `state` or a `nonce` that is not bound to the session cannot show up;
  the suite's `nonce-invalid` (issued nonce with `1` appended) is rejected by both social-core releases
  (`AuthResponseError`), since 6.1.1 also requires the nonce to have been issued.
- The suite did separate the libraries from each other: fastapi-sso, which does not validate the ID Token,
  FAILED `invalid-iss`, `missing-sub`, `invalid-aud`, `missing-iat`, and `nonce-invalid` in both releases
  (a vulnerability class different from CVE-2025-14546, and present in the fixed release as well).
- Authlib 1.6.5 and 1.6.6, as is, could not import the suite's JWK Set (`KeyError: 'AKP'`, the
  unusable post-quantum-shaped key that the suite publishes per RFC 7517 section 5), so every positive module
  that needs the key set was left without result (I) and the negative ones passed without the claim being
  checked. With the filtered JWK Set Authlib passed every module (sig-none skipped, as allowed).
- social-core: `oidcc-client-test` gives WARNING only for the length of its 64-character nonce.
