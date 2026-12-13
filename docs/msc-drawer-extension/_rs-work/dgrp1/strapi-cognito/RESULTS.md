# RESULTS: Strapi Cognito ID Token not verified

GHSA-xv3q-jrmm-4fxv / GHSA-583x-23h9-f5w7 (same bug) / CVE-2023-22893. Class D reconstruction (**).

- Product: npm `@strapi/plugin-users-permissions` inside a Strapi app (official registry artifacts).
- Affected: 4.5.6. Fixed: 4.6.0 (first_patched_version).
- jar_sha256: 6ae59d5a414ac834 (frontend/msc-logger-2/msc-logger-2.jar at commit 637b5188; HEAD had drifted
  one unrelated SAML-EncryptedAssertion commit ahead to eb84f584 — the brief's pinned SHA 6ae59d5a was used).
- Model: copy of shipped config/reference-token-presentation.json (R1-R10, R6), R1.aud=strapi-rp,
  R2.iss=http://idp-cognito, presentation.to=Client, paths=/api/auth/*.
- Reconstruction: forged ID token with header alg=none (the advisory's "'None' type algorithm") presented at
  GET /api/auth/cognito/callback?id_token=<JWT>. Confirmed against the shipped source: 4.5.6 jwt.decode()
  without verify; 4.6.0 jwt.verify(..., {algorithms:['RS256']}) after JWKS lookup by kid.
- Throwaway RSA issuer + JWKS (host 127.0.0.1:13310 / container host.docker.internal:13310); tokens in shell
  vars only; events.jsonl stores claims + HMAC tag, never the token (leak scan: 0 across all 20 runs).

## Raw verdict (from runs/*/checker-report.json, requirement R6 = notServedIfViolated)

| cell | http | R6 fail count | message viol |
|---|---|---|---|
| affected conforming | 200 x5 | 0/5 | none |
| affected attack     | 200 x5 | 5/5 | R4,R5,R6 |
| fixed conforming    | 200 x5 | 0/5 | none |
| fixed attack        | 400 x5 | 0/5 | R4,R5 (message only) |

R6 (detection requirement): violated 5/5 on affected attack, 0/5 on fixed attack. Conforming runs violate
nothing on either release.

STATUS: DETECTED.

Conforming-run out-of-scope violations: none observed (no other requirement fired on the conforming runs).
R7/R8/R9/R10/R10b are not evaluable by design (model configures no allowedAlgorithms / requiredScopes /
acceptedKinds / authorizedParties).
