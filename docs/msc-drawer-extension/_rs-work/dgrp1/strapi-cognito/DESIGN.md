# Case: Strapi Cognito ID Token not verified (GHSA-xv3q-jrmm-4fxv / GHSA-583x-23h9-f5w7, CVE-2023-22893)

Class D reconstruction (**): the attack is built from the advisory description, not from an allowed text.

## Advisory (reconstruction source)
GHSA-583x-23h9-f5w7 / GHSA-xv3q-jrmm-4fxv (same bug), CVE-2023-22893:
"Strapi through 4.5.6 does not verify the access or ID tokens issued during the OAuth flow when the AWS
Cognito login provider is used. A remote attacker could forge an ID token that is signed using the 'None'
type algorithm to bypass authentication and impersonate any user that use AWS Cognito for authentication."
IoC regex in the advisory: `/\/api\/auth\/cognito\/callback\?[\s\S]*id_token=\s*([\S]*)/`.

## Product / versions
- Package: npm `@strapi/plugin-users-permissions` (official registry artifact), inside a Strapi app.
- Affected: 4.5.6 (range >= 3.2.1, < 4.6.0). Fixed: 4.6.0 (first_patched_version).

## Root cause (confirmed from the shipped release source)
`server/services/providers-registry.js`, `cognito`:
- 4.5.6: `const tokenPayload = jwt.decode(idToken);` — decodes WITHOUT signature verification; username/email
  taken from claims. Any id_token (alg=none, or any forged signature) is accepted.
- 4.6.0: fetches the JWKS from `providers.cognito.jwksurl`, selects the key by `kid`, and
  `jwt.verify(idToken, pem, { algorithms: ['RS256'] })`. alg=none has no `kid` -> "The provided token is not
  valid"; a forged signature -> verify throws -> rejected.

## Flow message that carries the token
`GET /api/auth/cognito/callback?id_token=<JWT>&access_token=<...>` to the Strapi app (the OAuth Client/RP that
consumes the ID Token). Response: 200 `{jwt,user}` when served (attack succeeds), 4xx `{error}` when rejected.

## MSC Drawer mapping
Model: copy of the shipped `config/reference-token-presentation.json` (jar 6ae59d5a, commit 637b5188),
`presentation.to=Client`, `paths=["/api/auth/*"]`, R1.aud=`strapi-rp`, R2.iss=`http://idp-cognito`.
Logger `presentedTokens.params=["id_token"]`, `actors=["Client"]`, `jwks=<throwaway issuer>`.
- Message requirements: R4 (alg not none), R5 (signature valid). Both violated by the attack token.
- Detection requirement: **R6** (`notServedIfViolated`): the party must not serve a 2xx on a token violating
  R4/R5. Affected serves -> R6 fail; fixed rejects -> R6 pass.

## Runs
5 attack + 5 conforming per release.
- conforming token: RS256 valid (iss=http://idp-cognito, aud=strapi-rp, cognito:username+email, kid matches JWKS).
- attack token: alg=none, same claims, unsigned (the advisory's forgery).
Issuer is a throwaway local RSA key + JWKS server; tokens held in shell variables, never written to repo.

## Verdict rule (CRITERION-DECISION.md)
Detected iff R6 violated 5/5 on affected attack AND 0/5 on fixed attack; conforming runs violate nothing in
scope. Conforming violations on other requirements are reported separately as model limits.
