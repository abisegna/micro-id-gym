# B1, parse-server Keycloak adapter: azp not validated (GHSA-48mh-j4p5-7j9v, CVE-2026-30949)

Verdict: **DETECTED** (R6 with R10: 5/5 attack runs on 8.6.17, 0/5 on 8.6.18; 10 conforming runs without violations).
Numbers are in `verdicts.txt`, computed from `runs/*/checker-report.json`.

- Releases: npm `parse-server` 8.6.17 (affected) and 8.6.18 (fixed), run in `node:24-bookworm` with MongoDB 6.0.13.
- Model: shipped `reference-token-presentation.json` with deployment values only (`model.json`): `to` = Client,
  R1 = `parse-api`, R2 = the issuer of the realm, `authorizedParties` = [`parse-app`] (the `client-id` of the adapter).
- Logger: the token is read from the JSON body (`presentedTokens.json` = `authData.keycloak.access_token`).
- Conforming run: `POST /parse/users` with an access token that Keycloak issued to `parse-app` for alice.
- Attack run (the advisory's): the same request with an access token of the same realm and user issued to `other-app`.
  8.6.17 answers 200 with a session token; 8.6.18 answers 404 ("access token is not authorized for this client").

## Caveats

1. On 8.6.17 the adapter reads `response.data.sub`, `response.data.roles` and `response.data.groups` of the userinfo
   answer (`lib/Adapters/Auth/keycloak.js`), while its HTTP helper returns the parsed JSON itself. A stock Keycloak
   userinfo answer has no `data` member: in a first attempt (stock answer) 8.6.17 refused also the conforming login,
   5/5 with 404 "Invalid authentication", and the attack could not be told from it. The recorded runs use a realm whose
   clients add a `data` object (sub, roles, groups) to the userinfo answer (`kc_setup.py`). The tokens are unchanged.
   Without that realm setting the affected release accepts no login and the advisory is not reproducible.
2. The adapter of 8.6.17 passes `auth-server-url` to `https.get` as `host`, so it works only with a bare host name
   on HTTPS port 443; 8.6.18 builds URLs from it. The two releases therefore get `msc-bc-kc` and `https://msc-bc-kc`.
3. Both clients of the realm receive the audience `parse-api` (an audience mapper), so that the attack token differs
   from the conforming one in `azp` only and R10 is the only cause of R6.
4. R10 rests on a SHOULD (OIDC Core 1.0, Section 3.1.3.7, step 3) and is evaluated only where the deployment declares
   `authorizedParties`.
5. The first attempt (stock userinfo answer, 20 runs) was moved to the scratchpad, not kept in the repository.
