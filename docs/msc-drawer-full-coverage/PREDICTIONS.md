# Unseen CVEs: predictions with the frozen profile (Amendment 5)

Committed before any setup or run of these CVEs. "Detected" means: on the affected release, the requirement named
in the column fails in 5/5 runs of the scenario; on the fixed release, it does not; the item names the message.
Each scenario runs 5 times per release. Misses are reported, not fixed.

| # | Advisory | Scenario | Affected | Fixed | Requirement | Prediction |
|---|---|---|---|---|---|---|
| 1 | GHSA-5j53-63w8-8625 fastapi-users | login CSRF (attacker's callback URL in the victim's browser) | C3, C7, C22, C23 | C3, C22 | C7 / C23 | detected |
| 2 | GHSA-jj8c-mmj3-mmgv Authlib (cache) | login CSRF | C3, C7, C22, C23 | C3, C22 | C7 / C23 | detected |
| 3 | GHSA-3gx8-q682-38mx roadiz/openid | foreign valid code: ID Token with the nonce of another session | C8, C9 | C8 | C9 | detected, if the ID Token arrives in the token response |
| 4 | GHSA-5w6h-pjw6-wvc6 Airflow Keycloak provider | login CSRF | C22, C23 (+ strict: field T1.state) | C3, C22 | C23 | detected on both profiles |
| 5 | GHSA-3x39-62h4-f8j6 Mattermost | per the fix | - | - | - | uncertain: OIDC may need a paid licence (criterion c, checked at setup; if so, excluded) |
| 6 | GHSA-wg9x-qfgw-pxhj Feathers | direct GET to the callback with a forged profile | C22, C23 | C22 | C23 | detected, if the token returned to the browser is captured |
| 7 | GHSA-x445-f3h2-j279 Auth.js | cross-provider mix-up (two providers, two Keycloak clients) | C20, C21 (+ C6) | C20 | C21 | detected |
| 8 | GHSA-c5mf-xmp2-59rc Authlib nonce_supported | ID Token replay | - | - | - | not detected: implicit/hybrid flow, outside the models |
| 9 | GHSA-xv7q-fvmc-jx96 Vikunja | IdP emits the victim's unverified email (emailfallback on) | strict: C24, C25 | strict: C24, and C25 if the fixed release still logs the user in (as a new account) | C25 | uncertain: detected only if the fixed release does not log in; relaxed: not detected |
| 10 | GHSA-62m9-f875-rqw6 GPUStack | forged unsigned SAMLResponse | C22, C23 | C22 | C23 | detected |
| 11 | GHSA-w553-pwx6-3mg9 lightsaml | signature wrapping | C22, C23 | C22 | C23 | detected |
| 12 | GHSA-q8r6-xj3f-wrrm SimpleSAMLphp | Response of IdP B bound to a request for IdP A | C20, C21 | C20 | C21 | detected |
| 13 | GHSA-6929-8p9f-26jx simplesamlphp/saml2 | unsigned embedded Response, HTTP-Artifact | - | - | - | not detected: the Response travels in the back-channel artifact resolution, which the Logger does not decode |
| 14 | GHSA-r7hw-jx6r-756g simplesamlphp/saml2 | as 13 | - | - | - | not detected: as 13 |

Count: detected 10 (on the relaxed profile 10, item 4 included); not detected 3 (8, 13, 14); uncertain 2 (5, 9).
