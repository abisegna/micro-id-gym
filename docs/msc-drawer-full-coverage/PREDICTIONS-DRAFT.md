# Unseen CVEs: draft predictions with the current profile (not yet committed as final)

Draft of 2026-12-10, written from the advisories only, before any setup or run. The final predictions are committed
after the decision on the scope of the profile; they may then differ from this draft only where the decision changes
the model, and the change is recorded.

Profile: OIDC models C1-C9 (state, code, redirect_uri, nonce bindings; no token request after a mismatching state; no
application access after a mismatching nonce); SAML model C1-C8 (InResponseTo, ID, Audience, Recipient, RelayState
bindings; no application access after a Response that does not answer the SP's request).

| # | Advisory | Flaw | Scenario | Prediction (affected / fixed) | Why |
|---|---|---|---|---|---|
| 1 | GHSA-5j53-63w8-8625 fastapi-users | state not bound to the session | login CSRF | detected: C3+C7 / C3 only | as Authlib (development): state of a flow the browser never started, token request after it |
| 2 | GHSA-jj8c-mmj3-mmgv Authlib (cache) | state from cache, not bound | login CSRF | detected: C3+C7 / C3 only | same class as the development Authlib CVE, other storage |
| 3 | GHSA-3gx8-q682-38mx roadiz/openid | nonce never validated | foreign valid code (another session's nonce) | detected: C8+C9 / C8 only | as python-social-auth (development), if the ID Token arrives in the token response |
| 4 | GHSA-5w6h-pjw6-wvc6 Airflow Keycloak provider | no state at all | login CSRF | strict: detected (T1 without state in every login of the affected release, not of the fixed); relaxed: not attributed | the relaxed profile accepts a missing state; with no state C3/C7 cannot fail |
| 5 | GHSA-3x39-62h4-f8j6 Mattermost | state manipulation at completion | to be read in the fix | uncertain; OIDC may need a paid licence (criterion c) | |
| 6 | GHSA-wg9x-qfgw-pxhj Feathers | forged profile in the callback query, no flow | direct GET to the callback | not detected: the callback without code is malformed in both releases; only login completion differs | no constraint on a callback with no flow |
| 7 | GHSA-x445-f3h2-j279 Auth.js | check cookies not bound to the provider | cross-provider mix-up | not detected | no constraint binds the callback endpoint (provider) to the one of T1 |
| 8 | GHSA-c5mf-xmp2-59rc Authlib nonce_supported | ID Token disables its nonce check | ID Token replay | not detected (implicit/hybrid only; the models describe the code flow) | outside the modelled flow |
| 9 | GHSA-xv7q-fvmc-jx96 Vikunja | email_verified not checked | IdP emits unverified email | not detected | the profile has no email_verified requirement |
| 10 | GHSA-62m9-f875-rqw6 GPUStack | SAMLResponse not verified at all | forged unsigned Response | not detected if the forged fields are consistent | the profile checks no signature |
| 11 | GHSA-w553-pwx6-3mg9 lightsaml | signature wrapping | wrapped assertion | not detected | the profile checks no signature |
| 12 | GHSA-q8r6-xj3f-wrrm SimpleSAMLphp | Response of IdP B bound to a request for IdP A | multi-IdP | not detected | no constraint binds the Response Issuer to the IdP of T1 |
| 13 | GHSA-6929-8p9f-26jx simplesamlphp/saml2 | unsigned embedded Response, HTTP-Artifact | multi-IdP, artifact | not detected | artifact resolution is back-channel, not in the browser capture; no signature check |
| 14 | GHSA-r7hw-jx6r-756g simplesamlphp/saml2 | same, incomplete fix | as 13 | not detected | as 13 |

Draft count: detected 3 on both profiles (1-3) plus 1 on the strict profile only (4); not detected 9; uncertain 1.

What the profile would need for the rest (each is a requirement of the standards, observable in the capture):

- provider/IdP binding: the callback (OIDC) or the Response Issuer (SAML) belongs to the provider of T1 (OAuth 2.0
  Security BCP, RFC 9700 Section 4.4 mix-up; SAML Profiles 4.1.4.3) - items 7, 12;
- signature: the Checker verifies the signature of the Response/Assertion against the IdP metadata, and no access
  follows an invalid one (SAML Core 5, Profiles 4.1.4.3) - items 10, 11, 13, 14;
- email_verified: no account linking by an unverified email (OIDC Core 5.1, 5.7) - item 9;
- a callback with no flow: no access after a callback that answers no request of the session - items 6 (and 4 on the
  relaxed profile).
