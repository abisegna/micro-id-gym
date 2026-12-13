# Case 55 - GHSA-g5h5-m4hm-xjrr (CVE-2026-55669) - ZITADEL JWT IdP missing aud (A11) - NOT-RUN

- Product: github.com/zitadel/zitadel (official image ghcr.io/zitadel/zitadel:v4.15.1, PostgreSQL 16).
  Patched field: first_patched 3.4.12 / 4.15.2; affected 4.15.1 (pairing 4.15.1 / 4.15.2).
- Advisory: ZITADEL's external JWT IdP checks signature and iss but NOT aud; any validly signed token
  from the trusted issuer is accepted. In scope; requirement R1 (presented_token.aud), discriminator R6.
- This pass (2026-12-13, disk healthy): deployment and configuration SUCCEEDED. ZITADEL v4.15.1 + Postgres
  were brought up on my own ports (13170) and network; a machine-user PAT was obtained; an external JWT
  IdP was created (jwtEndpoint/keysEndpoint/headerName=x-auth-token pointing at my PyJWT IdP on 13150),
  Login V2 was disabled, a custom login policy with the IdP linked was created, a project+OIDC client was
  created, and the classic-login external-IdP flow was driven: authorize -> /ui/login/login/externalidp
  302-redirects the user agent to my jwtEndpoint with authRequestID+userAgentID, exactly as designed.
- Blocker (flow-driving, NOT deployment, NOT disk): ZITADEL's JWT IdP expects an authenticating reverse
  proxy to inject the header (headerName) on the return to /ui/login/login/jwt/callback. Driving that
  callback with a scripted user agent (correct authRequestID, userAgentID and the zitadel.useragent
  cookie, token in x-auth-token, tried as raw and Bearer, GET and POST) is rejected BEFORE verification:
  ZITADEL bounces back to the jwtEndpoint and never fetches my JWKS (confirmed: 0 /jwks fetches on any
  attempt), i.e. it reads the header token as absent/does not resolve the pending login session. The
  callback requires ZITADEL's internal interactive login-session state that a headless presentation
  cannot satisfy; reproducing it would mean emulating ZITADEL's login state machine, which is outside a
  passive presented-token recording. No reconstruction run could be produced.
- Status: NOT-RUN (cause: cannot present the external JWT to ZITADEL's JWT-IdP validation path over HTTP
  without emulating its interactive login session; verification is never reached). Requirement mapping
  (R1 aud) confirmed in scope; would be detectable if the token reached the validation path.
- Leftovers: none (containers msc-rs-tokrest-zit/-pg and network removed; image v4.15.1 removed; v4.15.2
  never pulled). No run folders.
