# Dashy 4.10.0 — prediction (Phase 1.3)

Proposed exclusion (E4, public client), so no measurement is predicted. For the record, from the source at tag 4.10.0:

- **state / nonce / PKCE**: produced and checked by `oidc-client-ts` (`^3.0.1`, `package.json` L48) in the browser; Dashy passes no option that disables them (https://github.com/lissy93/dashy/blob/4.10.0/src/utils/auth/OidcAuth.js#L83-L99). oidc-client-ts uses `state` and PKCE S256 for the code flow.
- **Client credentials**: none; public client (https://dashy.to/docs/authentication/oidc: "a public client registration with PKCE is needed").
- The token request is sent by the browser, not by a server.

Prediction: not applicable (no confidential server-side Client to measure).
