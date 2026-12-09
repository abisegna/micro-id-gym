# openGym 1.4.6 — prediction (Phase 1.3)

Base: https://github.com/DuarteSantos8/openGym/blob/v1.4.6/

- **state**: yes, 32 random bytes per sign-in, stored server-side with the flow (`api/oidc/routes.js` L169-L177).
- **nonce**: yes (`routes.js` L169, L178), checked in the ID token (`routes.js` L115-L122, `verifyIdToken(..., nonce: flow.nonce)` in `api/oidc/jwt.js`).
- **PKCE**: yes, S256 (`routes.js` L169, L179-L180); verifier sent in the token request (`api/oidc/provider.js` L79-L81).
- **Client credentials**: `Authorization: Basic` header by default (`api/oidc/provider.js` L83-L86; default `tokenAuth = 'basic'`, `api/oidc/config.js` L26); in the body only with `OIDC_TOKEN_AUTH=post` (not set).
- **state check**: the callback takes the flow by `state` (single use, 10 min TTL) and also requires the binding cookie `gymoidc` whose hash was stored with the flow; on failure it redirects with `oidc-error=state` before any token request (`routes.js` L185-L195); the token request is only in `verifiedClaims` (L115-L116), called after (L206).

Prediction: no token request after a forged or removed `state`.
