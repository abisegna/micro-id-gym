# SparkyFitness v1.13.2 — prediction (Phase 1.3)

OIDC is `@better-auth/sso` 1.7.27 configured in https://github.com/CodeWithCJ/SparkyFitness/blob/v1.13.2/SparkyFitnessServer/auth.ts#L1012-L1031; provider config built in https://github.com/CodeWithCJ/SparkyFitness/blob/v1.13.2/SparkyFitnessServer/models/oidcProviderRepository.ts#L218-L237. Database state strategy (Postgres adapter configured; https://github.com/better-auth/better-auth/blob/v1.7.27/packages/better-auth/src/context/create-context.ts#L293-L296).

- **state**: yes — https://github.com/better-auth/better-auth/blob/v1.7.27/packages/sso/src/routes/sso.ts#L1139-L1158; stored in the verification table and a signed `state` cookie, https://github.com/better-auth/better-auth/blob/v1.7.27/packages/better-auth/src/state.ts#L122-L160.
- **nonce**: no — no nonce passed to `createAuthorizationURL` (sso.ts#L1145-L1158).
- **PKCE**: yes — `pkce: true` in the provider config (oidcProviderRepository.ts#L228), used at sso.ts#L1153.
- **Client credentials**: in the body — `tokenEndpointAuthentication: client_secret_post` by default (oidcProviderRepository.ts#L234-L235; `utils/oidcEnvConfig.ts#L51`), mapped at sso.ts#L1393-L1396.
- **state check**: sso.ts#L1308-L1318 → `parseGenericState`: missing state, unknown state, or state different from the signed cookie each raise a StateError and redirect to the error URL before the token request (https://github.com/better-auth/better-auth/blob/v1.7.27/packages/better-auth/src/state.ts#L175, L234, L281). Code without state: IdP-initiated bounce only if `allowIdpInitiated` (sso.ts#L1906-L1912, L1964-L1966; not set).

Prediction: no token request after a forged or removed state.
