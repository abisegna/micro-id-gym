# Prediction — OxiCloud v0.10.1

Source at the tag (own OIDC code, no library): https://github.com/AtalayaLabs/OxiCloud/tree/v0.10.1/src

- state: yes. 32 random bytes, hex, stored with the PKCE verifier and nonce in a server-side cache keyed by the state
  value (10 min TTL) (application/services/auth_application_service.rs#L5031-L5061) and sent in the authorization URL
  (infrastructure/services/oidc_service.rs#L391-L410). At the callback the entry is removed by `state`; an unknown
  state is refused with AccessDenied before the token request (auth_application_service.rs#L5442-L5470; token request
  at L5495). A missing `state` fails the query extractor (`OidcCallbackQueryDto { code, state }`,
  application/dtos/user_dto.rs#L697-L700) before the handler runs. The state is not bound to the browser (no cookie),
  and a recently consumed state returns the already-issued exchange code without a new token request (L5444-L5453).
- nonce: yes, sent (oidc_service.rs#L403-L409) and checked in the ID token (auth_application_service.rs#L5497-L5500).
- PKCE: yes, S256 (auth_application_service.rs#L5042-L5050; verifier in the token request, L5495).
- Client credentials: in the body, `client_id` and `client_secret` form fields (oidc_service.rs#L416-L440).

Prediction: no token request after a forged or removed `state`.
