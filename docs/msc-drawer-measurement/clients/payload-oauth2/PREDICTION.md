# payload-oauth2 1.0.21: prediction from the code at the tag

P = https://github.com/WilsonLe/payload-oauth2/blob/v1.0.21

- **state**: not generated; a `state` is forwarded only if the request starting the login carries one
  (P/src/authorize-endpoint.ts#L52-L54). Never checked in the callback (P/src/callback-endpoint.ts#L23-L71).
- **nonce**: sent (random, P/src/authorize-endpoint.ts#L56) but not stored nor checked; the id_token is not used (the
  access token and `getUserInfo` identify the user, P/src/callback-endpoint.ts#L57-L80).
- **PKCE**: no by default (`pkceEnabled` default false, P/src/types.ts#L231-L238; P/src/authorize-endpoint.ts#L58-L79).
- **Client credentials**: in the body (`client_id`, `client_secret` in the form, P/src/default-get-token.ts#L12-L31).

Prediction: a token request IS made after a forged or removed state (no state check exists). Proposed exclusion E4
(see SETUP.md).
