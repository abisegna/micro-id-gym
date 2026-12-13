# Case 53 - GHSA-xwmw-prc4-v3cr - Obot (A12) - NOT-RUN (not reconstructable)

- Product: github.com/obot-platform/obot (Go). Patched field: first_patched 0.23.0; affected v0.22.1.
- Advisory: a chain (unauth dynamic client registration + no consent + token minted with the victim's
  full group set); the token element is "Obot's JWT verification validated the issuer but not the
  audience" - an access token with aud = one MCP server was accepted across the victim's wider Obot API.
  Requirement R1 (presented_token.aud).
- Reassessment this pass (sharper than disk): the discriminating token is minted by OBOT'S OWN OAuth
  flow and signed with OBOT'S OWN key; the Obot API verifies the signature under its own issuer. There is
  no external-IdP federation for these API bearer tokens, so I cannot forge or mint a cross-audience token
  that the Obot API will accept using my own IdP (unlike the ZITADEL JWT-IdP and vault cases, where the
  product trusts an external JWKS I control). Producing the advisory's token requires exercising the full
  DCR + consent-bypass chain to have Obot itself mint a wrong-audience token - that is request-side, out
  of the passive presented-token scope, and is the vulnerability's own exploit path, not a token
  presentation reconstruction.
- Status: NOT-RUN (cause: the discriminating token exists only as output of Obot's internal mint; it
  cannot be reconstructed as an externally-presented forged token within the passive scope). Requirement
  mapping (R1 aud) confirmed in scope; the aud-acceptance is real but not reproducible as a passive
  presentation here.
- Leftovers: none (not deployed).
