# Case 53 - GHSA-xwmw-prc4-v3cr - Obot (A12)

- Product: github.com/obot-platform/obot (Go). Patched-versions field: affected < 0.23.0;
  first_patched 0.23.0. Pairing: affected v0.22.1 / fixed v0.23.0.
- Advisory: a chain (unauth dynamic client registration with arbitrary redirect URI + no consent +
  token minted with the victim's full group set). The token-presentation element: "Obot's JWT
  verification validated the issuer but not the audience" - a token whose aud is a specific MCP
  server was accepted across the victim's wider Obot API. v0.23.0 adds audience validation as a
  fail-safe.
- Class: A (token presentation). In scope for the aud element: an OAuth access token minted by
  Obot's own OAuth flow, presented to the Obot API (resource server), accepted despite a foreign aud.
- Matching requirement: R1 (presented_token.aud must identify the consumer). R6 separates the
  affected release (serves the API path for a cross-aud token) from v0.23.0 (rejects). The DCR /
  consent-bypass parts are out of the passive presented-token scope; only the aud acceptance is.
- Attack: reconstruction (**) - present an Obot access token with aud = another MCP server to an
  API path the token should not reach. No published PoC.
- Verdict counts: none (NOT-RUN).
- Status: NOT-RUN. Cause: requires a full Obot deployment (Go build from source +
  OBOT_SERVER_ENABLE_AUTHENTICATION=true + database) and a driver that mints a cross-audience token;
  the Go build module cache plus images exceed the ~2 GiB disk headroom above the 12 GiB hard stop on
  a shared machine. No ready harness exists.
- Commit: see tokrest commit. Leftovers: none.
