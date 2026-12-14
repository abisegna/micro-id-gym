# GHSA-xwmw-prc4-v3cr (obot) — OAuth DCR / audience confusion: audience check at the Obot API

Advisory: "Obot: OAuth Dynamic Client Registration Enables API Token Theft via Audience Confusion"
(CVSS 8.8, high). Package `github.com/obot-platform/obot`, vulnerable `< 0.23.0`, first patched `0.23.0`
(confirmed against the GitHub advisory API on 2026-12-14). Images on `ghcr.io/obot-platform/obot`:
affected `v0.22.1` (manifest 200), fixed `v0.23.0` (manifest 200).

Family: presentation of a token to the party that consumes it
(model `frontend/msc-logger-2/config/reference-token-presentation.json`, R1 aud with R6).
Logger jar `frontend/msc-logger-2/msc-logger-2.jar`, SHA-256 `378e8b274c8c8303f3b76e9e8658595c7571cf6115b11d55b88273c1b7207a70`.

## Verdict: NOT-RUN

The server starts and the audience-check code path exists, but the attack token that reaches it cannot be
minted within a modest, in-policy effort. No attack/conforming cell was produced; the verdict is not guessed.

## What the advisory is about, confirmed from source (tag v0.22.1 vs v0.23.0)

The last step of the chain is a presentation of a token whose audience is one MCP server to the Obot API.
The token is minted by the MCP OAuth authorization-code flow in
`pkg/api/handlers/mcpgateway/oauth/token.go`: at issuance `Audience = oauthAuthRequest.Spec.Resource`
(the MCP-server connect URL `<serverURL>/mcp-connect/<mcpID>`) and `UserGroups = user.Role.Groups()`
(the victim's full group set).

The audience check is in `pkg/jwt/persistent/persistent.go`, `DecodeToken`, which the Obot API auth chain
uses to validate presented JWTs:

- v0.22.1 (affected): `jwt.WithIssuer(t.serverURL)` only — the issuer is validated, the audience is not.
  Groups are taken straight from the `UserGroups` claim, so a token whose `aud` is an MCP server is accepted
  for the victim's wider API access.
- v0.23.0 (fixed): adds `claims.GetAudience()` and branches on it — `aud == serverURL` -> API groups from
  `UserGroups`; `aud` has prefix `serverURL + "/mcp-connect/"` -> groups reduced to `{mcp, authenticated}`;
  no audience -> error. So an MCP-audience token presented to a wider-privilege API path is denied.

This maps cleanly onto R1 (`presented_token.aud` = the API audience `serverURL`) with R6: the attack token's
`aud` is `serverURL/mcp-connect/<mcpID>`, so R1 would fail on both releases, and R6 would separate them
(served on affected, denied on fixed). The token is EdDSA-signed, claims `aud, iss, iat, exp, sub, scope,
UserGroups`; no `at+jwt` typ and no `token_use`, so `presented_token.kind` would be `other` (R9 not evaluable
unless configured). The outcome, had the token been obtainable, would plausibly have been DETECTED `**`
(reconstruction), via R1->R6.

## Exact blocker (why no token can be minted locally)

Reaching the audience check requires a JWT minted by the MCP OAuth authorization-code flow. That flow cannot
be completed here:

1. The authorization-code callback (`pkg/api/handlers/mcpgateway/oauth/authorize.go`, `callback` and
   `oauthCallback`) explicitly rejects the bootstrap identity:
   `if !req.UserIsAuthenticated() || req.User.GetName() == "bootstrap" || authProviderName == "bootstrap" ...`
   -> "user is not authenticated". The bootstrap token (the only local admin identity, verified working:
   `GET /api/me` returns role 8, groups owner/admin/basic/authenticated) therefore cannot obtain a code.
   A non-bootstrap victim identity is required.

2. Obot ships only two auth providers — `github-auth-provider` and `google-auth-provider` (confirmed in the
   image under `/obot-tools/tools/` and via `GET /api/auth-providers`). Both are oauth2-proxy wrappers pinned
   to production IdPs: `google-auth-provider/main.go` sets `ProviderType = "google"` and fetches the profile
   from `https://openidconnect.googleapis.com/v1/userinfo`; the issuer/userinfo endpoints are hardcoded and
   there is no configuration parameter to point them at a local OIDC provider. There is no generic/OIDC auth
   provider, and no server flag to inject a non-bootstrap identity. A local OIDC provider — as the run plan
   envisaged — cannot be wired to Obot's login.

3. Using a real Google/GitHub OAuth app plus interactive login on the production IdP is out of policy and not
   a local provider, so it is not an option.

4. The token-exchange grant does not provide a bypass: with an API-key subject,
   `getTokenForConnectResource` returns the opaque API key unchanged (no JWT minted); with a JWT subject it
   needs a pre-existing MCP-connect JWT (and its `mcp_id`/`sub` claims), i.e. the very token the
   authorization-code flow would have produced. There is no local path to bootstrap the first MCP-audience
   JWT.

Net: the separating requirement cannot be assessed by a run because the attack token cannot be produced
without a non-bootstrap victim login through a production IdP. Per the criterion, this is NOT-RUN with the
blocker stated, not a guessed verdict.

## What was run

- Pulled and started `ghcr.io/obot-platform/obot:v0.22.1` as container `msc-obot-v0.22.1`, port 13900->8080,
  with `OBOT_SERVER_ENABLE_AUTHENTICATION=true`, a bootstrap token, and the host Docker socket mounted (the
  only container the socket was mounted into; Obot uses it for its own containerized runtime). The server
  boots its embedded PostgreSQL and `obot server` with no external cluster and no LLM key; it is reachable
  (`/api/healthz` 200, `/.well-known/oauth-authorization-server` 200, `/api/me` 200 with the bootstrap token).
- Read the issuance and validation source at tags v0.22.1 and v0.23.0 (files cited above) to locate the
  audience check and the authorization-code callback's bootstrap rejection.
- The Logger was not invoked and the model was not modified (no run cells were producible).

## Cleanup

Container `msc-obot-v0.22.1` and its anonymous volume removed. No networks created. The fixed image was not
pulled (no run performed).
