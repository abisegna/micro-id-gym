# GHSA-xwmw-prc4-v3cr (obot) — OAuth DCR / audience confusion: second attempt

Advisory: "Obot: OAuth Dynamic Client Registration Enables API Token Theft via Audience Confusion"
(CVSS 8.8, high). Package `github.com/obot-platform/obot`, vulnerable `< 0.23.0`, first patched `0.23.0`.
Images on `ghcr.io/obot-platform/obot`: affected `v0.22.1`, fixed `v0.23.0`.

Family: presentation of a token of the flow to the party that consumes it
(model from `frontend/msc-logger-2/config/reference-token-presentation.json`, R1 aud with R6).
Logger jar `frontend/msc-logger-2/msc-logger-2.jar`, SHA-256 prefix `378e8b27`.

## Verdict: DETECTED on the separating requirement (R1 -> R6); conforming leg NOT-RUN

The first attempt (`obot-run/RESULTS.md`) ended NOT-RUN because the MCP OAuth authorization-code flow
could not be completed locally. This attempt completes it legitimately and runs the attack cells.

- Affected (v0.22.1) attack: 5/5 served (HTTP 200). R1 violated, resource served -> **R6 fail** 5/5.
- Fixed (v0.23.0) attack: 5/5 denied (HTTP 403 forbidden). R1 violated, not served -> **R6 pass** 5/5.
- Separating requirement R6 (driven by R1): violated 5/5 on the affected attack, 0/5 on the fixed attack.

The attack token is a genuine token minted by obot's real flow (not a reconstruction), so **no `**`**.
The conforming leg could not be run (no API-audience token is mintable locally; see below), so the full
"conforming clean" leg of the criterion is not a minted-token run — flagged for the author.

## Legitimate route that worked: (b), obot's default no-authentication deployment

Candidates (a) and (c) were ruled out from source (tag v0.22.1 and v0.23.0), confirming the first attempt:

- (a) Auth-provider issuer/endpoint override — NO. The shipped providers (`google-auth-provider`,
  `github-auth-provider`, image `/obot-tools/tools/`) are oauth2-proxy wrappers that hardcode
  `ProviderType = "google"`/`"github"` and the userinfo URL; there is no env var or config to point them at
  a local OIDC provider, and no generic/OIDC provider is shipped. The setup "temp-login" flow
  (`/api/setup/initiate-temp-login`) and the CLI token-request flow (`/api/token-request`) both require a
  configured auth provider, so neither helps without a production IdP.
- (c) Mint an MCP-audience JWT via a supported API without a browser login — NO. Token exchange (RFC 8693,
  `pkg/api/handlers/mcpgateway/oauth/token.go`) with a JWT subject requires a pre-existing `mcp_id` claim
  (the very token the authorization-code flow would produce); with an API-key subject it returns the opaque
  key; the only path that mints `aud = serverURL` is the ObotMCPServer branch, reachable only with a subject
  whose `mcp_id` is the obot system server. Confirmed empirically: `token-exchange` on a minted MCP token
  returns `no token to exchange for <resource>` for every resource tried.

Route (b) succeeded. obot's default is `OBOT_SERVER_ENABLE_AUTHENTICATION=false` (`pkg/services/config.go`,
`default:"false"`). In that mode the `NoAuth` authenticator (`pkg/api/authn/noauth.go`) materialises a real,
non-bootstrap local user `nobody` (gateway user id 1, role Owner|Auditor) — verified via `GET /api/me`
(`username":"nobody"`, owner groups). `nobody` is a supported local identity, not the bootstrap user, so it
is accepted by the MCP OAuth callback's non-bootstrap check
(`req.User.GetName() != "bootstrap"`, `authProviderName != "bootstrap"`). The full flow was driven over HTTP
with no spoofing, no patching, no bootstrap identity, and no callback bypass:

1. `POST /oauth/register` — dynamic client (public, PKCE, grant `authorization_code`).
2. `POST /api/mcp-servers` — a `uvx` MCP server (admin path; `nobody` is admin). A non-remote, non-composite
   runtime makes `CheckForMCPAuth` return "" without any network connection, so the callback does not try to
   reach the server (`pkg/api/handlers/mcpgateway/oauth/mcpoauthhandler.go`). The server is never launched.
3. `GET /oauth/authorize?...&resource=<serverURL>/mcp-connect/<mcpID>&code_challenge=...` -> creates the
   OAuthAuthRequest, redirects to `/?rd=/oauth/callback/<name>`.
4. `GET /oauth/callback/<name>` -> authenticated as `nobody`, sets the auth request's UserID and issues the
   code. On v0.23.0 this first redirects to `/auth/oauth/consent/<name>`; approval via
   `GET /oauth/consent/<name>/approve` then issues the code (same `nobody` consent user).
5. `POST /oauth/token` (`authorization_code` + `code_verifier`) -> the MCP-audience JWT.

The minted token (EdDSA, `iss = http://localhost:8080`):
- affected: `aud = http://localhost:8080/mcp-connect/<mcpID>`, `UserGroups = owner,admin,...,authenticated`.
- fixed: `aud = http://localhost:8080/mcp-connect/<mcpID>`, `UserGroups = mcp,authenticated` (v0.23.0 reduces
  the groups for an MCP-audience token at issuance, and `pkg/jwt/persistent/persistent.go DecodeToken`
  branches on the audience so an MCP-audience token presented to the API gets only `{mcp, authenticated}`).

The patched code path (`DecodeToken` audience validation) is identical in no-auth and auth-enabled builds, and
it is what governs the result here: with NO token the admin endpoint returns 200 on both releases (NoAuth =
owner), but WITH the attack token the fixed release returns 403 — i.e. the token, decoded by
`persistentTokenServer`, reduces access below the no-auth owner. So the measurement exercises the real fix.

## Measurement (MSC Logger)

Model `model.json` = the shipped `reference-token-presentation.json` with deployment values only:
`R1.aud = ["http://localhost:8080"]`, `R2.iss = ["http://localhost:8080"]`,
`presentation.to = "Client"`, `presentation.paths = ["/api/active-users"]`. `/api/active-users` is an
admin/owner/auditor-only endpoint (`pkg/api/authz/authz.go`); it is NOT granted to `{mcp, authenticated}`,
so it separates the attack token's privilege on the two releases.

Each run mints a fresh token and presents it as a Bearer through the reference Logger
(`eu.fbk.msclogger.StandaloneProxy`) to `/api/active-users`, then the Checker
(`eu.fbk.msclogger.conformance.Checker model.json events.jsonl`) evaluates the model. Tokens are kept in
process memory only; `events.jsonl` was scanned for the JWT in every run (0 leaks).

| cell | http | R1 | R6 | notes |
|---|---|---|---|---|
| affected (v0.22.1) attack | 200 x5 | fail x5 | **fail x5** | aud = mcp-connect, groups = owner; served |
| fixed (v0.23.0) attack    | 403 x5 | fail x5 | **pass x5** | aud = mcp-connect, groups = mcp,authenticated; denied |

R2 passes (iss matches). R5 (signature) is "not evaluable (unverifiable)": the Logger does not verify the
EdDSA/OKP JWKS, which the model allows (`notEvaluable: ["unverifiable"]`). R7/R8/R9/R10/R10b are not
evaluable by design (the model configures no allowedAlgorithms / requiredScopes / acceptedKinds /
authorizedParties). The only violated requirement is **R1**, and **R6** keys off it — exactly the expected
R1 -> R6 separator.

Per-run artifacts in `runs/<release>-attack-<n>/`: `config.json` (Logger config), `events.jsonl` (capture),
`checker-report.json` (verdict), `driver-summary.json` (http status + token aud/groups, no token value).

## Conforming leg: NOT-RUN (reason)

A clean conforming run needs a presented token that satisfies R1, i.e. `aud = http://localhost:8080`
(the API audience). obot cannot mint such a token on any locally drivable supported path:
the authorization-code flow always sets `aud` to the `/mcp-connect/<id>` resource; the only route to
`aud = serverURL` is the ObotMCPServer token-exchange, whose subject must be a token the obot-mcp-server
runtime issues (it needs the agent runtime and an LLM, not available offline). Forging one is impossible
without obot's EdDSA private key (not exposed; only the public JWKS is). This is an environmental limit, not
spoofing or patching.

Stand-in control (not a model conforming run): the admin endpoint returns 200 with NO token on both releases
(NoAuth owner) and 200 for the affected attack token; only the fixed attack token (reduced groups) is denied.
This isolates the fixed-release 403 to the audience-driven group reduction, not to endpoint breakage or
blanket token rejection.

## Deviation from a provider-backed deployment

The deployment runs obot in its default no-authentication mode, so the "victim" is the `nobody` owner
identity rather than a provider-logged-in regular user. A provider login (Google/GitHub) is out of policy
(spoofing forbidden) and no local OIDC provider can be wired (route (a)). No-auth mode does not change the
audience-check code path the advisory patches, and the token is shown to govern the outcome, so the
separating behaviour is faithful; the only difference from a provider-backed run is the specific group set
carried by the victim.

## Cleanup

Containers `msc-obot-v0.22.1` and `msc-obot-v0.23.0` removed at the end (plus the transient
`msc-obot-inspect` used to read the image). No networks or named volumes created; anonymous volumes removed
with the containers. No bulk prune. The Docker socket was mounted only into the obot containers.
