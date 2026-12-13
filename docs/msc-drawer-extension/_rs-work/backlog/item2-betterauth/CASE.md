# Item 2 (I16): better-auth CVE-2026-53512 (GHSA-pw9m-5jxm-xr6h), 1.6.10 vs 1.6.11

Advisory (read from the GitHub advisory API): the legacy `oidcProvider` plugin does not verify the `client_secret` of a
confidential client on the `refresh_token` grant; affected `< 1.6.11`, fixed `1.6.11`.

## Requirement added (shipped model `reference-oidc-idp-code.json`)
I16, type `clientAuthenticated`: no successful token response to a refresh request without client authentication, if the
same client authenticated in T4. Not evaluable for a public client (no credential in T4) and when no refresh request
is observed. The model also declares the refresh request as a follow-up of T5 (`auxiliaryAfter`), as the Client models do.
- RFC 6749, Section 6 (https://www.rfc-editor.org/rfc/rfc6749.txt): "If the client type is confidential or the client
  was issued client credentials (or assigned other authentication requirements), the client MUST authenticate with the
  authorization server as described in Section 3.2.1." and "The authorization server MUST: o require client
  authentication for confidential clients or for any client that was issued client credentials (or with other
  authentication requirements)".
- RFC 6749, Section 2.3.1: "Clients in possession of a client password MAY use the HTTP Basic authentication scheme
  [...]. Alternatively, the authorization server MAY support including the client credentials in the request-body
  using the following parameters: client_id [...] client_secret".
- Optional part: RFC 6749, Section 1.5: "Issuing a refresh token is optional at the discretion of the authorization
  server."

## Setup (2026-12-13)
`app/server.mjs`: better-auth with `oidcProvider`, in-memory adapter, one confidential client (`type: "web"`,
`skipConsent`), secrets from the environment. `better-auth` 1.6.10 and 1.6.11 from npm, installed inside
`node:24-bookworm` containers (`msc-rs-backlog-ba-aff` on 127.0.0.1:11312, `msc-rs-backlog-ba-fix` on 11313).
`run_one.py`: Logger listeners 11360 (User-Agent) and 11361 (Client); a new user per run; login with PKCE and
`scope=openid offline_access`; then
- conforming: `grant_type=refresh_token` with `client_id` and `client_secret`;
- attack (the advisory's request): `grant_type=refresh_token` with the refresh token and `client_id`, no `client_secret`.
`model.json` = the shipped model with the redirect URI in C1/I1.

## Verdicts (raw `runs/*/checker-report.json`, `verdicts.txt`)

| cell | token endpoint | codes | I16 |
|---|---|---|---|
| affected 1.6.10, conforming (5) | 200 | none 5/5 | pass |
| affected 1.6.10, attack (5) | 200, tokens issued | `constraint:I16` 5/5 | fail |
| fixed 1.6.11, conforming (5) | 200 | none 5/5 | pass |
| fixed 1.6.11, attack (5) | 401 `invalid_client` | `unexpected:Error` 5/5 | pass |

**Detected by I16**: violated in 5/5 attack runs on the affected release, in 0/5 on the fixed one; the 10 conforming
runs violate nothing.

## Notes
- The captures hold no secret: codes, tokens, the client secret and the code inside `Location` are HMAC tags
  (the run asserts it).
- The attack request is sent through the Client listener (it is a request to the token endpoint with the public
  `client_id`).
