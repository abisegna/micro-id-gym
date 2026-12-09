# Microsoft.AspNetCore.Authentication.OpenIdConnect 11.0.1 (selection 10)

Prepared without running anything (2026-12-09). Port 4110, container port 4110, client id
`msc-m-microsoft-aspnetcore-authentication-open`.

## Artifacts

| What | Pin |
|---|---|
| Library | NuGet `Microsoft.AspNetCore.Authentication.OpenIdConnect` 11.0.1, nupkg SHA512 (base64) `w5MPhk4ZNNDmJoVvQluVSZomfVdzhcBPeNAw03p7YiDjJ7zXP/0cyYDFvRA5zmZf2ve9mBTm+4gbirRb3z3DkA==` (= NuGet catalog `packageHash`); source commit `d203efbcc95e6e682202de9bfe890a1bfd20a3f9` of dotnet/dotnet (nuspec), tag `v11.0.1` of dotnet/aspnetcore |
| Runtime image | `mcr.microsoft.com/dotnet/sdk:11.0.101` (= `11.0`; SDK 11.0.101, ASP.NET Core runtime 11.0.1, per https://builds.dotnet.microsoft.com/dotnet/release-metadata/11.0/releases.json), index digest `sha256:6a14ece77c00a311b43289dd63ba7ae5aec70242374648fb9c32e629a1434f7d` (anonymous HEAD on mcr.microsoft.com, 2026-12-09) |

`cmd` copies `app/` to `/tmp/w`, runs `dotnet restore` (NuGet verifies the nuget.org repository signature of every
package by default on Linux since .NET 8: https://learn.microsoft.com/dotnet/core/tools/nuget-signed-package-verification),
checks the SHA512 of the pinned nupkg against the value above (file `<id>.<ver>.nupkg.sha512` written by NuGet in the
global packages folder), then `dotnet run`. `RestorePackagesWithLockFile` writes `packages.lock.json` (content hash of
every transitive package, https://learn.microsoft.com/nuget/consume-packages/package-references-in-project-files#locking-dependencies);
the first (trial) run copies it to `app/`, later runs restore with `--locked-mode`. Commit it after the trial login.

## Settings (all in `app/Program.cs`)

Documentation: https://learn.microsoft.com/aspnet/core/security/authentication/configure-oidc-web-authentication and
https://learn.microsoft.com/dotnet/api/microsoft.aspnetcore.authentication.openidconnect.openidconnectoptions

| Setting | Value | Why |
|---|---|---|
| `Authority` | `http://localhost:8080/realms/msc-study` | IdP (discovery at `/.well-known/openid-configuration`) |
| `ClientId` / `ClientSecret` | env `CLIENT_ID` / `CLIENT_SECRET` (`${SECRET}`) | registration |
| `ResponseType` | `code` | default is `id_token` (OpenIdConnectOptions.cs L227); the docs page sets `code` for the confidential Authorization Code Flow |
| `Scope` | add `email` (default already `openid profile`, L53-54) | scopes `openid email profile` |
| `RequireHttpsMetadata` | `false` | default `true` (L156) rejects the plain-HTTP authority |
| `CorrelationCookie.SecurePolicy`, `NonceCookie.SecurePolicy` | `SameAsRequest` | default `Always` (RemoteAuthenticationOptions.cs L29, OpenIdConnectOptions.cs L83): Secure cookies are not returned over plain-HTTP localhost |
| `ASPNETCORE_URLS` | `http://0.0.0.0:4110` | listen address (https://learn.microsoft.com/aspnet/core/fundamentals/servers/kestrel/endpoints) |

Defaults kept that shape the trace (cite: https://github.com/dotnet/aspnetcore/blob/v11.0.1/src/Security/Authentication/OpenIdConnect/src/OpenIdConnectOptions.cs):
`CallbackPath` `/signin-oidc` (L44); `ResponseMode` `form_post` (L222), so the callback is a POST sent by Keycloak's
auto-submit page; `UsePkce` `true` (L339); `PushedAuthorizationBehavior` `UseIfAvailable` (L419): Keycloak advertises
a PAR endpoint, so the handler POSTs the authorization parameters (including `state`, `nonce`, `code_challenge` and
the client secret) to it and the browser is sent to `/auth?client_id=...&request_uri=...` only.

## Paths

- `start` `/login`: app route returning `Results.Challenge` for the OIDC scheme -> 302 to the IdP (after the PAR POST).
- `cb` `/signin-oidc`: served by the handler (default CallbackPath); register `http://localhost:4110/signin-oidc`.
- `ready` `/`: static link page, 200.
- `protected_page` `/me`: 200 with `msc-logged-in` only when the cookie session exists; 401 otherwise (app code).

Possible issue for the driver: `form_post` needs the driver to submit Keycloak's form (no JavaScript). If it cannot,
the documented option `ResponseMode = "query"` would be the only change; not applied now (default kept).

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/login`, callback `/signin-oidc` on localhost:4110). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4110 | `/login` | GET |
| Client | localhost:4110 | `/signin-oidc` | GET |

Labels of the Client endpoints:

- `Callback`:  `/signin-oidc`
- `LoginInit`:  `/login`
- `AuthRedirect`:  `/login` with response_type, client_id, redirect_uri
