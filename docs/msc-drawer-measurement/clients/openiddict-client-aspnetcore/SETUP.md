# OpenIddict.Client.AspNetCore 7.10.1 (selection 52)

Prepared without running anything (2026-12-09). Port 4152, container port 4152, client id
`msc-m-openiddict-client-aspnetcore`.

## Artifacts

| What | Pin |
|---|---|
| Library | NuGet `OpenIddict.Client.AspNetCore` 7.10.1, nupkg SHA512 (base64) `Vw/jMbDeuu0jMXQTjAKMQ3fJSiqaSr8B1JVynjXZEz/aKJDmxpdIzhkloCpJC3yB6ih7BcANq6hXWlYleL5CqA==` (= NuGet catalog `packageHash`); tag `7.10.1` of openiddict/openiddict-core = commit `101aeb482264eed64c1b4b34bf8be11a50ff826b` (same commit as the nuspec) |
| Companion packages (same release / required by default) | `OpenIddict.Client.SystemNetHttp` 7.10.1 (HTTP back-channel), `OpenIddict.EntityFrameworkCore` 7.10.1 + `Microsoft.EntityFrameworkCore.Sqlite` 11.0.1 (token storage, see below); exact versions, transitive packages fixed by `packages.lock.json` |
| Runtime image | `mcr.microsoft.com/dotnet/sdk:11.0.101` (= `11.0`, ASP.NET Core runtime 11.0.1), index digest `sha256:6a14ece77c00a311b43289dd63ba7ae5aec70242374648fb9c32e629a1434f7d` (anonymous HEAD on mcr.microsoft.com, 2026-12-09) |

`cmd`: as for selection 10 (restore with NuGet signature verification, SHA512 check of the pinned
`OpenIddict.Client.AspNetCore` nupkg, lock file written to `app/` on the trial run and `--locked-mode` afterwards,
`dotnet run`).

## Settings (all in `app/Program.cs`)

`app/` follows the official sample https://github.com/openiddict/openiddict-core/blob/7.10.1/sandbox/OpenIddict.Sandbox.AspNetCore.Client/Startup.cs (L24-33 DbContext,
L59-115 client) and .../Controllers/AuthenticationController.cs (`LogIn`, `LogInCallback`), reduced to one provider.
Documentation: https://documentation.openiddict.com/integrations/aspnet-core ,
https://documentation.openiddict.com/configuration/token-storage , https://documentation.openiddict.com/integrations/web-providers .

| Setting | Value | Why |
|---|---|---|
| `AddRegistration`: `Issuer` | `http://localhost:8080/realms/msc-study` (no trailing slash: compared with the discovery `issuer` by `Uri` equality, https://github.com/openiddict/openiddict-core/blob/7.10.1/src/OpenIddict.Client/OpenIddictClientHandlers.Discovery.cs L196-252; discovery URI derived from it, https://github.com/openiddict/openiddict-core/blob/7.10.1/src/OpenIddict.Client/OpenIddictClientConfiguration.cs L118-120) | IdP |
| `ClientId` / `ClientSecret` | env `CLIENT_ID` / `CLIENT_SECRET` (`${SECRET}`) | registration |
| `Scopes` | `email profile` (+ `openid`, always added) | scopes of the study |
| `RedirectUri` | `callback/login/msc` (relative, as in the sandbox) | callback |
| `ProviderName` | `msc` | selects the registration in the challenge |
| `AllowAuthorizationCodeFlow()` | | flow (sandbox) |
| `AddDevelopmentEncryptionCertificate()` / `AddDevelopmentSigningCertificate()` | | protect state tokens (sandbox) |
| `UseAspNetCore().EnableRedirectionEndpointPassthrough()` | | callback handled by the app route (sandbox) |
| `UseAspNetCore().DisableTransportSecurityRequirement()` | | default rejects plain-HTTP requests at the client endpoints (https://github.com/openiddict/openiddict-core/blob/7.10.1/src/OpenIddict.Client.AspNetCore/OpenIddictClientAspNetCoreOptions.cs L31-36) |
| `OpenIddictClientAspNetCoreOptions.CookieBuilder.SecurePolicy` | `SameAsRequest` | default `Always` (same file, L77-84): the state correlation cookie would not be returned over plain HTTP |
| `UseSystemNetHttp()` | | back-channel (sandbox) |
| `AddCore().UseEntityFrameworkCore()` + SQLite file in `/tmp`, `EnsureCreated()` at start | | token storage is on by default (`DisableTokenStorage` "generally NOT recommended", https://github.com/openiddict/openiddict-core/blob/7.10.1/src/OpenIddict.Client/OpenIddictClientBuilder.cs L895-901); with it the `state` is a reference token stored in the DB; the sandbox uses EF Core + SQLite in the temp folder |
| `ASPNETCORE_URLS` | `http://0.0.0.0:4152` | listen address |

Defaults that shape the trace: PAR is used whenever the IdP advertises a PAR endpoint
(https://github.com/openiddict/openiddict-core/blob/7.10.1/src/OpenIddict.Client/OpenIddictClientHandlers.cs L6259-6296); Keycloak does, so `state`, `nonce`,
`code_challenge` and the client secret go in the back-channel PAR POST and the browser carries only
`client_id` + `request_uri`. `response_mode=query` for `response_type=code`.

## Paths

- `start` `/login`: app route returning `Results.Challenge` for the OpenIddict client scheme with
  `ProviderName = msc` -> 302 to the IdP. The sandbox starts the login with an antiforgery-protected POST form;
  a GET route is used here for the requests-based driver.
- `cb` `/callback/login/msc`: app route (pass-through) calling `AuthenticateAsync` on the OpenIddict scheme (state,
  correlation cookie, code exchange, ID Token checks are done by OpenIddict), then cookie sign-in and redirect to
  `/me`; register `http://localhost:4152/callback/login/msc`.
- `ready` `/`: link page, 200.
- `protected_page` `/me`: 200 with `msc-logged-in` only with the cookie session; 401 otherwise.

Possible start-up risks to check at the trial login: development certificates are created in the CurrentUser/My
X.509 store of the container (supported on Linux); issuer over plain HTTP (the System.Net.Http integration accepts
`http` URIs, https://github.com/openiddict/openiddict-core/blob/7.10.1/src/OpenIddict.Client.SystemNetHttp/OpenIddictClientSystemNetHttpHandlerFilters.cs L25-26).

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/login`, callback `/callback/login/msc` on localhost:4152). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4152 | `/login` | GET |
| Client | localhost:4152 | `/callback/login/msc` | GET |

Labels of the Client endpoints:

- `Callback`:  `/callback/login/msc`
- `LoginInit`:  `/login`
- `AuthRedirect`:  `/login` with response_type, client_id, redirect_uri
