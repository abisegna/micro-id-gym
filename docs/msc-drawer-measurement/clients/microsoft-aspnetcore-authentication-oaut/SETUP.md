# Microsoft.AspNetCore.Authentication.OAuth 2.3.14 (selection 24)

Prepared without running anything (2026-12-09). Port 4124, container port 4124, client id
`msc-m-microsoft-aspnetcore-authentication-oaut`. Status: **doubtful** (see "Runtime").

## Artifacts

| What | Pin |
|---|---|
| Library | NuGet `Microsoft.AspNetCore.Authentication.OAuth` 2.3.14, nupkg SHA512 (base64) `gNNp4TQbe/PrFM7BILFg5HJduedvoBLVYAPrXnfIA8ueQWgSUe7RSvnOuT17AeZY5uqw0xDIzUCyBVOAmzo6Pg==` (= NuGet catalog `packageHash`); target `netstandard2.0` only; source commit `094d253c4d4a94ef6bc60869a45f0cccccde8cf3` (nuspec; branch `internal/release/2.3`, the commit is public on dotnet/aspnetcore; 2.3.x releases have no git tag) |
| Host packages | `Microsoft.AspNetCore` 2.3.14 (Kestrel/hosting of the 2.3 line), `Microsoft.AspNetCore.Authentication.Cookies` 2.3.14; exact versions `[2.3.14]`, transitive packages fixed by `packages.lock.json` |
| Runtime image | `mcr.microsoft.com/dotnet/sdk:11.0.101` (= `11.0`), index digest `sha256:6a14ece77c00a311b43289dd63ba7ae5aec70242374648fb9c32e629a1434f7d` (anonymous HEAD on mcr.microsoft.com, 2026-12-09) |

`cmd`: as for selection 10 (restore with NuGet signature verification, SHA512 check of the pinned nupkg, lock file
written to `app/` on the trial run and `--locked-mode` afterwards, `dotnet run`).

## Runtime (why doubtful)

The 2.3.x packages are the ASP.NET Core 2.3 line. The ASP.NET support policy
(https://dotnet.microsoft.com/platform/support/policy/aspnet, read 2026-12-09) says they "are currently supported
only on the .NET Framework and are already unsupported on the .NET Core runtime"; .NET Framework does not run in the
Linux SDK image.
On .NET 11 a project using the Web SDK references the shared framework `Microsoft.AspNetCore.App` 11.0.1, which
already contains `Microsoft.AspNetCore.Authentication.OAuth` 11.0.1; that assembly would be loaded instead of 2.3.14
and the measurement would test the wrong version. So `app/` is a plain `Microsoft.NET.Sdk` console project on
`net11.0` that hosts Kestrel 2.3.14 from packages (netstandard2.0), so the 2.3.14 handler is the one loaded. Whether
the netstandard2.0 Kestrel 2.3 host starts on .NET 11 is to be seen at the trial login; if it does not, this is **E1**
(the only supported host, .NET Framework, does not run in the Linux image).

## Settings (all in `app/Program.cs`)

Documentation: https://learn.microsoft.com/dotnet/api/microsoft.aspnetcore.authentication.oauth.oauthoptions?view=aspnetcore-2.3 ,
https://learn.microsoft.com/aspnet/core/security/authentication/social/additional-claims?view=aspnetcore-2.2 (ClaimActions,
`OnCreatingTicket` calling the user-information endpoint, the documented pattern for the generic `AddOAuth` handler).

| Setting | Value | Why |
|---|---|---|
| `ClientId` / `ClientSecret` | env `CLIENT_ID` / `CLIENT_SECRET` (`${SECRET}`) | registration |
| `AuthorizationEndpoint`, `TokenEndpoint`, `UserInformationEndpoint` | `http://localhost:8080/realms/msc-study/protocol/openid-connect/{auth,token,userinfo}` | generic OAuth handler has no discovery |
| `CallbackPath` | `/signin-oauth` | required, no default (OAuthOptions.cs L51-53) |
| `Scope` | `openid email profile` | scopes of the study |
| `ClaimActions` + `OnCreatingTicket` | map `sub`, `email` from userinfo | documented pattern; only builds the local identity |
| `ASPNETCORE_URLS` | `http://0.0.0.0:4124` | read by `WebHost.CreateDefaultBuilder` |

No HTTPS-only change needed: in 2.3 the correlation cookie is `SecurePolicy = SameAsRequest`
(https://github.com/dotnet/aspnetcore/blob/094d253c4d4a94ef6bc60869a45f0cccccde8cf3/src/Security/Authentication/Core/src/RemoteAuthenticationOptions.cs#L31).

## Paths

- `start` `/login`: app route calling `ChallengeAsync("msc")` -> 302 to `.../auth`.
- `cb` `/signin-oauth`: served by the handler; register `http://localhost:4124/signin-oauth`.
- `ready` `/`: link page, 200.
- `protected_page` `/me`: 200 with `msc-logged-in` only with the cookie session; 401 otherwise.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/login`, callback `/signin-oauth` on localhost:4124). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4124 | `/login` | GET |
| Client | localhost:4124 | `/signin-oauth` | GET |

Labels of the Client endpoints:

- `Callback`:  `/signin-oauth`
- `LoginInit`:  `/login`
- `AuthRedirect`:  `/login` with response_type, client_id, redirect_uri
