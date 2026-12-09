# Microsoft.Owin.Security.OpenIdConnect 4.2.3 (selection 38)

Prepared without running anything (2026-12-09). Port 4138, client id `msc-m-microsoft-owin-security-openidconnect`.

## Proposed exclusion: E1 (does not start from the published artifact in the study environment)

- The package ships only `lib/net45` (NuGet catalog entry of 4.2.3: dependency group `.NETFramework4.5`, files
  `lib/net45/Microsoft.Owin.Security.OpenIdConnect.dll`); its dependencies `Microsoft.Owin`/`Microsoft.Owin.Security`
  4.2.3 are .NET Framework too.
- Katana is "a flexible set of components for building and hosting OWIN-based web applications on .NET Framework"
  (https://github.com/aspnet/AspNetKatana/blob/v4.2.3/README.md, line 2); the sandbox sample targets `v4.5` (https://github.com/aspnet/AspNetKatana/blob/v4.2.3/samples/Katana.Sandbox.WebServer/Katana.Sandbox.WebServer.csproj, L16).
- The default data protection used to protect `state` and the cookies is Windows DPAPI
  (`DpapiDataProtectionProvider`, https://github.com/aspnet/AspNetKatana/blob/v4.2.3/src/Microsoft.Owin.Security/DataProtection/AppBuilderExtensions.cs#L69).
- The pinned image `mcr.microsoft.com/dotnet/sdk@sha256:6a14ece77c00a311b43289dd63ba7ae5aec70242374648fb9c32e629a1434f7d`
  (tag 11.0.101) is Linux with the .NET (Core) runtime only: a `net45`/`net48` application can be compiled there
  against reference assemblies but cannot run. Running it needs Windows with .NET Framework (Windows containers) or
  Mono, neither of which is the published, supported runtime available on the Linux host of the study. No workaround
  invented.

`client.json` has `cmd: null`. `app/` holds the routing code that would be used on .NET Framework (for reference
only), after https://github.com/aspnet/AspNetKatana/blob/v4.2.3/samples/Katana.Sandbox.WebServer/Startup.cs L137-154: `Authority`, `ClientId`, `ClientSecret`,
`RedirectUri` `http://localhost:4138/signin-oidc`, `ResponseType = Code`, `ResponseMode = Query`,
`RedeemCode = true` (both set in the sample; defaults are `code id_token` + `form_post` + no code redemption,
https://github.com/aspnet/AspNetKatana/blob/v4.2.3/src/Microsoft.Owin.Security.OpenIdConnect/OpenIdConnectAuthenticationOptions.cs#L66-L74), scopes
`openid email profile`, `RequireHttpsMetadata = false` (plain HTTP). Documentation:
https://learn.microsoft.com/aspnet/aspnet/overview/owin-and-katana/ and https://github.com/aspnet/AspNetKatana/wiki .

## Artifacts

| What | Pin |
|---|---|
| Library | NuGet `Microsoft.Owin.Security.OpenIdConnect` 4.2.3, nupkg SHA512 (base64) `JIkhuvMviwhiR7Ig7qCUauo0+4cnduAT1aZ3JpVZT9IG5S0ZQ3P0rWUfoN3JFX+vtiGM5khdFAfbOmZbZ9bD/A==` (= NuGet catalog `packageHash`); tag `v4.2.3` of aspnet/AspNetKatana (commit `ceea1fc0670221495b470f0b1ffcdd7526113a22`) |

## Paths (if it were run)

`start` `/login`; `cb` `/signin-oidc`; `ready` `/`; `protected_page` `/me` (200 + `msc-logged-in` when logged in).

## Endpoint List (filled after the trial login)
