# Kavita v0.9.1.4 (selection 25) — proposed exclusion

**Proposal: EXCLUDE? E1** (does not start OIDC from the published artifact with the settings of criterion 4).

## Image

- `docker.io/jvmilazz0/kavita@sha256:31181a32f0dda73cae68721867028a7253d57881b58bea5754cd9e578e75421a` (tag `0.9.1`, = v0.9.1.4).
  Image config: `ENTRYPOINT ["/bin/bash"]`, `CMD ["/entrypoint.sh"]`, workdir `/kavita`, port 5000. SQLite in
  `/kavita/config`. No extra service.
- Source read at the tag: https://github.com/Kareadita/Kavita/tree/v0.9.1.4 (commit 879b8b73eb41d66f88dde8eb874cc99a3397eb11).

## Why it does not fit

1. **Plain-HTTP IdP refused outside Development.** OIDC is configured in `config/appsettings.json`
   (`OpenIdConnectSettings.Authority/ClientId/Secret`, https://github.com/Kareadita/Kavita/blob/v0.9.1.4/Kavita.Common/Configuration.cs#L396-L406;
   also editable in the admin UI). At start-up, when the environment is not `Development` and the authority does not
   start with `https`, Kavita logs "OpenIdConnect authority is not using https" and does not register OIDC
   (https://github.com/Kareadita/Kavita/blob/v0.9.1.4/Kavita.Server/Extensions/IdentityServiceExtensions.cs#L165-L176).
   The study IdP is `http://localhost:8080`. The only switch is `ASPNETCORE_ENVIRONMENT=Development`, which is not an
   OIDC setting: it makes Kavita read `config/appsettings.Development.json` instead of `appsettings.json`
   (Configuration.cs#L78-L89), enables Swagger and the Hangfire dashboard and the developer CORS policy
   (Kavita.Server/Startup.cs#L258-L305), skips the base-URL rewrite of `index.html` (Startup.cs#L280-L292) and points
   Kavita+ to `http://localhost:5020` (Configuration.cs#L25-L36).
2. **Secure-only cookies.** Kavita uses the ASP.NET Core 10 OpenID Connect handler (package 10.0.11,
   Kavita.Services/Kavita.Services.csproj#L35) without changing its cookie options. Its correlation cookie and nonce
   cookie default to `SecurePolicy = Always`, `SameSite = None`
   (https://github.com/dotnet/aspnetcore/blob/v10.0.11/src/Security/Authentication/Core/src/RemoteAuthenticationOptions.cs#L24-L31,
   https://github.com/dotnet/aspnetcore/blob/v10.0.11/src/Security/Authentication/OpenIdConnect/src/OpenIdConnectOptions.cs#L78-L85).
   A requests-based driver does not return Secure cookies over `http://`, so the callback fails with
   "Correlation failed" (OpenIdConnectHandler.cs#L723-L726) before any token request, also in the conforming run.
3. **No account for OIDC users by default.** `ProvisionAccounts` defaults to false
   (Kavita.Models/DTOs/Settings/OidcConfigDto.cs#L31; Kavita.Services/OidcService.cs#L270): a trial login also needs
   the first admin registered (`POST /api/account/register`) and the OIDC options changed in the admin UI.

## Best-effort configuration (only if the exclusion is not accepted)

`client.json` holds the Development variant: the container command writes
`/kavita/config/appsettings.Development.json` with `Authority = http://localhost:8080/realms/msc-study`,
`ClientId = msc-m-kavita`, `Secret = ${SECRET}` and a `TokenKey` of 96 hex characters (`${HEX}` × 3), then runs the
image's `/entrypoint.sh`. Keys taken from Configuration.cs above (the Kavita wiki page on OpenID Connect was not read
for this version).

## Paths and how they were found

- start: `/oidc/login` — `OidcController` `[Route("[controller]")]` + `[HttpGet("login")]`, returns `Challenge` = 302
  to the IdP (https://github.com/Kareadita/Kavita/blob/v0.9.1.4/Kavita.Server/Controllers/OidcController.cs#L16-L33).
- cb: `/signin-oidc` (IdentityServiceExtensions.cs#L40, L237).
- ready: `/api/health` (Kavita.Server/Controllers/HealthController.cs, used by the Docker health check).
- protected_page: not determined (the UI is an SPA using JWTs from `/api/account`; not worked out because of the
  proposed exclusion).

## Endpoint List (filled after the trial login)
