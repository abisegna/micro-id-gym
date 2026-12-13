using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Steeltoe.Security.Authentication.JwtBearer;

var builder = WebApplication.CreateBuilder(args);
string idpA = Environment.GetEnvironmentVariable("IDP_A") ?? "http://localhost:12560";
string idpB = Environment.GetEnvironmentVariable("IDP_B") ?? "http://localhost:12561";

void Cfg(JwtBearerOptions o, string authority, string aud)
{
    o.Authority = authority;
    o.Audience = aud;
    o.RequireHttpsMetadata = false;
    o.Backchannel = new System.Net.Http.HttpClient();
    // StaticConfigurationManager so the handler does not try OIDC discovery; keys come from Steeltoe TokenKeyResolver.
    o.Configuration = new OpenIdConnectConfiguration { Issuer = authority + "/oauth/token" };
    o.TokenValidationParameters.ValidateAudience = true;
    o.TokenValidationParameters.ValidateLifetime = true;
    o.TokenValidationParameters.ValidateIssuer = true;
}

builder.Services.AddAuthentication()
    .AddJwtBearer("A", o => Cfg(o, idpA, "api-a"))
    .AddJwtBearer("B", o => Cfg(o, idpB, "api-b"))
    .ConfigureJwtBearerForCloudFoundry();

builder.Services.AddAuthorization(opt =>
{
    opt.AddPolicy("A", p => { p.AddAuthenticationSchemes("A"); p.RequireAuthenticatedUser(); });
    opt.AddPolicy("B", p => { p.AddAuthenticationSchemes("B"); p.RequireAuthenticatedUser(); });
});

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapGet("/a", (HttpContext c) => Results.Ok(new { ok = true, scheme = "A", sub = c.User.Identity?.Name })).RequireAuthorization("A");
app.MapGet("/b", (HttpContext c) => Results.Ok(new { ok = true, scheme = "B", sub = c.User.Identity?.Name })).RequireAuthorization("B");
app.MapGet("/health", () => "ok");
app.Run("http://0.0.0.0:12562");
