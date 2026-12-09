// Routing code around Microsoft.AspNetCore.Authentication.OpenIdConnect 11.0.1, after
// https://learn.microsoft.com/aspnet/core/security/authentication/configure-oidc-web-authentication
// The handler creates and checks state (with its correlation cookie), nonce and PKCE.
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddAuthentication(options =>
{
    options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = OpenIdConnectDefaults.AuthenticationScheme;
})
.AddCookie()
.AddOpenIdConnect(options =>
{
    // Connection to the IdP.
    options.Authority = "http://localhost:8080/realms/msc-study";
    options.ClientId = builder.Configuration["CLIENT_ID"];
    options.ClientSecret = builder.Configuration["CLIENT_SECRET"];
    options.ResponseType = OpenIdConnectResponseType.Code;
    options.Scope.Add("email"); // "openid" and "profile" are in the default scope set
    // Plain-HTTP localhost only.
    options.RequireHttpsMetadata = false;
    options.CorrelationCookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
    options.NonceCookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
});

var app = builder.Build();
app.UseAuthentication();

app.MapGet("/", () => Results.Content("<a href=\"/login\">Log in</a>", "text/html"));

// Login route: the handler builds the authorization request.
app.MapGet("/login", () => Results.Challenge(
    new AuthenticationProperties { RedirectUri = "/me" },
    [OpenIdConnectDefaults.AuthenticationScheme]));

// The callback route (/signin-oidc) is served by the handler itself.

// Page after login.
app.MapGet("/me", (HttpContext context) =>
    context.User.Identity?.IsAuthenticated == true
        ? Results.Text("msc-logged-in " + context.User.FindFirst(ClaimTypes.Email)?.Value)
        : Results.Text("not logged in", statusCode: 401));

app.Run();
