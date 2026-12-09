// Routing code around OpenIddict.Client.AspNetCore 7.10.1, after
// sandbox/OpenIddict.Sandbox.AspNetCore.Client (Startup.cs, Controllers/AuthenticationController.cs)
// at tag 7.10.1 of openiddict/openiddict-core. OpenIddict creates and checks state (a state token
// bound to a correlation cookie), nonce and PKCE.
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using OpenIddict.Client;
using OpenIddict.Client.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

var builder = WebApplication.CreateBuilder(args);

// Token storage (default: state tokens are stored as reference tokens), as in the sandbox.
builder.Services.AddDbContext<AppDbContext>(options =>
{
    options.UseSqlite($"Filename={Path.Combine(Path.GetTempPath(), "openiddict-client.sqlite3")}");
    options.UseOpenIddict();
});

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie();

builder.Services.AddOpenIddict()
    .AddCore(options => options.UseEntityFrameworkCore().UseDbContext<AppDbContext>())
    .AddClient(options =>
    {
        options.AllowAuthorizationCodeFlow();
        options.AddDevelopmentEncryptionCertificate()
               .AddDevelopmentSigningCertificate();
        options.UseAspNetCore()
               .EnableRedirectionEndpointPassthrough()
               .DisableTransportSecurityRequirement(); // plain-HTTP localhost only
        options.UseSystemNetHttp();
        options.AddRegistration(new OpenIddictClientRegistration
        {
            Issuer = new Uri("http://localhost:8080/realms/msc-study", UriKind.Absolute),
            ProviderName = "msc",
            ClientId = builder.Configuration["CLIENT_ID"],
            ClientSecret = builder.Configuration["CLIENT_SECRET"],
            Scopes = { Scopes.Email, Scopes.Profile },
            RedirectUri = new Uri("callback/login/msc", UriKind.Relative)
        });
    });

// Plain-HTTP localhost only: the state correlation cookie is Secure by default.
builder.Services.Configure<OpenIddictClientAspNetCoreOptions>(options =>
    options.CookieBuilder.SecurePolicy = CookieSecurePolicy.SameAsRequest);

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    scope.ServiceProvider.GetRequiredService<AppDbContext>().Database.EnsureCreated();
}

app.UseAuthentication();

app.MapGet("/", () => Results.Content("<a href=\"/login\">Log in</a>", "text/html"));

// Login route: OpenIddict builds the authorization request.
app.MapGet("/login", () => Results.Challenge(
    new AuthenticationProperties(new Dictionary<string, string?>
    {
        [OpenIddictClientAspNetCoreConstants.Properties.ProviderName] = "msc"
    })
    { RedirectUri = "/me" },
    [OpenIddictClientAspNetCoreDefaults.AuthenticationScheme]));

// Callback route (redirection endpoint pass-through), as LogInCallback in the sandbox.
app.MapMethods("/callback/login/msc", ["GET", "POST"], async (HttpContext context) =>
{
    var result = await context.AuthenticateAsync(OpenIddictClientAspNetCoreDefaults.AuthenticationScheme);
    if (result is not { Succeeded: true, Principal.Identity.IsAuthenticated: true })
    {
        throw new InvalidOperationException("The external authorization data cannot be used for authentication.");
    }

    var identity = new ClaimsIdentity(authenticationType: "ExternalLogin", nameType: ClaimTypes.Name, roleType: ClaimTypes.Role);
    identity.SetClaim(ClaimTypes.Email, result.Principal.GetClaim(ClaimTypes.Email))
            .SetClaim(ClaimTypes.Name, result.Principal.GetClaim(ClaimTypes.Name))
            .SetClaim(ClaimTypes.NameIdentifier, result.Principal.GetClaim(ClaimTypes.NameIdentifier));

    var properties = new AuthenticationProperties(result.Properties!.Items)
    {
        RedirectUri = result.Properties.RedirectUri ?? "/",
        IsPersistent = false
    };

    await context.SignInAsync(new ClaimsPrincipal(identity), properties);
    return Results.Redirect(properties.RedirectUri ?? "/");
});

// Page after login.
app.MapGet("/me", (HttpContext context) =>
    context.User.Identity?.IsAuthenticated == true
        ? Results.Text("msc-logged-in " + context.User.FindFirst(ClaimTypes.Email)?.Value)
        : Results.Text("not logged in", statusCode: 401));

app.Run();

public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options);
