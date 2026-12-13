using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication;
using Sustainsys.Saml2;
using Sustainsys.Saml2.AspNetCore2;
using Sustainsys.Saml2.Metadata;
using Sustainsys.Saml2.WebSso;

var b = WebApplication.CreateBuilder(args);
int port = 12580;
string baseUrl = $"http://localhost:{port}";
string spEntity = baseUrl + "/Saml2";

void AddIdp(Saml2Options opt, string entity, string sso, string certpath)
{
    if (string.IsNullOrEmpty(entity)) return;
    var idp = new IdentityProvider(new EntityId(entity), opt.SPOptions)
    {
        SingleSignOnServiceUrl = new Uri(sso),
        Binding = Saml2BindingType.HttpRedirect,
        AllowUnsolicitedAuthnResponse = false,
    };
    idp.SigningKeys.AddConfiguredKey(new X509Certificate2(certpath));
    opt.IdentityProviders.Add(idp);
}

b.Services.AddAuthentication(o =>
{
    o.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    o.DefaultChallengeScheme = Saml2Defaults.Scheme;
})
.AddCookie()
.AddSaml2(opt =>
{
    opt.SPOptions.EntityId = new EntityId(spEntity);
    opt.SPOptions.ReturnUrl = new Uri(baseUrl + "/loggedin");
    AddIdp(opt, Environment.GetEnvironmentVariable("IDP1_ENTITY"), Environment.GetEnvironmentVariable("IDP1_SSO"), Environment.GetEnvironmentVariable("IDP1_CERT"));
    AddIdp(opt, Environment.GetEnvironmentVariable("IDP2_ENTITY"), Environment.GetEnvironmentVariable("IDP2_SSO"), Environment.GetEnvironmentVariable("IDP2_CERT"));
});

var app = b.Build();
app.UseAuthentication();
app.Use(async (ctx, next) =>
{
    if (ctx.Request.Path == "/loggedin")
    {
        if (ctx.User?.Identity?.IsAuthenticated == true)
        {
            var name = ctx.User.Identity.Name ?? string.Join(",", ctx.User.Claims.Select(c => c.Value));
            await ctx.Response.WriteAsync("LOGGEDIN user=" + name);
        }
        else { await ctx.ChallengeAsync(Saml2Defaults.Scheme); }
        return;
    }
    await next();
});
app.MapGet("/health", () => "ok");
app.Run("http://0.0.0.0:12580");
