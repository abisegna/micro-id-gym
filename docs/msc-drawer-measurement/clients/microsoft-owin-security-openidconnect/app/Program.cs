// Reference only (see ../SETUP.md, proposed exclusion E1). Routing code around
// Microsoft.Owin.Security.OpenIdConnect 4.2.3, after samples/Katana.Sandbox.WebServer/Startup.cs
// at tag v4.2.3 of aspnet/AspNetKatana (lines 123-154), self-hosted with HttpListener.
using System;
using System.Security.Claims;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.Owin;
using Microsoft.Owin.Hosting;
using Microsoft.Owin.Security;
using Microsoft.Owin.Security.Cookies;
using Microsoft.Owin.Security.OpenIdConnect;
using Owin;

public class Startup
{
    public void Configuration(IAppBuilder app)
    {
        app.SetDefaultSignInAsAuthenticationType(CookieAuthenticationDefaults.AuthenticationType);
        app.UseCookieAuthentication(new CookieAuthenticationOptions());

        app.UseOpenIdConnectAuthentication(new OpenIdConnectAuthenticationOptions
        {
            Authority = "http://localhost:8080/realms/msc-study",
            ClientId = Environment.GetEnvironmentVariable("CLIENT_ID"),
            ClientSecret = Environment.GetEnvironmentVariable("CLIENT_SECRET"),
            RedirectUri = "http://localhost:4138/signin-oidc",
            ResponseType = OpenIdConnectResponseType.Code,
            ResponseMode = OpenIdConnectResponseMode.Query,
            RedeemCode = true,
            Scope = "openid email profile",
            RequireHttpsMetadata = false, // plain-HTTP localhost only
        });

        app.Run(async context =>
        {
            // Login route: the middleware builds the authorization request.
            if (context.Request.Path == new PathString("/login"))
            {
                context.Authentication.Challenge(new AuthenticationProperties { RedirectUri = "/me" },
                    OpenIdConnectAuthenticationDefaults.AuthenticationType);
                context.Response.StatusCode = 401; // turned into a 302 by the middleware
                return;
            }
            // The callback route (/signin-oidc) is served by the middleware itself.
            // Page after login.
            if (context.Request.Path == new PathString("/me"))
            {
                if (context.Authentication.User?.Identity?.IsAuthenticated == true)
                {
                    await context.Response.WriteAsync("msc-logged-in " + context.Authentication.User.FindFirst(ClaimTypes.Email)?.Value);
                }
                else
                {
                    context.Response.StatusCode = 401;
                    await context.Response.WriteAsync("not logged in");
                }
                return;
            }
            context.Response.ContentType = "text/html";
            await context.Response.WriteAsync("<a href=\"/login\">Log in</a>");
        });
    }
}

public static class Program
{
    public static void Main()
    {
        using (WebApp.Start<Startup>("http://+:4138/"))
        {
            System.Threading.Thread.Sleep(System.Threading.Timeout.Infinite);
        }
    }
}
