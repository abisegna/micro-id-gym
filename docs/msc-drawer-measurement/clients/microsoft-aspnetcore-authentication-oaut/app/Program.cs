// Routing code around Microsoft.AspNetCore.Authentication.OAuth 2.3.14 (generic OAuth 2.0 handler),
// after the AddOAuth pattern of the ASP.NET Core 2.x docs
// (https://learn.microsoft.com/aspnet/core/security/authentication/social/additional-claims?view=aspnetcore-2.2).
// The handler creates and checks state (with its correlation cookie).
using System;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Claims;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OAuth;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Newtonsoft.Json.Linq;

public static class Program
{
    const string Idp = "http://localhost:8080/realms/msc-study/protocol/openid-connect";

    public static void Main(string[] args)
    {
        WebHost.CreateDefaultBuilder(args) // reads ASPNETCORE_URLS
            .ConfigureServices(services =>
            {
                services.AddAuthentication(options =>
                {
                    options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
                    options.DefaultChallengeScheme = "msc";
                })
                .AddCookie()
                .AddOAuth("msc", options =>
                {
                    options.ClientId = Environment.GetEnvironmentVariable("CLIENT_ID");
                    options.ClientSecret = Environment.GetEnvironmentVariable("CLIENT_SECRET");
                    options.AuthorizationEndpoint = Idp + "/auth";
                    options.TokenEndpoint = Idp + "/token";
                    options.UserInformationEndpoint = Idp + "/userinfo";
                    options.CallbackPath = new PathString("/signin-oauth");
                    options.Scope.Add("openid");
                    options.Scope.Add("email");
                    options.Scope.Add("profile");
                    options.ClaimActions.MapJsonKey(ClaimTypes.NameIdentifier, "sub");
                    options.ClaimActions.MapJsonKey(ClaimTypes.Email, "email");
                    options.Events = new OAuthEvents
                    {
                        OnCreatingTicket = async context =>
                        {
                            var request = new HttpRequestMessage(HttpMethod.Get, context.Options.UserInformationEndpoint);
                            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
                            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", context.AccessToken);
                            var response = await context.Backchannel.SendAsync(request, context.HttpContext.RequestAborted);
                            response.EnsureSuccessStatusCode();
                            context.RunClaimActions(JObject.Parse(await response.Content.ReadAsStringAsync()));
                        }
                    };
                });
            })
            .Configure(app =>
            {
                app.UseAuthentication();

                // Login route: the handler builds the authorization request.
                app.Map("/login", a => a.Run(context =>
                    context.ChallengeAsync("msc", new AuthenticationProperties { RedirectUri = "/me" })));

                // The callback route (/signin-oauth) is served by the handler itself.

                // Page after login.
                app.Map("/me", a => a.Run(async context =>
                {
                    if (context.User.Identity != null && context.User.Identity.IsAuthenticated)
                    {
                        await context.Response.WriteAsync("msc-logged-in " + context.User.FindFirst(ClaimTypes.Email)?.Value);
                    }
                    else
                    {
                        context.Response.StatusCode = 401;
                        await context.Response.WriteAsync("not logged in");
                    }
                }));

                app.Run(context =>
                {
                    context.Response.ContentType = "text/html";
                    return context.Response.WriteAsync("<a href=\"/login\">Log in</a>");
                });
            })
            .Build()
            .Run();
    }
}
