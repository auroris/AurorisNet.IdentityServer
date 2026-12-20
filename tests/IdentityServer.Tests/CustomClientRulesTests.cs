using System.Net;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace IdentityServer.Tests;

/// <summary>A host that registers the protocol with its own client rules, as an embedding application does.</summary>
public sealed class CustomClientRulesTests
{
    private const string RulesCallback = "https://rules.example/callback";

    [Fact]
    public async Task CustomClientRules_ReplaceConfiguredClientsAndHosts()
    {
        using IHost host = await new HostBuilder().ConfigureWebHost(web => web
            .UseTestServer()
            .ConfigureAppConfiguration((_, configuration) => configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["IdentityServer:ServerUri"] = "https://identity.example/",
                ["IdentityServer:Hosts:0"] = "https://configured.example",
                ["IdentityServer:Clients:0:ClientId"] = "configured-client",
                ["IdentityServer:Authentication:Mode"] = "Kerberos",
                ["IdentityServer:Directory:Provider"] = "ActiveDirectory",
                ["IdentityServer:Directory:Server"] = "ldaps://directory.example",
                ["IdentityServer:Directory:BaseDn"] = "dc=example",
                ["IdentityServer:Directory:Realm"] = "EXAMPLE.COM",
                ["Test:Protocol"] = "Kerberos",
            }))
            .ConfigureServices((context, services) =>
            {
                services.AddSingleton<RuleCalls>();
                services.AddSingleton<IUserProfileProvider>(new SignInTests.TestProfiles("S-1-5-21-1-2-3-1001"));
                // Only the OS handshake is substituted, as in the sign-in tests of the standalone host.
                services.AddAuthentication(NegotiateDefaults.AuthenticationScheme)
                    .AddScheme<AuthenticationSchemeOptions, TestAuthenticationHandler>(NegotiateDefaults.AuthenticationScheme, _ => { });
                IdentityServer.Add<TestRules>(services, context.Configuration);
            })
            .Configure(app =>
            {
                app.UseAuthentication();
                app.Run(http =>
                {
                    http.Response.StatusCode = StatusCodes.Status404NotFound;
                    return Task.CompletedTask;
                });
            })).StartAsync(TestContext.Current.CancellationToken);
        using HttpClient client = host.GetTestClient();
        var calls = host.Services.GetRequiredService<RuleCalls>();

        // A client and a callback host from the configuration mean nothing once a host brings its own rules.
        using (var configured = await client.GetAsync(
            SignInTests.AuthorizeUrl("configured-client", redirectUri: "https://configured.example/callback"), TestContext.Current.CancellationToken))
        {
            Assert.Equal(HttpStatusCode.BadRequest, configured.StatusCode);
        }

        // The rules' own client signs in to a callback that IdentityServer:Hosts does not list.
        using var authorization = await client.GetAsync(
            SignInTests.AuthorizeUrl("rules-client", redirectUri: RulesCallback), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Redirect, authorization.StatusCode);
        Assert.StartsWith(RulesCallback + "?", authorization.Headers.Location!.ToString());
        var query = QueryHelpers.ParseQuery(authorization.Headers.Location.Query);
        Assert.False(query.ContainsKey("error"), authorization.Headers.Location.ToString());
        string code = query["code"].ToString();
        Assert.NotEmpty(code);
        Assert.Equal(2, calls.AuthorizationRequests);

        // The rules decide the token request too: this host asks for a secret that no setting holds.
        using (var refused = await SignInTests.Exchange(client, code, SignInTests.Verifier, clientId: "rules-client", redirectUri: RulesCallback))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
            Assert.Equal("invalid_client", await SignInTests.ErrorOf(refused));
        }
        using (var accepted = await SignInTests.Exchange(client, code, SignInTests.Verifier, "rules-secret", "rules-client", RulesCallback))
            Assert.Equal(HttpStatusCode.OK, accepted.StatusCode);
        Assert.Equal(2, calls.TokenRequests);

        // The rest of the protocol is the standalone server's: a code still redeems once.
        using var replayed = await SignInTests.Exchange(client, code, SignInTests.Verifier, "rules-secret", "rules-client", RulesCallback);
        Assert.Equal(HttpStatusCode.BadRequest, replayed.StatusCode);
        Assert.Equal("invalid_grant", await SignInTests.ErrorOf(replayed));
    }

    [Fact]
    public void CustomClientRules_AreRegisteredOnce_AndServeBothEvents()
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["IdentityServer:Directory:Provider"] = "ActiveDirectory",
            ["IdentityServer:Directory:Server"] = "ldaps://directory.example",
            ["IdentityServer:Directory:BaseDn"] = "dc=example",
            ["IdentityServer:Directory:Realm"] = "EXAMPLE.COM",
        }).Build();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<RuleCalls>();
        IdentityServer.Add<TestRules>(services, configuration);

        // One registration of the rules, so the container holds one instance whichever event asks for it.
        Assert.Single(services, descriptor => descriptor.ServiceType == typeof(TestRules));

        using ServiceProvider provider = services.BuildServiceProvider();
        var handlers = provider.GetRequiredService<IOptions<OpenIddictServerOptions>>().Value.Handlers
            .Where(handler => handler.ServiceDescriptor.ServiceType == typeof(TestRules)).ToArray();
        Assert.Equal([typeof(ValidateAuthorizationRequestContext), typeof(ValidateTokenRequestContext)],
            handlers.Select(handler => handler.ContextType).OrderBy(type => type.Name));
        Assert.All(handlers, handler => Assert.Equal(OpenIddictServerHandlerType.Custom, handler.Type));
    }

    private sealed class RuleCalls
    {
        internal int AuthorizationRequests;
        internal int TokenRequests;
    }

    private sealed class TestRules(RuleCalls calls) : IOpenIddictServerHandler<ValidateAuthorizationRequestContext>, IOpenIddictServerHandler<ValidateTokenRequestContext>
    {
        public ValueTask HandleAsync(ValidateAuthorizationRequestContext context)
        {
            Interlocked.Increment(ref calls.AuthorizationRequests);
            if (context.Request.ClientId != "rules-client" || context.RedirectUri != RulesCallback)
                context.Reject(error: Errors.InvalidRequest, description: "This host's rules refuse the client or its callback.");
            return ValueTask.CompletedTask;
        }

        public ValueTask HandleAsync(ValidateTokenRequestContext context)
        {
            Interlocked.Increment(ref calls.TokenRequests);
            if (context.Request.ClientId != "rules-client" || context.Request.ClientSecret != "rules-secret")
                context.Reject(error: Errors.InvalidClient, description: "This host's rules refuse the client.");
            return ValueTask.CompletedTask;
        }
    }
}
