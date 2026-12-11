using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

namespace IdentityServer.Tests;

/// <summary>Exercises the standalone host and the configuration boundary used by derived hosts.</summary>
public sealed class HostTests
{
    private static readonly string Challenge = Base64UrlEncoder.Encode(
        SHA256.HashData(Encoding.ASCII.GetBytes("a-test-verifier-with-at-least-forty-three-characters-1234567")));

    [Fact]
    public void DefaultAppSettings_DoNotIncludeExternalThirdPartyHosts()
    {
        string appSettingsPath = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "appsettings.json"));
        var config = new ConfigurationBuilder().AddJsonFile(appSettingsPath, optional: false).Build();
        string[] hosts = config.GetSection("IdentityServer:Hosts").Get<string[]>() ?? [];

        Assert.Equal(["http://localhost", "https://localhost"], hosts);
        Assert.DoesNotContain(hosts, h => h.Contains("oidcdebugger.com", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Discovery_IsAnonymousAndUsesTheHostsIssuer()
    {
        using var host = new IdentityServerFactory("https://base.example/identity", "base-client");
        using HttpClient client = host.CreateClient();

        using HttpResponseMessage response = await client.GetAsync("/.well-known/openid-configuration", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Empty(response.Headers.WwwAuthenticate);
        JsonElement discovery = await response.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal("https://base.example/identity", discovery.GetProperty("issuer").GetString());
        Assert.Equal("/connect/authorize", new Uri(discovery.GetProperty("authorization_endpoint").GetString()!).AbsolutePath);
        Assert.Equal("/connect/token", new Uri(discovery.GetProperty("token_endpoint").GetString()!).AbsolutePath);
    }

    [Theory]
    [InlineData("/missing-endpoint")]
    [InlineData("/favicon.ico")]
    public async Task UnknownPaths_Return404WithoutAChallenge(string path)
    {
        using var host = new IdentityServerFactory("https://base.example/", "base-client");
        using HttpClient client = host.CreateClient();

        using HttpResponseMessage response = await client.GetAsync(path, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Empty(response.Headers.WwwAuthenticate);
    }

    [Fact]
    public async Task IndependentHosts_KeepTheirOwnClientsAndRedirectHosts()
    {
        using var first = new IdentityServerFactory("https://first.example/", "first-client");
        using var second = new IdentityServerFactory("https://second.example/", "second-client");
        using HttpClient firstClient = first.CreateClient();
        using HttpClient secondClient = second.CreateClient();

        // Check the first host again after the second has started. A process-global configuration
        // would reject its own client or start accepting the second host's client and redirects.
        await AssertAuthorization(firstClient, "first-client", "https://first.example/callback", HttpStatusCode.Unauthorized);
        await AssertAuthorization(secondClient, "second-client", "https://second.example/callback", HttpStatusCode.Unauthorized);
        await AssertAuthorization(firstClient, "second-client", "https://first.example/callback", HttpStatusCode.BadRequest);
        await AssertAuthorization(firstClient, "first-client", "https://second.example/callback", HttpStatusCode.BadRequest);
        await AssertAuthorization(firstClient, "first-client", "https://first.example/callback", HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task ImplicitHybridAndMissingPkce_AreRejectedByDefault_AndConfidentialClientsCannotUseImplicitOrHybridUnlessExplicitlyAllowed()
    {
        // Secure defaults: Implicit, Hybrid, and non-PKCE code requests are all rejected.
        using (var defaultHost = new IdentityServerFactory("https://base.example/", "public-client"))
        using (HttpClient client = defaultHost.CreateClient())
        {
            using var implicitResp = await client.GetAsync(AuthorizeQuery("public-client", "https://base.example/callback", "id_token", "form_post", pkce: false), TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.BadRequest, implicitResp.StatusCode);

            using var hybridResp = await client.GetAsync(AuthorizeQuery("public-client", "https://base.example/callback", "code id_token", "form_post", pkce: true), TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.BadRequest, hybridResp.StatusCode);

            using var noPkceResp = await client.GetAsync(AuthorizeQuery("public-client", "https://base.example/callback", "code", "query", pkce: false), TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.BadRequest, noPkceResp.StatusCode);
        }

        // Opt-in flows globally + RequirePkce=false: public and wildcard-secret clients may use them,
        // but a confidential client (real ClientSecret) is still rejected unless explicitly allowed on that client.
        using var optInHost = new IdentityServerFactory("https://base.example/", "public-client", new Dictionary<string, string?>
        {
            ["IdentityServer:AllowImplicitFlow"] = "true",
            ["IdentityServer:AllowHybridFlow"] = "true",
            ["IdentityServer:RequirePkce"] = "false",
            ["IdentityServer:Clients:1:ClientId"] = "confidential-client",
            ["IdentityServer:Clients:1:ClientSecret"] = "real-secret-value",
            ["IdentityServer:Clients:2:ClientId"] = "wildcard-secret-client",
            ["IdentityServer:Clients:2:ClientSecret"] = "*",
            ["IdentityServer:Clients:3:ClientId"] = "legacy-confidential-client",
            ["IdentityServer:Clients:3:ClientSecret"] = "real-secret-value",
            ["IdentityServer:Clients:3:AllowImplicitFlow"] = "true",
            ["IdentityServer:Clients:3:AllowHybridFlow"] = "true",
        });
        using HttpClient optInClient = optInHost.CreateClient();

        using (var publicImplicit = await optInClient.GetAsync(AuthorizeQuery("public-client", "https://base.example/callback", "id_token", "form_post", pkce: false), TestContext.Current.CancellationToken))
            Assert.Equal(HttpStatusCode.Unauthorized, publicImplicit.StatusCode);

        using (var publicNoPkce = await optInClient.GetAsync(AuthorizeQuery("public-client", "https://base.example/callback", "code", "query", pkce: false), TestContext.Current.CancellationToken))
            Assert.Equal(HttpStatusCode.Unauthorized, publicNoPkce.StatusCode);

        using (var wildcardImplicit = await optInClient.GetAsync(AuthorizeQuery("wildcard-secret-client", "https://base.example/callback", "id_token", "form_post", pkce: false), TestContext.Current.CancellationToken))
            Assert.Equal(HttpStatusCode.Unauthorized, wildcardImplicit.StatusCode);

        using (var confidentialImplicit = await optInClient.GetAsync(AuthorizeQuery("confidential-client", "https://base.example/callback", "id_token", "form_post", pkce: false), TestContext.Current.CancellationToken))
            Assert.Equal(HttpStatusCode.BadRequest, confidentialImplicit.StatusCode);

        using (var confidentialHybrid = await optInClient.GetAsync(AuthorizeQuery("confidential-client", "https://base.example/callback", "code id_token", "form_post", pkce: true), TestContext.Current.CancellationToken))
            Assert.Equal(HttpStatusCode.BadRequest, confidentialHybrid.StatusCode);

        using (var allowedConfidentialImplicit = await optInClient.GetAsync(AuthorizeQuery("legacy-confidential-client", "https://base.example/callback", "id_token", "form_post", pkce: false), TestContext.Current.CancellationToken))
            Assert.Equal(HttpStatusCode.Unauthorized, allowedConfidentialImplicit.StatusCode);

        using (var allowedConfidentialHybrid = await optInClient.GetAsync(AuthorizeQuery("legacy-confidential-client", "https://base.example/callback", "code id_token", "form_post", pkce: true), TestContext.Current.CancellationToken))
            Assert.Equal(HttpStatusCode.Unauthorized, allowedConfidentialHybrid.StatusCode);
    }

    [Fact]
    public async Task RedirectUri_EnforcesSchemeHostAndPort_AndPerClientRedirectUris()
    {
        using var host = new IdentityServerFactory("https://app.example/", "host-client", new Dictionary<string, string?>
        {
            ["IdentityServer:Hosts:0"] = "https://app.example",
            ["IdentityServer:Hosts:1"] = "https://port.example:8443",
            ["IdentityServer:Hosts:2"] = "http://localhost",
            ["IdentityServer:Hosts:3"] = "https://localhost:9443",
            ["IdentityServer:Clients:1:ClientId"] = "pinned-client",
            ["IdentityServer:Clients:1:RedirectUris:0"] = "https://pinned.example/signin-oidc",
        });
        using HttpClient client = host.CreateClient();

        // Matching scheme + host + default port passes validation (reaches Negotiate challenge -> 401).
        await AssertAuthorization(client, "host-client", "https://app.example/callback", HttpStatusCode.Unauthorized);
        await AssertAuthorization(client, "host-client", "https://app.example:443/callback", HttpStatusCode.Unauthorized);

        // Scheme downgrade (https -> http), non-http(s) scheme, and non-default port on non-loopback host are rejected.
        await AssertAuthorization(client, "host-client", "http://app.example/callback", HttpStatusCode.BadRequest);
        await AssertAuthorization(client, "host-client", "custom://app.example/callback", HttpStatusCode.BadRequest);
        await AssertAuthorization(client, "host-client", "https://app.example:8443/callback", HttpStatusCode.BadRequest);

        // Explicit port in Hosts must match exactly.
        await AssertAuthorization(client, "host-client", "https://port.example:8443/callback", HttpStatusCode.Unauthorized);
        await AssertAuthorization(client, "host-client", "https://port.example/callback", HttpStatusCode.BadRequest);
        await AssertAuthorization(client, "host-client", "http://port.example:8443/callback", HttpStatusCode.BadRequest);

        // Loopback without explicit port in Hosts allows dynamic dev ports on the same scheme, while explicit port on loopback enforces port equality.
        await AssertAuthorization(client, "host-client", "http://localhost:51234/callback", HttpStatusCode.Unauthorized);
        await AssertAuthorization(client, "host-client", "https://localhost:51234/callback", HttpStatusCode.BadRequest);
        await AssertAuthorization(client, "host-client", "https://localhost:9443/callback", HttpStatusCode.Unauthorized);

        // Per-client RedirectUris requires an exact match and does not fall back to IdentityServer:Hosts.
        await AssertAuthorization(client, "pinned-client", "https://pinned.example/signin-oidc", HttpStatusCode.Unauthorized);
        await AssertAuthorization(client, "pinned-client", "https://pinned.example/other", HttpStatusCode.BadRequest);
        await AssertAuthorization(client, "pinned-client", "https://pinned.example/signin-oidc?extra=1", HttpStatusCode.BadRequest);
        await AssertAuthorization(client, "pinned-client", "http://pinned.example/signin-oidc", HttpStatusCode.BadRequest);
        await AssertAuthorization(client, "pinned-client", "https://app.example/callback", HttpStatusCode.BadRequest);
    }

    private static string AuthorizeQuery(string clientId, string redirectUri, string responseType, string responseMode, bool pkce)
    {
        var parameters = new Dictionary<string, string?>
        {
            ["client_id"] = clientId,
            ["redirect_uri"] = redirectUri,
            ["scope"] = "openid",
            ["response_type"] = responseType,
            ["response_mode"] = responseMode,
            ["nonce"] = "test-nonce",
        };
        if (pkce)
        {
            parameters["code_challenge"] = Challenge;
            parameters["code_challenge_method"] = "S256";
        }
        return QueryHelpers.AddQueryString("/connect/authorize", parameters);
    }

    private static async Task AssertAuthorization(HttpClient client, string clientId, string redirectUri, HttpStatusCode expected)
    {
        using HttpResponseMessage response = await client.GetAsync(
            AuthorizeQuery(clientId, redirectUri, "code", "query", pkce: true), TestContext.Current.CancellationToken);

        Assert.Equal(expected, response.StatusCode);
        if (expected == HttpStatusCode.Unauthorized)
            Assert.Equal(["Negotiate"], response.Headers.WwwAuthenticate.Select(value => value.Scheme));
        else
            Assert.Empty(response.Headers.WwwAuthenticate);
    }
}

internal sealed class IdentityServerFactory(string issuer, string clientId, IReadOnlyDictionary<string, string?>? extraSettings = null) : WebApplicationFactory<Program>
{
    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.ConfigureAppConfiguration((_, configuration) =>
        {
            var settings = new Dictionary<string, string?>
            {
                ["IdentityServer:PersistKeys"] = "false",
                ["IdentityServer:ServerUri"] = issuer,
                ["IdentityServer:Hosts:0"] = issuer,
                ["IdentityServer:Clients:0:ClientId"] = clientId,
                // These tests need no directory connection. Explicit portable settings let them run
                // on Linux too; Windows's configuration-free defaults have separate regression tests.
                ["IdentityServer:Directory:Provider"] = "ActiveDirectory",
                ["IdentityServer:Directory:Server"] = "ldaps://directory.example",
                ["IdentityServer:Directory:BaseDn"] = "dc=example",
                ["IdentityServer:Directory:Realm"] = "EXAMPLE",
            };
            if (extraSettings != null)
            {
                foreach (var pair in extraSettings)
                    settings[pair.Key] = pair.Value;
            }
            configuration.AddInMemoryCollection(settings);
        });
        builder.ConfigureTestServices(services => services.AddTransient<IStartupFilter, ConnectionItemsStartupFilter>());
    }

    private sealed class ConnectionItemsStartupFilter : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((context, nextMiddleware) =>
            {
                context.Features.Set<IConnectionItemsFeature>(new ConnectionItemsFeature());
                return nextMiddleware(context);
            });
            next(app);
        };
    }

    private sealed class ConnectionItemsFeature : IConnectionItemsFeature
    {
        public IDictionary<object, object?> Items { get; set; } = new ConnectionItems();
    }
}
