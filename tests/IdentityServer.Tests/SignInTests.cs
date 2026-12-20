using System.DirectoryServices.Protocols;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.Negotiate;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using System.Security.Claims;

namespace IdentityServer.Tests;

public sealed class SignInTests
{
    internal const string Callback = "https://app.example/callback";
    internal const string Verifier = "a-test-verifier-with-at-least-forty-three-characters-1234567";

    [Theory]
    [InlineData("FreeIpa", "81f8a447-5bdd-4f57-9e35-678912302922")]
    [InlineData("SambaAd", "S-1-5-21-1-2-3-1001")]
    [InlineData("ActiveDirectory", "S-1-5-21-1-2-3-1001")]
    public async Task KerberosPrincipal_CompletesCodeFlow_WithProviderClaims(string provider, string subject)
    {
        var profiles = new TestProfiles(subject);
        using var host = CreateHost(provider, "Kerberos", profiles);
        using var client = host.CreateClient(new() { AllowAutoRedirect = false });
        using var authorization = await client.GetAsync(AuthorizeUrl(), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Redirect, authorization.StatusCode);
        var query = QueryHelpers.ParseQuery(authorization.Headers.Location!.Query);
        Assert.False(query.ContainsKey("error"), authorization.Headers.Location.ToString());
        string code = query["code"].ToString();
        Assert.NotEmpty(code);
        var outstanding = host.Services.GetRequiredService<OutstandingAuthorizationCodes>();
        Assert.False(outstanding.TryAdd(code, DateTimeOffset.UtcNow.AddMinutes(5)));

        using var token = await client.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["client_id"] = "test-client", ["redirect_uri"] = Callback,
            ["code"] = code, ["code_verifier"] = Verifier
        }), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, token.StatusCode);
        Assert.False(outstanding.TryRedeem(code));
        Assert.Empty(token.Headers.WwwAuthenticate);
        var response = await token.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: TestContext.Current.CancellationToken);
        var jwt = new JsonWebToken(response.GetProperty("id_token").GetString()!);
        Assert.Equal(subject, jwt.Subject);
        Assert.Equal("alice@example.com", jwt.GetClaim(ClaimTypes.Email).Value);
        Assert.Equal("App Readers", Assert.Single(jwt.Claims, c => c.Type == ClaimTypes.Role).Value);
        Assert.Equal(1, profiles.Reads);
        Assert.True(profiles.IncludedGroups);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("*")]
    public async Task AuthorizationCode_SurvivesAFailedExchange_ThenRedeemsOnce(string? publicClientSecret)
    {
        using var host = CreateHost("ActiveDirectory", "Kerberos", new TestProfiles("S-1-5-21-1-2-3-1001"), clientSecret: publicClientSecret);
        using var client = host.CreateClient(new() { AllowAutoRedirect = false });
        using var authorization = await client.GetAsync(AuthorizeUrl(), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Redirect, authorization.StatusCode);
        string code = QueryHelpers.ParseQuery(authorization.Headers.Location!.Query)["code"].ToString();
        Assert.NotEmpty(code);

        // A request that fails validation leaves the code for the client that holds the verifier.
        using var wrongVerifier = await Exchange(client, code, new string('x', Verifier.Length));
        Assert.Equal(HttpStatusCode.BadRequest, wrongVerifier.StatusCode);
        using var first = await Exchange(client, code, Verifier);
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);

        // The same request is refused once the code has been exchanged.
        using var second = await Exchange(client, code, Verifier);
        Assert.Equal(HttpStatusCode.BadRequest, second.StatusCode);
        var refusal = await second.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal("invalid_grant", refusal.GetProperty("error").GetString());
        Assert.False(refusal.TryGetProperty("id_token", out _));
    }

    [Fact]
    public async Task ConfidentialClient_EnforcesClientSecretAtTokenEndpoint()
    {
        using var host = CreateHost("ActiveDirectory", "Kerberos", new TestProfiles("S-1-5-21-1-2-3-1001"), clientSecret: "Top-Secret-Client-Key-99");
        using var client = host.CreateClient(new() { AllowAutoRedirect = false });
        using var authorization = await client.GetAsync(AuthorizeUrl(), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Redirect, authorization.StatusCode);
        string code = QueryHelpers.ParseQuery(authorization.Headers.Location!.Query)["code"].ToString();
        Assert.NotEmpty(code);

        // A missing, wrong or differently cased client_secret is refused as a client failure, not as a
        // server fault or a Windows challenge, and without consuming the authorization code.
        foreach (string? secret in new string?[] { null, "Top-Secret-Client-Key-00", "top-secret-client-key-99" })
        {
            using var refused = await Exchange(client, code, Verifier, clientSecret: secret);
            Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
            Assert.DoesNotContain(refused.Headers.WwwAuthenticate, challenge => challenge.Scheme == "Negotiate");
            Assert.Equal("invalid_client", await ErrorOf(refused));
        }

        // Exact matching secret succeeds.
        using var valid = await Exchange(client, code, Verifier, clientSecret: "Top-Secret-Client-Key-99");
        Assert.Equal(HttpStatusCode.OK, valid.StatusCode);
    }

    [Fact]
    public async Task AuthorizationCode_IssuedToOneClient_CannotBeRedeemedByAnother()
    {
        using var host = CreateHost("ActiveDirectory", "Kerberos", new TestProfiles("S-1-5-21-1-2-3-1001"), extraSettings: new Dictionary<string, string?>
        {
            ["IdentityServer:Clients:1:ClientId"] = "other-client",
        });
        using var client = host.CreateClient(new() { AllowAutoRedirect = false });
        string code = await Authorize(client);

        // Another registered client that obtained the code cannot turn it into the user's tokens.
        using var substituted = await Exchange(client, code, Verifier, clientId: "other-client");
        Assert.Equal(HttpStatusCode.BadRequest, substituted.StatusCode);
        Assert.Equal("invalid_grant", await ErrorOf(substituted));

        // The attempt leaves the code for the client it was issued to.
        using var rightful = await Exchange(client, code, Verifier);
        Assert.Equal(HttpStatusCode.OK, rightful.StatusCode);
    }

    [Fact]
    public async Task ClientRemovedFromConfiguration_CanNoLongerRedeemACode()
    {
        using var host = CreateHost("ActiveDirectory", "Kerberos", new TestProfiles("S-1-5-21-1-2-3-1001"));
        using var client = host.CreateClient(new() { AllowAutoRedirect = false });
        string code = await Authorize(client);

        // The client list is read for each request, so an edit to the settings applies to codes already issued.
        var configuration = host.Services.GetRequiredService<IConfiguration>();
        configuration["IdentityServer:Clients:0:ClientId"] = "renamed-client";
        using var unknown = await Exchange(client, code, Verifier);
        Assert.Equal(HttpStatusCode.Unauthorized, unknown.StatusCode);
        Assert.DoesNotContain(unknown.Headers.WwwAuthenticate, challenge => challenge.Scheme == "Negotiate");
        Assert.Equal("invalid_client", await ErrorOf(unknown));

        configuration["IdentityServer:Clients:0:ClientId"] = "test-client";
        using var restored = await Exchange(client, code, Verifier);
        Assert.Equal(HttpStatusCode.OK, restored.StatusCode);
    }

    [Fact]
    public async Task ClientIds_IgnoreCase_AndANamedEntryWinsOverTheWildcard()
    {
        using var host = CreateHost("ActiveDirectory", "Kerberos", new TestProfiles("S-1-5-21-1-2-3-1001"), clientSecret: "Top-Secret-Client-Key-99",
            extraSettings: new Dictionary<string, string?> { ["IdentityServer:Clients:1:ClientId"] = "*" });
        using var client = host.CreateClient(new() { AllowAutoRedirect = false });

        // A differently cased client_id is still the named client, so it still needs that client's secret.
        string code = await Authorize(client, "TEST-CLIENT");
        using (var withoutSecret = await Exchange(client, code, Verifier, clientId: "TEST-CLIENT"))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, withoutSecret.StatusCode);
            Assert.Equal("invalid_client", await ErrorOf(withoutSecret));
        }
        using (var withSecret = await Exchange(client, code, Verifier, clientSecret: "Top-Secret-Client-Key-99", clientId: "TEST-CLIENT"))
            Assert.Equal(HttpStatusCode.OK, withSecret.StatusCode);

        // Any other client_id falls to the wildcard entry, which has no secret.
        string wildcardCode = await Authorize(client, "any-other-app");
        using var wildcard = await Exchange(client, wildcardCode, Verifier, clientId: "any-other-app");
        Assert.Equal(HttpStatusCode.OK, wildcard.StatusCode);
    }

    [Fact]
    public async Task NoClientList_AcceptsAnyClientId()
    {
        using var host = CreateHost("ActiveDirectory", "Kerberos", new TestProfiles("S-1-5-21-1-2-3-1001"), clientList: false);
        using var client = host.CreateClient(new() { AllowAutoRedirect = false });

        string code = await Authorize(client, "unlisted-app");
        using var token = await Exchange(client, code, Verifier, clientId: "unlisted-app");
        Assert.Equal(HttpStatusCode.OK, token.StatusCode);
    }

    [Fact]
    public async Task OpenIdScopeAlone_IssuesNoEmailProfileOrRoleClaims_AndSkipsTheGroupLookup()
    {
        var profiles = new TestProfiles("S-1-5-21-1-2-3-1001");
        using var host = CreateHost("ActiveDirectory", "Kerberos", profiles);
        using var client = host.CreateClient(new() { AllowAutoRedirect = false });
        string code = await Authorize(client, scope: "openid");

        using var token = await Exchange(client, code, Verifier);
        Assert.Equal(HttpStatusCode.OK, token.StatusCode);
        var response = await token.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: TestContext.Current.CancellationToken);
        var jwt = new JsonWebToken(response.GetProperty("id_token").GetString()!);
        Assert.Equal("S-1-5-21-1-2-3-1001", jwt.Subject);
        Assert.Contains(jwt.Claims, claim => claim.Type == ClaimTypes.Name && claim.Value == "Alice");
        Assert.DoesNotContain(jwt.Claims, claim => claim.Type is ClaimTypes.Email or ClaimTypes.WindowsAccountName or ClaimTypes.Role);
        Assert.DoesNotContain(jwt.Claims, claim => claim.Value is "alice@example.com" or "App Readers" or "Administrators");
        Assert.Equal(1, profiles.Reads);
        Assert.False(profiles.IncludedGroups);
    }

    [Fact]
    public async Task GroupPatterns_MatchWithoutRegardToCase()
    {
        using var host = CreateHost("ActiveDirectory", "Kerberos", new TestProfiles("S-1-5-21-1-2-3-1001"), extraSettings: new Dictionary<string, string?>
        {
            ["IdentityServer:Groups:0"] = "^app readers$",
        });
        using var client = host.CreateClient(new() { AllowAutoRedirect = false });
        string code = await Authorize(client);

        using var token = await Exchange(client, code, Verifier);
        Assert.Equal(HttpStatusCode.OK, token.StatusCode);
        var response = await token.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: TestContext.Current.CancellationToken);
        var jwt = new JsonWebToken(response.GetProperty("id_token").GetString()!);
        Assert.Equal("App Readers", Assert.Single(jwt.Claims, claim => claim.Type == ClaimTypes.Role).Value);
    }

    [Fact]
    public async Task InvalidGroupPattern_FailsClosed_WithoutIssuingACode()
    {
        using var host = CreateHost("ActiveDirectory", "Kerberos", new TestProfiles("S-1-5-21-1-2-3-1001"), extraSettings: new Dictionary<string, string?>
        {
            ["IdentityServer:Groups:0"] = "^App (",
        });
        using var client = host.CreateClient(new() { AllowAutoRedirect = false });

        // The pattern is first compiled during a sign-in, and that sign-in and every later one is refused.
        for (int attempt = 0; attempt < 2; attempt++)
        {
            using var authorization = await client.GetAsync(AuthorizeUrl(), TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.Redirect, authorization.StatusCode);
            var query = QueryHelpers.ParseQuery(authorization.Headers.Location!.Query);
            Assert.Equal("server_error", query["error"].ToString());
            Assert.False(query.ContainsKey("code"));
        }
    }

    [Fact]
    public async Task HybridFlow_ReturnsACodeThatRedeemsOnce()
    {
        using var host = CreateHost("ActiveDirectory", "Kerberos", new TestProfiles("S-1-5-21-1-2-3-1001"), extraSettings: new Dictionary<string, string?>
        {
            ["IdentityServer:AllowHybridFlow"] = "true",
        });
        using var client = host.CreateClient(new() { AllowAutoRedirect = false });
        using var authorization = await client.GetAsync(AuthorizeUrl(responseType: "code id_token", responseMode: "fragment"), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Redirect, authorization.StatusCode);
        Assert.StartsWith(Callback + "#", authorization.Headers.Location!.ToString());
        var fragment = QueryHelpers.ParseQuery(authorization.Headers.Location.Fragment.TrimStart('#'));
        Assert.False(fragment.ContainsKey("error"), authorization.Headers.Location.ToString());
        Assert.Equal("S-1-5-21-1-2-3-1001", new JsonWebToken(fragment["id_token"].ToString()).Subject);
        string code = fragment["code"].ToString();
        Assert.NotEmpty(code);

        // A code from the authorization response of a hybrid flow is tracked like any other.
        using var first = await Exchange(client, code, Verifier);
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        using var second = await Exchange(client, code, Verifier);
        Assert.Equal(HttpStatusCode.BadRequest, second.StatusCode);
        Assert.Equal("invalid_grant", await ErrorOf(second));
    }

    [Theory]
    [InlineData("NTLM")]
    [InlineData("Negotiate")]
    public async Task RequiredKerberos_RejectsOtherProtocolsBeforeProfileLookup(string protocol)
    {
        var profiles = new TestProfiles("unused");
        using var host = CreateHost("FreeIpa", protocol, profiles);
        using var client = host.CreateClient(new() { AllowAutoRedirect = false });
        using var authorization = await client.GetAsync(AuthorizeUrl(), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Redirect, authorization.StatusCode);
        Assert.Equal("access_denied", QueryHelpers.ParseQuery(authorization.Headers.Location!.Query)["error"].ToString());
        Assert.Equal(0, profiles.Reads);
        // Also enforce the requirement for routed applications when the host supplies an identity
        // directly (as IIS does), bypassing the Negotiate OnAuthenticated event.
        using var routed = await client.GetAsync("/test/protected", TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Forbidden, routed.StatusCode);
        using var anonymous = await client.GetAsync("/test/public", TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, anonymous.StatusCode);
    }

    [Theory]
    [InlineData(true, "access_denied")]
    [InlineData(false, "server_error")]
    public async Task ProfilePolicyRejection_IsAccessDenied_WhileFaultsRemainServerErrors(bool policy, string expected)
    {
        var profiles = new FailingProfiles(policy
            ? new DirectoryIdentityException("The authenticated identity must resolve to exactly one directory user.")
            : new LdapException(81, "The LDAP server is unavailable."));
        using var host = CreateHost("ActiveDirectory", "Kerberos", profiles);
        using var client = host.CreateClient(new() { AllowAutoRedirect = false });
        using var authorization = await client.GetAsync(AuthorizeUrl(), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Redirect, authorization.StatusCode);
        Assert.StartsWith(Callback, authorization.Headers.Location!.ToString());
        var query = QueryHelpers.ParseQuery(authorization.Headers.Location.Query);
        Assert.Equal(expected, query["error"].ToString());
        Assert.False(query.ContainsKey("code"));
        Assert.Equal(1, profiles.Reads);
    }

    internal static WebApplicationFactory<Program> CreateHost(string provider, string protocol, IUserProfileProvider profiles, string? clientSecret = null,
        IReadOnlyDictionary<string, string?>? extraSettings = null, bool clientList = true) =>
        new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.ConfigureAppConfiguration((_, configuration) =>
            {
                var settings = new Dictionary<string, string?>
                {
                    ["IdentityServer:ServerUri"] = "https://identity.example/",
                    ["IdentityServer:PersistKeys"] = "false",
                    ["IdentityServer:Hosts:0"] = "https://app.example",
                    ["IdentityServer:Groups:0"] = "^App ",
                    ["IdentityServer:Authentication:Mode"] = "Kerberos",
                    ["IdentityServer:Directory:Provider"] = provider,
                    ["IdentityServer:Directory:Server"] = "ldaps://directory.example",
                    ["IdentityServer:Directory:BaseDn"] = "dc=example",
                    ["IdentityServer:Directory:Realm"] = "EXAMPLE.COM",
                    ["Test:Protocol"] = protocol
                };
                if (clientList)
                {
                    settings["IdentityServer:Clients:0:ClientId"] = "test-client";
                    settings["IdentityServer:Clients:0:ClientSecret"] = clientSecret;
                }
                else
                {
                    // The repository's sample settings list a client, so a host without a list starts from these settings alone.
                    configuration.Sources.Clear();
                }
                if (extraSettings != null)
                {
                    foreach (var pair in extraSettings)
                        settings[pair.Key] = pair.Value;
                }
                configuration.AddInMemoryCollection(settings);
            });
            builder.ConfigureTestServices(services =>
            {
                services.Replace(ServiceDescriptor.Singleton<IUserProfileProvider>(profiles));
                services.AddTransient<TestAuthenticationHandler>();
                // Substitute only the OS handshake. Keep real OpenIddict authorization, code
                // redemption, claims, token keys, middleware and authentication policy in place.
                services.PostConfigure<AuthenticationOptions>(options =>
                    options.Schemes.Single(s => s.Name == NegotiateDefaults.AuthenticationScheme).HandlerType = typeof(TestAuthenticationHandler));
                services.AddControllers().AddApplicationPart(typeof(SignInTestController).Assembly);
            });
        });

    internal static string AuthorizeUrl(string clientId = "test-client", string scope = "openid profile email roles",
        string responseType = "code", string responseMode = "query", string redirectUri = Callback) => QueryHelpers.AddQueryString("/connect/authorize", new Dictionary<string, string?>
    {
        ["client_id"] = clientId, ["redirect_uri"] = redirectUri, ["response_type"] = responseType, ["response_mode"] = responseMode,
        ["scope"] = scope, ["nonce"] = "test-nonce", ["state"] = "test-state",
        ["code_challenge_method"] = "S256", ["code_challenge"] = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(Verifier)))
    });

    /// <summary>Signs in through the authorization endpoint and returns the code it issued.</summary>
    internal static async Task<string> Authorize(HttpClient client, string clientId = "test-client", string scope = "openid profile email roles")
    {
        using var authorization = await client.GetAsync(AuthorizeUrl(clientId, scope), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Redirect, authorization.StatusCode);
        var query = QueryHelpers.ParseQuery(authorization.Headers.Location!.Query);
        Assert.False(query.ContainsKey("error"), authorization.Headers.Location.ToString());
        string code = query["code"].ToString();
        Assert.NotEmpty(code);
        return code;
    }

    internal static Task<HttpResponseMessage> Exchange(HttpClient client, string code, string verifier, string? clientSecret = null,
        string clientId = "test-client", string redirectUri = Callback)
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["client_id"] = clientId, ["redirect_uri"] = redirectUri,
            ["code"] = code, ["code_verifier"] = verifier
        };
        if (clientSecret is not null)
            form["client_secret"] = clientSecret;
        return client.PostAsync("/connect/token", new FormUrlEncodedContent(form), TestContext.Current.CancellationToken);
    }

    /// <summary>The error code of a refused token request, which must carry no token.</summary>
    internal static async Task<string?> ErrorOf(HttpResponseMessage response)
    {
        var body = await response.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: TestContext.Current.CancellationToken);
        Assert.False(body.TryGetProperty("id_token", out _));
        Assert.False(body.TryGetProperty("access_token", out _));
        return body.GetProperty("error").GetString();
    }

    internal sealed class TestProfiles(string subject) : IUserProfileProvider
    {
        public int Reads { get; private set; }
        public bool IncludedGroups { get; private set; }
        public UserProfile GetProfile(ClaimsPrincipal principal, bool includeGroups)
        {
            Reads++; IncludedGroups = includeGroups;
            return new() { Subject = subject, Username = "alice", AccountName = principal.Identity!.Name!, DisplayName = "Alice",
                Email = "alice@example.com", Groups = ["App Readers", "Administrators"] };
        }
    }

    private sealed class FailingProfiles(Exception error) : IUserProfileProvider
    {
        public int Reads { get; private set; }
        public UserProfile GetProfile(ClaimsPrincipal principal, bool includeGroups) { Reads++; throw error; }
    }
}

public sealed class TestAuthenticationHandler(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder,
    IConfiguration configuration) : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    protected override Task<AuthenticateResult> HandleAuthenticateAsync() => Task.FromResult(AuthenticateResult.Success(
        new AuthenticationTicket(IdentityProviderTests.Principal(protocol: configuration["Test:Protocol"]!), Scheme.Name)));
}

[ApiController]
public sealed class SignInTestController : ControllerBase
{
    [HttpGet("/test/protected")]
    public IActionResult Protected() => Ok();
    [AllowAnonymous, HttpGet("/test/public")]
    public IActionResult Public() => Ok();
}

/// <summary>
/// A page rather than an API endpoint: the cookie scheme answers an API endpoint with a bare 401,
/// and sends only the visitor of a page to its sign-in address.
/// </summary>
public sealed class OwnSchemeTestController : ControllerBase
{
    [Authorize(AuthenticationSchemes = CookieAuthenticationDefaults.AuthenticationScheme), HttpGet("/test/own-scheme")]
    public IActionResult OwnScheme() => Ok();
}
