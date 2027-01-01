using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using System;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication;

namespace IdentityServer
{
    /// <summary>
    /// Configures the OpenIddict server and validation stack.
    /// Negotiate/Kerberos identifies the person; the selected directory supplies profile and group
    /// details; OpenIddict issues tokens that client applications can understand. Claims are the
    /// named facts carried in those tokens, such as the account identifier, email or role.
    /// Uses OpenIddict's degraded mode, meaning this application supplies client validation and
    /// identity lookup instead of using OpenIddict's database-backed stores.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Supported flows: Authorization Code, with PKCE unless <c>IdentityServer:RequirePkce</c> is
    /// <see langword="false"/>; Implicit and Hybrid only where the configuration turns them on.
    /// Supported scopes: <c>openid</c>, <c>email</c>, <c>profile</c>, <c>roles</c>.
    /// </para>
    /// <para>
    /// When <c>IdentityServer:PersistKeys</c> is <see langword="true"/>, signing and encryption keys
    /// are persisted to disk (under <c>IdentityServer:DataPath</c>), protected at rest with Windows
    /// DPAPI or password-encrypted PKCS#8, so keys survive restarts and avoid JWKS cache mismatches
    /// in OIDC clients. When <see langword="false"/> (default), ephemeral keys are generated on
    /// every startup.
    /// </para>
    /// </remarks>
    public class IdentityServer
    {
        private sealed class ClientConfig
        {
            public string ClientId { get; init; } = "";
            public string? ClientSecret { get; init; }
            public string[]? RedirectUris { get; init; }
            public bool AllowImplicitFlow { get; init; }
            public bool AllowHybridFlow { get; init; }
        }

        private static bool HasRealSecret(ClientConfig client) =>
            !string.IsNullOrEmpty(client.ClientSecret) && client.ClientSecret != "*";

        private static bool SecretMatches(string expected, string? actual)
        {
            if (actual is null) return false;
            Span<byte> expectedHash = stackalloc byte[SHA256.HashSizeInBytes];
            Span<byte> actualHash = stackalloc byte[SHA256.HashSizeInBytes];
            SHA256.HashData(Encoding.UTF8.GetBytes(expected), expectedHash);
            SHA256.HashData(Encoding.UTF8.GetBytes(actual), actualHash);
            return CryptographicOperations.FixedTimeEquals(expectedHash, actualHash);
        }

        private static bool HasExplicitPort(string rawUri)
        {
            int schemeEnd = rawUri.IndexOf("://", StringComparison.Ordinal);
            if (schemeEnd < 0) return false;
            ReadOnlySpan<char> rest = rawUri.AsSpan(schemeEnd + 3);
            int authorityEnd = rest.IndexOfAny(['/', '?', '#']);
            ReadOnlySpan<char> authority = authorityEnd >= 0 ? rest[..authorityEnd] : rest;
            if (authority.StartsWith("[", StringComparison.Ordinal))
            {
                int closeBracket = authority.IndexOf(']');
                return closeBracket >= 0 && closeBracket + 1 < authority.Length && authority[closeBracket + 1] == ':';
            }
            return authority.IndexOf(':') >= 0;
        }

        private static bool MatchesConfiguredRedirectUri(Uri redirectUri, string? configured)
        {
            if (string.IsNullOrWhiteSpace(configured)
                || !Uri.TryCreate(configured.Trim(), UriKind.Absolute, out Uri? allowedUri)
                || !string.IsNullOrEmpty(allowedUri.Fragment))
            {
                return false;
            }

            if (allowedUri.Scheme != Uri.UriSchemeHttp && allowedUri.Scheme != Uri.UriSchemeHttps)
                return false;

            return string.Equals(redirectUri.Scheme, allowedUri.Scheme, StringComparison.OrdinalIgnoreCase)
                && string.Equals(redirectUri.Host, allowedUri.Host, StringComparison.OrdinalIgnoreCase)
                && redirectUri.Port == allowedUri.Port
                && string.Equals(redirectUri.AbsolutePath, allowedUri.AbsolutePath, StringComparison.Ordinal)
                && string.Equals(redirectUri.Query, allowedUri.Query, StringComparison.Ordinal);
        }

        private static bool MatchesConfiguredHostOrigin(Uri redirectUri, string? hostEntry)
        {
            if (string.IsNullOrWhiteSpace(hostEntry))
                return false;

            string trimmed = hostEntry.Trim();
            if (!Uri.TryCreate(trimmed, UriKind.Absolute, out Uri? allowedOrigin))
                return false;

            if (allowedOrigin.Scheme != Uri.UriSchemeHttp && allowedOrigin.Scheme != Uri.UriSchemeHttps)
                return false;

            if (!string.Equals(redirectUri.Scheme, allowedOrigin.Scheme, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(redirectUri.Host, allowedOrigin.Host, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            bool enforcePort = HasExplicitPort(trimmed) || !allowedOrigin.IsLoopback;
            return !enforcePort || redirectUri.Port == allowedOrigin.Port;
        }

        /// <summary>
        /// Finds a matching client from <c>IdentityServer:Clients</c> by case-insensitive <paramref name="clientId"/>
        /// or by the <c>*</c> wildcard entry. Returns <see langword="null"/> if the list is configured
        /// but contains no match, or a wildcard <c>ClientConfig</c> if the list is absent (open access).
        /// </summary>
        private static ClientConfig? FindClient(IConfiguration configuration, string? clientId)
        {
            var clients = configuration.GetSection("IdentityServer:Clients").Get<ClientConfig[]>();
            if (clients == null || clients.Length == 0)
                return new ClientConfig { ClientId = "*" }; // no list configured: accept any client

            return clients.FirstOrDefault(c => c.ClientId.Equals(clientId ?? "", StringComparison.OrdinalIgnoreCase))
                ?? clients.FirstOrDefault(c => c.ClientId == "*");
        }

        /// <summary>
        /// Returns a logger for this class, resolved from the request's DI container when available,
        /// falling back to a null logger outside an HTTP request.
        /// </summary>
        private static ILogger GetLogger(HttpContext? httpContext) =>
            (httpContext?.RequestServices.GetService<ILoggerFactory>()
             ?? NullLoggerFactory.Instance)
            .CreateLogger<IdentityServer>();

        /// <summary>
        /// Registers OpenIddict server and validation services in the DI container.
        /// Reads <c>IdentityServer:ServerUri</c>, <c>IdentityServer:Hosts</c>, and
        /// <c>IdentityServer:Groups</c> from the consuming host's configuration.
        /// </summary>
        /// <param name="services">The application service collection.</param>
        /// <param name="configuration">The consuming application's configuration.</param>
        public static void Add(IServiceCollection services, IConfiguration configuration)
            => AddProtocol(services, configuration, options => AddConfiguredClients(options, configuration));

        /// <summary>Registers the protocol with a host's authorization and token request validators in place of configured clients.</summary>
        public static void Add<TClientRules>(IServiceCollection services, IConfiguration configuration)
            where TClientRules : class, IOpenIddictServerHandler<ValidateAuthorizationRequestContext>,
                IOpenIddictServerHandler<ValidateTokenRequestContext>
        {
            // The rules are one service that answers two events. AddEventHandler would register the
            // type once per event, so register it once here and point both events at that registration.
            services.TryAddSingleton<TClientRules>();
            AddProtocol(services, configuration, options => options.Configure(server =>
            {
                server.Handlers.Add(OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateAuthorizationRequestContext>()
                    .SetType(OpenIddictServerHandlerType.Custom).UseSingletonHandler<TClientRules>().Build());
                server.Handlers.Add(OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateTokenRequestContext>()
                    .SetType(OpenIddictServerHandlerType.Custom).UseSingletonHandler<TClientRules>().Build());
            }));
        }

        private static void AddConfiguredClients(OpenIddictServerBuilder options, IConfiguration configuration)
        {
            // The client is the application asking for sign-in, not the Windows user. Check
            // it and the return destination before sending any sign-in result to that location.
            options.AddEventHandler<ValidateAuthorizationRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    var logger = GetLogger(context.Transaction.GetHttpRequest()?.HttpContext);

                    var client = FindClient(configuration, context.Request.ClientId);
                    if (client == null)
                    {
                        logger.LogWarning("Authorization request rejected: unknown client_id '{ClientId}'. Match the application's client_id to an entry in IdentityServer:Clients; this identifies the application, not the Windows user.",
                            context.Request.ClientId);
                        // invalid_client produces HTTP 401, which IIS turns into another
                        // Windows challenge even when the user is already authenticated.
                        context.Reject(
                            error: Errors.InvalidRequest,
                            description: "The specified client_id is not valid.");
                        return default;
                    }

                    bool hasRealSecret = HasRealSecret(client);
                    if (context.Request.IsImplicitFlow()
                        && !(client.AllowImplicitFlow || (!hasRealSecret && configuration.GetValue<bool>("IdentityServer:AllowImplicitFlow"))))
                    {
                        logger.LogWarning("Authorization request rejected for client '{ClientId}': implicit flow is not permitted for this client.",
                            context.Request.ClientId);
                        context.Reject(
                            error: Errors.UnauthorizedClient,
                            description: "Implicit flow is not permitted for this client.");
                        return default;
                    }

                    if (context.Request.IsHybridFlow()
                        && !(client.AllowHybridFlow || (!hasRealSecret && configuration.GetValue<bool>("IdentityServer:AllowHybridFlow"))))
                    {
                        logger.LogWarning("Authorization request rejected for client '{ClientId}': hybrid flow is not permitted for this client.",
                            context.Request.ClientId);
                        context.Reject(
                            error: Errors.UnauthorizedClient,
                            description: "Hybrid flow is not permitted for this client.");
                        return default;
                    }

                    if (string.IsNullOrEmpty(context.RedirectUri)
                        || !Uri.TryCreate(context.RedirectUri, UriKind.Absolute, out Uri? redirectUri)
                        || !string.IsNullOrEmpty(redirectUri.Fragment)
                        || (redirectUri.Scheme != Uri.UriSchemeHttp && redirectUri.Scheme != Uri.UriSchemeHttps))
                    {
                        logger.LogWarning("Authorization request rejected for client '{ClientId}': redirect_uri is malformed or uses a disallowed scheme.",
                            context.Request.ClientId);
                        context.Reject(
                            error: Errors.InvalidRequest,
                            description: "The specified redirect_uri is not valid.");
                        return default;
                    }

                    if (client.RedirectUris is not null)
                    {
                        if (client.RedirectUris.Any(allowed => MatchesConfiguredRedirectUri(redirectUri, allowed)))
                        {
                            return default;
                        }

                        logger.LogWarning("Authorization request rejected for client '{ClientId}': redirect_uri does not match the client's configured RedirectUris.",
                            context.Request.ClientId);
                        context.Reject(
                            error: Errors.InvalidRequest,
                            description: "The specified redirect_uri is not valid.");
                        return default;
                    }

                    if ((configuration.GetSection("IdentityServer:Hosts").Get<string[]>() ?? [])
                        .Any(hostEntry => MatchesConfiguredHostOrigin(redirectUri, hostEntry)))
                    {
                        return default;
                    }

                    // Log only the origin: callback paths or query strings may contain private data.
                    logger.LogWarning("Authorization request rejected for client '{ClientId}': redirect_uri origin '{RedirectScheme}://{RedirectHost}:{RedirectPort}' is not in IdentityServer:Hosts. Check the application's callback URL and allow its origin only if it is a trusted destination for sign-in results.",
                        context.Request.ClientId, redirectUri.Scheme, redirectUri.Host, redirectUri.Port);
                    context.Reject(
                        error: Errors.InvalidRequest,
                        description: "The specified redirect_uri is not valid.");
                    return default;
                }));

            // Code flow uses a separate token request to exchange the authorization code.
            // Authenticate the application here, not the browser's Windows account: a server
            // application may make this call without forwarding the user's Windows credentials.
            // A configured ClientSecret of "*" bypasses secret validation; never log secrets/codes.
            options.AddEventHandler<ValidateTokenRequestContext>(builder =>
                builder.UseInlineHandler(context =>
                {
                    var logger = GetLogger(context.Transaction.GetHttpRequest()?.HttpContext);

                    var client = FindClient(configuration, context.Request.ClientId);
                    if (client == null)
                    {
                        logger.LogWarning("Token request rejected: unknown client_id '{ClientId}'. Use the same registered application client_id for authorization and token exchange; check IdentityServer:Clients.",
                            context.Request.ClientId);
                        context.Reject(
                            error: Errors.InvalidClient,
                            description: "The specified client_id is not valid.");
                        return default;
                    }

                    if (HasRealSecret(client) &&
                        !SecretMatches(client.ClientSecret!, context.Request.ClientSecret))
                    {
                        logger.LogWarning("Token request rejected: invalid client_secret for client '{ClientId}'. The application's credential must match its IdentityServer:Clients entry; this is not the user's Windows password.",
                            context.Request.ClientId);
                        context.Reject(
                            error: Errors.InvalidClient,
                            description: "The specified client_secret is not valid.");
                        return default;
                    }

                    return default;
                }));
        }

        private static Regex[] ReadGroupPatterns(IConfiguration configuration)
        {
            string?[] patterns = configuration.GetSection("IdentityServer:Groups").Get<string?[]>() ?? [];
            try
            {
                return patterns
                    .Select(pattern => new Regex(pattern!, RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromSeconds(1)))
                    .ToArray();
            }
            catch (ArgumentException ex)
            {
                // The parser's message quotes the pattern and says where it stops being one.
                throw new InvalidOperationException(
                    $"IdentityServer:Groups must hold regular expressions that match group names. {ex.Message}", ex);
            }
        }

        private static void AddProtocol(IServiceCollection services, IConfiguration configuration, Action<OpenIddictServerBuilder> registerClients)
        {
            services.TryAddSingleton(TimeProvider.System);
            services.TryAddSingleton<OutstandingAuthorizationCodes>();
            // The authorization handler below resolves these, so a host calling Add without AddIdentityServer needs them too.
            services.TryAddSingleton(_ => IdentityProviderOptions.Read(configuration));
            services.TryAddSingleton<IUserProfileProvider>(provider =>
            {
                var identityOptions = provider.GetRequiredService<IdentityProviderOptions>();
                if (identityOptions.Provider != DirectoryProvider.Windows)
                    return new LdapUserProfileProvider(identityOptions);
                if (OperatingSystem.IsWindows()) return new WindowsUserProfileProvider(identityOptions.GroupBaseDn);
                throw new PlatformNotSupportedException("The Windows directory provider requires Windows.");
            });
            // Each host owns its configuration and cached group patterns. There is no process-global
            // Program state shared between independently configured servers. The patterns are compiled
            // here, so a pattern that is not a regular expression stops the host like any other bad setting.
            Regex[] validGroupPatterns = ReadGroupPatterns(configuration);
            services.AddOpenIddict().AddServer(options =>
            {
                // Signing lets clients verify that tokens came from this server. Encryption keeps the
                // claims inside authorization codes and access tokens private to this server.
                // Persistent keys keep tokens issued before a restart verifiable and readable.
                // Authorization codes do not survive a restart: only the host that issued a code can redeem it.
                if (configuration.GetValue<bool>("IdentityServer:PersistKeys"))
                    options.AddSigningKey(TokenKeyStore.LoadOrCreate(configuration, "signing-key"))
                           .AddEncryptionKey(TokenKeyStore.LoadOrCreate(configuration, "encryption-key"));
                else
                    options.AddSigningKey(new RsaSecurityKey(RSA.Create(2048)))
                           .AddEncryptionKey(new RsaSecurityKey(RSA.Create(2048)));
                options.AllowAuthorizationCodeFlow();
                var configuredClients = configuration.GetSection("IdentityServer:Clients").Get<ClientConfig[]>() ?? [];
                if (configuration.GetValue<bool>("IdentityServer:AllowHybridFlow") || configuredClients.Any(c => c.AllowHybridFlow))
                    options.AllowHybridFlow();
                if (configuration.GetValue<bool>("IdentityServer:AllowImplicitFlow") || configuredClients.Any(c => c.AllowImplicitFlow))
                    options.AllowImplicitFlow();
                if (configuration.GetValue("IdentityServer:RequirePkce", defaultValue: true))
                    options.RequireProofKeyForCodeExchange();

                var accessTokenLifetime = configuration.GetValue<TimeSpan?>("IdentityServer:AccessTokenLifetime");
                if (accessTokenLifetime.HasValue) options.SetAccessTokenLifetime(accessTokenLifetime.Value);

                var identityTokenLifetime = configuration.GetValue<TimeSpan?>("IdentityServer:IdentityTokenLifetime");
                if (identityTokenLifetime.HasValue) options.SetIdentityTokenLifetime(identityTokenLifetime.Value);

                var authCodeLifetime = configuration.GetValue<TimeSpan?>("IdentityServer:AuthorizationCodeLifetime");
                if (authCodeLifetime.HasValue) options.SetAuthorizationCodeLifetime(authCodeLifetime.Value);
                var serverUri = configuration.GetSection("IdentityServer:ServerUri").Get<string>();
                if (!string.IsNullOrEmpty(serverUri) && serverUri != "*")
                    options.SetIssuer(new Uri(serverUri));
                // Relative endpoint paths keep an IIS application prefix such as /IdentityServer.
                options.SetAuthorizationEndpointUris("connect/authorize")
                       .SetTokenEndpointUris("connect/token");
                // With no OpenIddict stores, our handlers below must validate configured clients
                // and redirect destinations. Degraded mode does not mean validation is optional.
                options.EnableDegradedMode();
                options.AddEventHandler<ProcessSignInContext>(builder => builder
                    .AddFilter<OpenIddictServerHandlerFilters.RequireAuthorizationCodeGenerated>()
                    .UseSingletonHandler<RegisterAuthorizationCode>()
                    .SetOrder(OpenIddictServerHandlers.GenerateAuthorizationCode.Descriptor.Order + 1));
                // This stage follows request validation (including client credentials and PKCE)
                // and precedes token generation, just like OpenIddict's database-backed redemption.
                options.AddEventHandler<ProcessSignInContext>(builder => builder
                    .UseSingletonHandler<RedeemAuthorizationCode>()
                    .SetOrder(OpenIddictServerHandlers.RedeemTokenEntry.Descriptor.Order));
                // Permit HTTP deployments. This does not encrypt traffic or
                // relax a client application's HTTPS requirements; HTTPS belongs in the host/proxy.
                options.UseAspNetCore()
                    .DisableTransportSecurityRequirement();
                options.RegisterScopes(Scopes.OpenId, Scopes.Email, Scopes.Profile, Scopes.Roles);

                registerClients(options);

                // Scopes are the claim categories the client requests. Negotiate proves identity first;
                // directory lookup then supplies the requested facts. Success at one step does not
                // guarantee the next step succeeds (for example, the domain controller may be offline).
                options.AddEventHandler<HandleAuthorizationRequestContext>(builder =>
                    builder.UseInlineHandler(async context =>
                    {
                        var logger = GetLogger(context.Transaction.GetHttpRequest()?.HttpContext);
                        string? winAccountName = null;
                        string stage = "Negotiate authentication";
                        try
                        {
                            HttpRequest request = context.Transaction.GetHttpRequest()
                                ?? throw new InvalidOperationException("The ASP.NET Core request cannot be retrieved.");

                            var identityOptions = request.HttpContext.RequestServices.GetRequiredService<IdentityProviderOptions>();
                            // Native Negotiate defers to IIS where appropriate. ProxyKerberos only
                            // accepts the principal attested by the configured authenticating proxy.
                            AuthenticateResult result = await request.HttpContext.AuthenticateAsync(identityOptions.AuthenticationScheme);
                            if (result.None)
                            {
                                // Nothing has challenged yet: OpenIddict handles this endpoint inside the
                                // authentication middleware, ahead of the Authentication middleware, so on
                                // Kestrel the challenge must be issued here. The browser repeats the same
                                // authorization request with credentials (downgrading from HTTP/2 to
                                // HTTP/1.1), and the Negotiate handler completes the exchange on that
                                // request before this handler runs again. IIS may have already
                                // authenticated the request, in which case no new challenge is needed.
                                // ProxyKerberos instead returns 403: the front server must authenticate
                                // the browser and must never forward a backend Negotiate exchange.
                                logger.LogDebug("Issuing {Scheme} challenge for authorization request from {RemoteIp}.",
                                    identityOptions.AuthenticationScheme, request.HttpContext.Connection.RemoteIpAddress);
                                await request.HttpContext.ChallengeAsync(identityOptions.AuthenticationScheme);
                                context.HandleRequest();
                                return;
                            }

                            if (!result.Succeeded)
                            {
                                logger.LogWarning("Browser authentication failed for authorization request from {RemoteIp}: {Failure}. No token claims were built. Check the credentials and authentication configuration on the host.",
                                    request.HttpContext.Connection.RemoteIpAddress,
                                    result.Failure?.Message ?? "(no details)");
                                context.Reject(error: Errors.AccessDenied, description: "Authentication failed.");
                                return;
                            }

                            if (!identityOptions.Allows(result.Principal))
                            {
                                logger.LogWarning("Authorization rejected: authentication type {AuthenticationType} does not satisfy configured mode {AuthenticationMode}.",
                                    result.Principal?.Identity?.AuthenticationType, identityOptions.Authentication);
                                context.Reject(error: Errors.AccessDenied, description: "Kerberos authentication is required.");
                                return;
                            }

                            winAccountName = result.Principal!.Identity!.Name;
                            stage = "reading the directory profile";
                            logger.LogDebug("Reading directory profile for {User} using {Provider}. Browser authentication has succeeded; directory access uses the configured server credentials.", winAccountName, identityOptions.Provider);
                            var profiles = request.HttpContext.RequestServices.GetRequiredService<IUserProfileProvider>();
                            var user = profiles.GetProfile(result.Principal, context.Request.HasScope(Scopes.Roles));
                            stage = "building scoped claims and applying group patterns";
                            ClaimsIdentity identity = ProfileClaims.Create(user, context.Request.GetScopes(), validGroupPatterns);
                            int matched = identity.FindAll(ClaimTypes.Role).Count();
                            int roleChars = identity.FindAll(ClaimTypes.Role).Sum(c => c.Value.Length);
                            logger.LogDebug("Built claims for {User} using {Provider} (local: {IsLocal}); {Total} direct groups, {Matched} matched IdentityServer:Groups.",
                                winAccountName, identityOptions.Provider, user.IsLocal, user.Groups.Count, matched);
                            if (roleChars > 4096)
                                logger.LogWarning("User {User} has {Chars} characters of role claims. Narrow IdentityServer:Groups if tokens exceed application header limits.", winAccountName, roleChars);

                            stage = "preparing token claims";
                            // Scopes above decide which facts to include. Destinations decide where
                            // they travel: the ID token describes the person to the client application;
                            // the access token carries claims to APIs. Keep this distinction in mind
                            // before adding a claim, because this policy sends it to both audiences.
                            identity.SetDestinations(claim => new[]
                            {
                                Destinations.AccessToken,
                                Destinations.IdentityToken
                            });

                            context.Principal = new ClaimsPrincipal(identity);
                            logger.LogInformation("Authorization claims prepared for {User} via {AuthType} for client '{ClientId}'; OpenIddict will now build the protocol response.",
                                winAccountName, result.Principal.Identity.AuthenticationType, context.Request.ClientId);
                        }
                        catch (DirectoryIdentityException ex)
                        {
                            // An expected policy outcome, not a fault: the person is authenticated but not mapped to a user.
                            logger.LogWarning("Authorization denied for user '{User}' during {Stage}: {Reason} Returning access_denied.",
                                winAccountName ?? "(unknown)", stage, ex.Message);
                            context.Reject(error: Errors.AccessDenied, description: "The authenticated identity is not permitted to sign in.");
                        }
                        catch (Exception ex)
                        {
                            logger.LogError(ex, "Error building authorization claims for user '{User}' during {Stage}; returning server_error. For a directory failure, check realm mapping, connectivity, certificate trust and the configured directory credentials.",
                                winAccountName ?? "(unknown)", stage);
                            context.Reject(error: Errors.ServerError, description: "An internal error occurred while processing the authorization request.");
                        }
                    }));

                // This covers responses from /connect/token, not tokens returned directly by the
                // authorization endpoint in implicit/hybrid flows. Record lengths only: token values
                // are credentials. The threshold is a diagnostic hint, not a universal server limit.
                options.AddEventHandler<ApplyTokenResponseContext>(builder =>
                    builder.UseInlineHandler(context =>
                    {
                        var logger = GetLogger(context.Transaction.GetHttpRequest()?.HttpContext);
                        int accessTokenLength = context.Response.AccessToken?.Length ?? 0;
                        int idTokenLength     = context.Response.IdToken?.Length     ?? 0;
                        logger.LogDebug("Token endpoint response sizes: access_token {AccessLen} chars, id_token {IdLen} chars. Zero means that token is absent from this response.",
                            accessTokenLength, idTokenLength);
                        if (accessTokenLength > 8192)
                            logger.LogWarning("access_token is {AccessLen} chars. Applications sending it in an Authorization: Bearer header may exceed a server or proxy header limit (HTTP 431). Check IdentityServer:Groups for unnecessary role claims and the receiving application's header limits.",
                                accessTokenLength);
                        return default;
                    }));
            })
            .AddValidation(options =>
            {
                options.UseLocalServer();
                options.UseAspNetCore();
            });
        }
    }
}
