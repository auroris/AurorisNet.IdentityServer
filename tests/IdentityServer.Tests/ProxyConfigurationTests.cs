using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.HttpOverrides;
using static IdentityServer.Tests.IdentityProviderTests;

namespace IdentityServer.Tests;

public sealed class ProxyConfigurationTests
{
    [Fact]
    public void NoProxyConfigurationLeavesExistingIisAndHostOptionsAlone()
    {
        var settings = ProxyHostingOptions.Read(Configuration());
        Assert.False(settings.UseForwardedHeaders);
        Assert.False(settings.PathBase.HasValue);
        var options = new ForwardedHeadersOptions { ForwardedHeaders = ForwardedHeaders.XForwardedProto, ForwardLimit = 2 };
        settings.Configure(options);
        Assert.Equal(ForwardedHeaders.XForwardedProto, options.ForwardedHeaders);
        Assert.Equal(2, options.ForwardLimit);
    }

    [Theory]
    [InlineData("IdentityServer:PathBase", "IdentityServer")]
    [InlineData("IdentityServer:PathBase", "//")]
    [InlineData("IdentityServer:PathBase", "/IdentityServer//")]
    [InlineData("IdentityServer:PathBase", "/a/../b")]
    [InlineData("IdentityServer:PathBase", "/a%2fb")]
    [InlineData("IdentityServer:PathBase", "/a?b")]
    [InlineData("IdentityServer:PathBaseMode", "Auto")]
    [InlineData("IdentityServer:PathBaseMode", "1")]
    [InlineData("IdentityServer:PathBaseMode", "Strip")]
    [InlineData("IdentityServer:ReverseProxy:KnownProxies:0", "*")]
    [InlineData("IdentityServer:ReverseProxy:KnownProxies:0", "127.0.0.0/8")]
    [InlineData("IdentityServer:ReverseProxy:KnownProxies:0", "localhost")]
    [InlineData("IdentityServer:ReverseProxy:KnownProxies:0", "0.0.0.0")]
    public void InvalidHostingConfigurationFailsAtStartup(string key, string value) =>
        Assert.Throws<InvalidOperationException>(() => ProxyHostingOptions.Read(Configuration((key, value))));

    [Theory]
    // A ReverseProxy section needs forwarded headers switched on and at least one proxy address.
    [InlineData(null, "127.0.0.1", "public.example", "UseForwardedHeaders")]
    [InlineData("false", "127.0.0.1", "public.example", "UseForwardedHeaders")]
    [InlineData("true", null, "public.example", "KnownProxies")]
    [InlineData("true", "::", "public.example", "KnownProxies")]
    // Public host names are exact: no pattern, no port, and no guess when the issuer follows the request.
    [InlineData("true", "127.0.0.1", "*.example", "AllowedHosts")]
    [InlineData("true", "127.0.0.1", "public.example:8443", "AllowedHosts")]
    [InlineData("true", "127.0.0.1", null, "AllowedHosts")]
    public void IncompleteProxyTrustFailsAtStartup(string? forwarded, string? knownProxy, string? allowedHost, string named)
    {
        // A setting that is left out must be absent, not present without a value.
        var settings = new List<(string Key, string? Value)> { ("IdentityServer:ServerUri", "*") };
        if (forwarded is not null) settings.Add(("IdentityServer:UseForwardedHeaders", forwarded));
        if (knownProxy is not null) settings.Add(("IdentityServer:ReverseProxy:KnownProxies:0", knownProxy));
        if (allowedHost is not null) settings.Add(("IdentityServer:ReverseProxy:AllowedHosts:0", allowedHost));

        var error = Assert.Throws<InvalidOperationException>(() => ProxyHostingOptions.Read(Configuration(settings.ToArray())));
        Assert.Contains(named, error.Message);
    }

    [Theory]
    [InlineData("/", "")]
    [InlineData("/IdentityServer/", "/IdentityServer")]
    [InlineData("/apps/IdentityServer", "/apps/IdentityServer")]
    public void PathBase_TrailingSlashIsNormalised(string configured, string expected)
    {
        var settings = ProxyHostingOptions.Read(Configuration(("IdentityServer:PathBase", configured)));
        Assert.Equal(expected, settings.PathBase.Value ?? "");
        Assert.Equal(expected.Length > 0, settings.PathBase.HasValue);
    }

    [Fact]
    public void ExplicitIssuerMustMatchConfiguredPrefix()
    {
        Assert.Throws<InvalidOperationException>(() => ProxyHostingOptions.Read(Configuration(
            ("IdentityServer:PathBase", "/IdentityServer"), ("IdentityServer:ServerUri", "https://identity.example/other"))));
    }

    [Fact]
    public void ExplicitProxyTrustUsesOneHopAndNeverAcceptsForwardedPrefix()
    {
        var settings = ProxyHostingOptions.Read(Configuration(
            ("IdentityServer:UseForwardedHeaders", "true"), ("IdentityServer:ReverseProxy:KnownProxies:0", "127.0.0.1"),
            ("IdentityServer:ServerUri", "https://identity.example/IdentityServer")));
        var forwarded = new ForwardedHeadersOptions();
        settings.Configure(forwarded);
        Assert.Equal(1, forwarded.ForwardLimit);
        Assert.True(forwarded.RequireHeaderSymmetry);
        Assert.Equal(["identity.example"], forwarded.AllowedHosts);
        Assert.Single(forwarded.KnownProxies);
        Assert.Empty(forwarded.KnownIPNetworks);
        Assert.False(forwarded.ForwardedHeaders.HasFlag(ForwardedHeaders.XForwardedPrefix));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("short")]
    [InlineData("01234567890123456789012345678901 ")]
    public void ProxyAuthenticationRequiresASeparateSharedSecret(string? secret)
    {
        var configuration = Configuration(("IdentityServer:UseForwardedHeaders", "true"),
            ("IdentityServer:ReverseProxy:KnownProxies:0", "127.0.0.1"), ("IdentityServer:ServerUri", "https://identity.example/"),
            ("IdentityServer:Authentication:ProxySecret", secret));
        Assert.Throws<InvalidOperationException>(() => new ProxyKerberosOptions(configuration, ProxyHostingOptions.Read(configuration)));
    }

    [Fact]
    public void ProxyAuthenticationCannotUseTheWindowsTokenProvider()
    {
        Assert.Throws<InvalidOperationException>(() => IdentityProviderOptions.Read(Configuration(
            ("IdentityServer:Authentication:Mode", "ProxyKerberos")), isWindows: true));
        var configured = IdentityProviderOptions.Read(LdapConfiguration("FreeIpa", ("IdentityServer:Authentication:Mode", "ProxyKerberos")));
        Assert.Equal(ProxyKerberosOptions.Scheme, configured.AuthenticationScheme);
        Assert.False(configured.Allows(Principal(protocol: "Kerberos")));
        Assert.True(configured.Allows(Principal(protocol: ProxyKerberosOptions.Scheme)));
    }
}
