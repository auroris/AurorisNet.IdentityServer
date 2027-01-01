using System.Security.Claims;
using System.Security.Principal;
using System.Text.RegularExpressions;
using ActiveDirectory;
using Microsoft.Extensions.Configuration;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace IdentityServer.Tests;

public sealed class IdentityProviderTests
{
    internal static IConfiguration Configuration(params (string Key, string? Value)[] values) =>
        new ConfigurationBuilder().AddInMemoryCollection(values.ToDictionary(p => p.Key, p => p.Value)).Build();

    internal static IConfiguration LdapConfiguration(string provider = "FreeIpa", params (string Key, string? Value)[] overrides)
    {
        var values = new Dictionary<string, string?>
        {
            ["IdentityServer:Directory:Provider"] = provider,
            ["IdentityServer:Directory:Server"] = "ldaps://directory.example.com",
            ["IdentityServer:Directory:BaseDn"] = "dc=example,dc=com",
            ["IdentityServer:Directory:Realm"] = "EXAMPLE.COM"
        };
        foreach (var (key, value) in overrides) values[key] = value;
        return new ConfigurationBuilder().AddInMemoryCollection(values).Build();
    }

    internal static ClaimsPrincipal Principal(string name = "alice@EXAMPLE.COM", string protocol = "Kerberos") =>
        new(new GenericIdentity(name, protocol));

    [Fact]
    public void Windows_DefaultsNeedNoNewSettings_AndContinueAcceptingNtlm()
    {
        var options = IdentityProviderOptions.Read(Configuration(), isWindows: true);
        Assert.Equal(DirectoryProvider.Windows, options.Provider);
        Assert.Equal(BrowserAuthenticationMode.Negotiate, options.Authentication);
        Assert.True(options.Allows(Principal("MACHINE\\alice", "NTLM")));
    }

    [Fact]
    public void LinuxWithoutDirectory_FailsWithActionableConfigurationError()
    {
        var error = Assert.Throws<InvalidOperationException>(() => IdentityProviderOptions.Read(Configuration(), isWindows: false));
        Assert.Contains("IdentityServer:Directory:Server", error.Message);
    }

    [Theory]
    [InlineData("ActiveDirectory", false, "Kerberos")]
    [InlineData("SambaAd", false, "Kerberos")]
    [InlineData("ActiveDirectory", true, "Negotiate")]
    [InlineData("SambaAd", true, "Negotiate")]
    [InlineData("FreeIpa", true, "Kerberos")]
    [InlineData("FreeIpa", false, "Kerberos")]
    public void AutoSelectsAuthenticationFromPlatformAndProvider(string provider, bool windows, string expected)
    {
        var options = IdentityProviderOptions.Read(LdapConfiguration(provider), windows);
        Assert.Equal(expected, options.Authentication.ToString());
    }

    [Fact]
    public void ServerWithAutoProvider_SelectsPortableAdEvenOnWindows()
    {
        var options = IdentityProviderOptions.Read(LdapConfiguration("Auto"), isWindows: true);
        Assert.Equal(DirectoryProvider.ActiveDirectory, options.Provider);
    }

    [Theory]
    [InlineData("IdentityServer:Directory:Provider", "FreeIpaa", "IdentityServer:Directory:Provider")]
    [InlineData("IdentityServer:Directory:Provider", "3", "IdentityServer:Directory:Provider")]
    [InlineData("IdentityServer:Directory:Provider", "Windows", "LDAP settings")]
    [InlineData("IdentityServer:Authentication:Mode", "Kerbeross", "IdentityServer:Authentication:Mode")]
    [InlineData("IdentityServer:Authentication:Mode", "Negotiate", "IdentityServer:Authentication:Mode")]
    [InlineData("IdentityServer:Directory:Server", "ldap://user:password@host", "IdentityServer:Directory:Server")]
    [InlineData("IdentityServer:Directory:Server", "https://host", "IdentityServer:Directory:Server")]
    [InlineData("IdentityServer:Directory:Server", "ldaps://host/dc=example", "IdentityServer:Directory:Server")]
    [InlineData("IdentityServer:Directory:Server", "ldaps://host?scope=sub", "IdentityServer:Directory:Server")]
    [InlineData("IdentityServer:Directory:Server", "ldap://host:0", "IdentityServer:Directory:Server")]
    [InlineData("IdentityServer:Directory:BaseDn", "", "IdentityServer:Directory:BaseDn")]
    [InlineData("IdentityServer:Directory:Realm", "", "IdentityServer:Directory:Realm")]
    [InlineData("IdentityServer:Directory:Realm", "EXAMPLE.COM@OTHER.COM", "IdentityServer:Directory:Realm")]
    [InlineData("IdentityServer:Directory:Realm", "EXAMPLE COM", "IdentityServer:Directory:Realm")]
    [InlineData("IdentityServer:Directory:Realm", "EXAMPLE\\COM", "IdentityServer:Directory:Realm")]
    [InlineData("IdentityServer:Directory:BindDn", "uid=reader,dc=example", "BindPassword")]
    [InlineData("IdentityServer:Directory:BindPassword", "secret", "IdentityServer:Directory:BindDn")]
    [InlineData("IdentityServer:Directory:TimeoutSeconds", "0", "IdentityServer:Directory:TimeoutSeconds")]
    [InlineData("IdentityServer:Directory:TimeoutSeconds", "121", "IdentityServer:Directory:TimeoutSeconds")]
    [InlineData("IdentityServer:Directory:UserBaseDn", "", "IdentityServer:Directory:UserBaseDn")]
    [InlineData("IdentityServer:Directory:GroupBaseDn", " ", "IdentityServer:Directory:GroupBaseDn")]
    [InlineData("IdentityServer:Directory:NetbiosDomain", " \t", "IdentityServer:Directory:NetbiosDomain")]
    public void InvalidConfiguration_FailsInsteadOfFallingBack(string key, string value, string named)
    {
        var error = Assert.Throws<InvalidOperationException>(() => IdentityProviderOptions.Read(LdapConfiguration("FreeIpa", (key, value)), isWindows: true));
        // The message must name what to correct, which also shows that the intended rule refused the value.
        Assert.Contains(named, error.Message);
    }

    [Theory]
    [InlineData("1")]
    [InlineData("120")]
    public void DirectoryTimeout_AcceptsItsBounds(string seconds)
    {
        var options = IdentityProviderOptions.Read(LdapConfiguration("FreeIpa", ("IdentityServer:Directory:TimeoutSeconds", seconds)));
        Assert.Equal(int.Parse(seconds), options.TimeoutSeconds);
    }

    [Fact]
    public void ExplicitWindowsProvider_OffWindows_FailsAtStartup()
    {
        var error = Assert.Throws<InvalidOperationException>(() => IdentityProviderOptions.Read(
            Configuration(("IdentityServer:Directory:Provider", "Windows")), isWindows: false));
        Assert.Contains("requires Windows", error.Message);
    }

    [Theory]
    [InlineData("Server", "ldaps://directory.example.com:636")]
    [InlineData("BindDn", "cn=reader,dc=example,dc=com")]
    [InlineData("UserBaseDn", "ou=People,dc=example,dc=com")]
    [InlineData("GroupBaseDn", "ou=Groups,dc=example,dc=com")]
    [InlineData("NetbiosDomain", "EXAMPLE")]
    public void DirectoryNamesAreTrimmed_ButBindPasswordIsNot(string key, string value)
    {
        var options = IdentityProviderOptions.Read(LdapConfiguration("ActiveDirectory",
            ("IdentityServer:Directory:BindDn", "uid=reader,dc=example,dc=com"),
            ("IdentityServer:Directory:BindPassword", " pass word "),
            ("IdentityServer:Directory:" + key, " " + value + " \t")));
        string? actual = key switch
        {
            "Server" => options.Server!.OriginalString, "BindDn" => options.BindDn, "UserBaseDn" => options.UserBaseDn,
            "GroupBaseDn" => options.GroupBaseDn, _ => options.NetbiosDomain
        };
        Assert.Equal(value, actual);
        Assert.Equal(" pass word ", options.BindPassword);
    }

    [Theory]
    [InlineData("Kerberos", true)]
    [InlineData("NTLM", false)]
    [InlineData("Negotiate", false)]
    [InlineData("", false)]
    public void RequiredKerberos_RejectsOtherAndUnspecifiedProtocols(string protocol, bool accepted)
    {
        var options = IdentityProviderOptions.Read(LdapConfiguration());
        Assert.Equal(accepted, options.Allows(Principal(protocol: protocol)));
        Assert.False(options.Allows(new ClaimsPrincipal(new ClaimsIdentity())));
    }

    [Fact]
    public void WindowsLocalAccount_StillUsesItsSid_AndSkipsDirectoryReads()
    {
        if (!OperatingSystem.IsWindows()) Assert.Skip("Windows provider requires Windows.");
        var identity = new ClaimsIdentity([
            new Claim(ClaimTypes.Name, "MACHINE\\alice"),
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1-2-3-1001"),
            new Claim(ClaimTypes.GroupSid, "S-1-5-113")], "NTLM");
        var user = new WindowsUserProfileProvider().GetProfile(new(identity), includeGroups: true);
        Assert.True(user.IsLocal);
        Assert.Equal("S-1-5-21-1-2-3-1001", user.Subject);
        Assert.Equal("alice", user.Username);
        Assert.Empty(user.Groups);
        var claims = ProfileClaims.Create(user, [Scopes.OpenId, Scopes.Email, Scopes.Profile, Scopes.Roles], []);
        Assert.Equal("S-1-5-21-1-2-3-1001@localhost", claims.FindFirst(ClaimTypes.Email)?.Value);
        Assert.Equal("MACHINE\\alice", claims.FindFirst(ClaimTypes.WindowsAccountName)?.Value);

        // A recycled or colliding username with a different SID gets a distinct synthetic email.
        var secondIdentity = new ClaimsIdentity([
            new Claim(ClaimTypes.Name, "OTHERMACHINE\\alice"),
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1-2-3-2002"),
            new Claim(ClaimTypes.GroupSid, "S-1-5-113")], "NTLM");
        var secondUser = new WindowsUserProfileProvider().GetProfile(new(secondIdentity), includeGroups: false);
        var secondClaims = ProfileClaims.Create(secondUser, [Scopes.OpenId, Scopes.Email], []);
        Assert.Equal("S-1-5-21-1-2-3-2002@localhost", secondClaims.FindFirst(ClaimTypes.Email)?.Value);
        Assert.NotEqual(claims.FindFirst(ClaimTypes.Email)?.Value, secondClaims.FindFirst(ClaimTypes.Email)?.Value);
    }

    [Fact]
    public void GroupsCommonName_ExtractsAndUnescapesOnlyTheFirstCnRdn_IgnoringParentContainers()
    {
        using var user = new ADUser();
        user.SetCachedProperty(ADProperties.MemberOf,
            "CN=Domain Users,CN=Users,DC=example,DC=com",
            "CN=Administrators,CN=Builtin,DC=example,DC=com",
            "CN=Ops\\, Tier 1,OU=Groups,DC=example,DC=com",
            "cn=App\\+Devs,OU=Groups,DC=example,DC=com",
            "CN=Quote\\\"Slash\\\\End,CN=Users,DC=example,DC=com",
            "CN=Ren\\C3\\A9 Team,CN=Users,DC=example,DC=com",
            "OU=NotACnGroup,CN=Users,DC=example,DC=com");

        Assert.Equal(
            [
                "Domain Users",
                "Administrators",
                "Ops, Tier 1",
                "App+Devs",
                "Quote\"Slash\\End",
                "René Team"
            ],
            user.GroupsCommonName);
        Assert.DoesNotContain("Users", user.GroupsCommonName);
        Assert.DoesNotContain("Builtin", user.GroupsCommonName);
    }

    [Theory]
    [InlineData("CN=Readers,OU=App,OU=Groups,DC=example,DC=com", "OU=Groups,DC=example,DC=com", true)]
    [InlineData("cn=Readers, ou=groups , dc=EXAMPLE,dc=com", "OU=Groups,DC=example, DC=com", true)]
    [InlineData("CN=Readers,OU=Other,DC=example,DC=com", "OU=Groups,DC=example,DC=com", false)]
    [InlineData("CN=Readers\\,OU=Groups,DC=example,DC=com", "OU=Groups,DC=example,DC=com", false)]
    [InlineData("CN=Readers,OU=My Groups,DC=example,DC=com", "Groups,DC=example,DC=com", false)]
    [InlineData("OU=Groups,DC=example,DC=com", "OU=Groups,DC=example,DC=com", false)]
    [InlineData("CN=Readers,DC=example,DC=com", "", false)]
    [InlineData(null, "DC=com", false)]
    public void IsBelow_ComparesWholePartsOfTheName(string? entry, string container, bool below)
        => Assert.Equal(below, LdapHelper.IsBelow(entry, container));

    [Fact]
    public void WindowsDirectory_AcceptsAGroupContainer_AndNoOtherLdapSetting()
    {
        const string key = "IdentityServer:Directory:GroupBaseDn";
        Assert.Equal("", IdentityProviderOptions.Read(Configuration(), isWindows: true).GroupBaseDn);
        var options = IdentityProviderOptions.Read(Configuration((key, " OU=Groups,DC=example,DC=com ")), isWindows: true);
        Assert.Equal(DirectoryProvider.Windows, options.Provider);
        Assert.Equal("OU=Groups,DC=example,DC=com", options.GroupBaseDn);
        foreach (string invalid in new[] { " ", "Groups" })
            Assert.Contains(key, Assert.Throws<InvalidOperationException>(() => IdentityProviderOptions.Read(Configuration((key, invalid)), isWindows: true)).Message);
        Assert.Throws<InvalidOperationException>(() => IdentityProviderOptions.Read(
            Configuration((key, "DC=com"), ("IdentityServer:Directory:UserBaseDn", "DC=com")), isWindows: true));
    }

    [Fact]
    public void WindowsUserProfileProvider_CountsOnlyGroupsBelowTheConfiguredContainer()
    {
        if (!OperatingSystem.IsWindows()) Assert.Skip("Windows provider requires Windows.");
        const string sid = "S-1-5-21-10-20-30-1001";
        ADUser Resolve(string resolvedSid, string account)
        {
            var user = new ADUser();
            user.SetCachedProperty(ADProperties.ObjectSid, LdapUserProfileProvider.SidFromString(sid));
            user.SetCachedProperty(ADProperties.User.SamAccountName, "alice");
            user.SetCachedProperty(ADProperties.MemberOf,
                "CN=App Editors,OU=Groups,DC=example,DC=com", "CN=App Owners,OU=Elsewhere,DC=example,DC=com");
            return user;
        }
        var principal = new ClaimsPrincipal(new ClaimsIdentity([new(ClaimTypes.Name, "EXAMPLE\\alice"), new(ClaimTypes.PrimarySid, sid)], "Kerberos"));
        Assert.Equal(["App Editors"], new WindowsUserProfileProvider(Resolve, "ou=groups,dc=example,dc=com").GetProfile(principal, true).Groups);
        Assert.Equal(["App Editors", "App Owners"], new WindowsUserProfileProvider(Resolve).GetProfile(principal, true).Groups);
    }

    [Theory]
    [InlineData("\\alice")]
    [InlineData("DOMAIN\\")]
    [InlineData("DOM1\\DOM2\\alice")]
    [InlineData("evil:389\\alice")]
    [InlineData("evil/ou\\alice")]
    [InlineData("user@evil\\alice")]
    [InlineData("DOM\0AIN\\alice")]
    [InlineData("DOM AIN\\alice")]
    [InlineData(" DOMAIN\\alice")]
    [InlineData("prefixLDAP://evil\\alice")]
    public void AdUserConstructor_RejectsMalformedDomainUserNamesBeforeConnecting(string malformed)
    {
        Assert.Throws<ArgumentException>(() => new ADUser(malformed));
    }

    [Fact]
    public void WindowsUserProfileProvider_ResolvesKerberosUpnByPrimarySid_AndFallsBackDisplayName()
    {
        if (!OperatingSystem.IsWindows()) Assert.Skip("Windows provider requires Windows.");
        const string sid = "S-1-5-21-10-20-30-1001";
        string? capturedSid = null;
        string? capturedAccount = null;

        var provider = new WindowsUserProfileProvider((resolvedSid, resolvedAccount) =>
        {
            capturedSid = resolvedSid;
            capturedAccount = resolvedAccount;
            var adUser = new ADUser();
            adUser.SetCachedProperty(ADProperties.ObjectSid, LdapUserProfileProvider.SidFromString(sid));
            adUser.SetCachedProperty(ADProperties.User.SamAccountName, "alice");
            adUser.SetCachedProperty(ADProperties.CommonName, "Alice CommonName");
            adUser.SetCachedProperty(ADProperties.MemberOf, "CN=App Editors,CN=Users,DC=corp,DC=example,DC=com");
            return adUser;
        });

        var identity = new ClaimsIdentity([
            new Claim(ClaimTypes.Name, "alice@corp.example.com"),
            new Claim(ClaimTypes.PrimarySid, sid)], "Kerberos");
        var profile = provider.GetProfile(new(identity), includeGroups: true);

        Assert.Equal(sid, capturedSid);
        Assert.Equal("alice@corp.example.com", capturedAccount);
        Assert.Equal(sid, profile.Subject);
        Assert.Equal("alice", profile.Username);
        Assert.Equal("alice@corp.example.com", profile.AccountName);
        Assert.Equal("Alice CommonName", profile.DisplayName);
        Assert.Equal(["App Editors"], profile.Groups);

        // Falls back further to Username, then principal username when both DisplayName and Name (cn) are empty.
        var usernameFallbackProvider = new WindowsUserProfileProvider((_, _) =>
        {
            var adUser = new ADUser();
            adUser.SetCachedProperty(ADProperties.ObjectSid, LdapUserProfileProvider.SidFromString(sid));
            adUser.SetCachedProperty(ADProperties.User.SamAccountName, "alice.sam");
            return adUser;
        });
        Assert.Equal("alice.sam", usernameFallbackProvider.GetProfile(new(identity), includeGroups: false).DisplayName);

        var principalFallbackProvider = new WindowsUserProfileProvider((_, _) =>
        {
            var adUser = new ADUser();
            adUser.SetCachedProperty(ADProperties.ObjectSid, LdapUserProfileProvider.SidFromString(sid));
            return adUser;
        });
        Assert.Equal("alice", principalFallbackProvider.GetProfile(new(identity), includeGroups: false).DisplayName);

        var missingSid = new WindowsUserProfileProvider((_, _) =>
        {
            var user = new ADUser();
            user.SetCachedProperty(ADProperties.User.SamAccountName, "alice.sam");
            return user;
        });
        Assert.Throws<DirectoryIdentityException>(() => missingSid.GetProfile(new(identity), includeGroups: false));

        // Malformed SID is rejected as a directory policy failure before resolving.
        var badSidIdentity = new ClaimsIdentity([
            new Claim(ClaimTypes.Name, "alice@corp.example.com"),
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-not-a-sid>/../")], "Kerberos");
        Assert.Throws<DirectoryIdentityException>(() => provider.GetProfile(new(badSidIdentity), includeGroups: false));
    }

    [Fact]
    public void WindowsUserProfileProvider_RefusesADirectoryAccountWithAnotherSid()
    {
        if (!OperatingSystem.IsWindows()) Assert.Skip("Windows provider requires Windows.");
        var provider = new WindowsUserProfileProvider((_, _) =>
        {
            // A name lookup that lands on another account, as a recycled user name does.
            var user = new ADUser();
            user.SetCachedProperty(ADProperties.ObjectSid, LdapUserProfileProvider.SidFromString("S-1-5-21-10-20-30-2002"));
            user.SetCachedProperty(ADProperties.User.SamAccountName, "alice");
            user.SetCachedProperty(ADProperties.User.Email, "other.alice@example.com");
            return user;
        });
        var identity = new ClaimsIdentity([
            new Claim(ClaimTypes.Name, "CORP\\alice"),
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-10-20-30-1001")], "Kerberos");

        var error = Assert.Throws<DirectoryIdentityException>(() => provider.GetProfile(new(identity), includeGroups: false));
        Assert.Contains("does not match", error.Message);
    }

    [Fact]
    public void WindowsUserProfileProvider_RequiresAnAuthenticatedPrincipalWithAPrimarySid()
    {
        if (!OperatingSystem.IsWindows()) Assert.Skip("Windows provider requires Windows.");
        var provider = new WindowsUserProfileProvider((_, _) => throw new Exception("The directory must not be read"));

        var unauthenticated = new ClaimsIdentity([
            new Claim(ClaimTypes.Name, "CORP\\alice"),
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-10-20-30-1001")]);
        Assert.Throws<DirectoryIdentityException>(() => provider.GetProfile(new(unauthenticated), includeGroups: false));

        var withoutSid = new ClaimsIdentity([new Claim(ClaimTypes.Name, "CORP\\alice")], "Kerberos");
        var error = Assert.Throws<DirectoryIdentityException>(() => provider.GetProfile(new(withoutSid), includeGroups: false));
        Assert.Contains("primary SID", error.Message);
    }

    [Fact]
    public void SyntheticEmail_UsesASafeSubjectAsIs_AndADigestOfAnyOther()
    {
        Assert.Equal("S-1-5-21-1-2-3-1001@localhost", ProfileClaims.SynthesizeLocalEmail("S-1-5-21-1-2-3-1001"));
        Assert.Equal("81f8a447-5bdd-4f57-9e35-678912302922@localhost", ProfileClaims.SynthesizeLocalEmail(" 81f8a447-5bdd-4f57-9e35-678912302922 "));

        // A subject that could change the address is replaced by its SHA-256, so it stays one local part
        // and the same subject keeps the same address from one release to the next.
        Assert.Equal("dc0879453dee40f5288a8991045286c29ac19bbd15d5be61516a02945e3e21f2@localhost", ProfileClaims.SynthesizeLocalEmail("alice@evil.example"));
        Assert.Equal("20d880d2eaa36b880e5e46cca97b3507ec658deea7ff5c898e80352c0b4c002b@localhost", ProfileClaims.SynthesizeLocalEmail("Zo\u00eb Smith"));
        Assert.NotEqual(ProfileClaims.SynthesizeLocalEmail("alice@evil.example"), ProfileClaims.SynthesizeLocalEmail("alice@evil.example."));
    }

    [Fact]
    public void Claims_FillAMissingEmailFromTheSubject_AndRefuseAProfileWithoutOne()
    {
        var profile = new UserProfile { Subject = "stable-id", Username = "alice", AccountName = "alice@EXAMPLE.COM", DisplayName = "Alice", Email = " " };
        var claims = ProfileClaims.Create(profile, [Scopes.OpenId, Scopes.Email], []);
        Assert.Equal("stable-id@localhost", claims.FindFirst(ClaimTypes.Email)?.Value);

        Assert.Throws<InvalidOperationException>(() => ProfileClaims.Create(profile with { Subject = " " }, [Scopes.OpenId], []));
    }

    [Fact]
    public void ProfileScope_AddsNameAndPhoneClaimsOnlyWhenTheDirectoryHasThem()
    {
        var profile = new UserProfile
        {
            Subject = "stable-id", Username = "alice", AccountName = "EXAMPLE\\alice", DisplayName = "Alice",
            GivenName = "Alice", TelephoneNumber = "555-0100"
        };
        var claims = ProfileClaims.Create(profile, [Scopes.OpenId, Scopes.Profile], []);
        Assert.Equal("EXAMPLE\\alice", claims.FindFirst(ClaimTypes.WindowsAccountName)?.Value);
        Assert.Equal("Alice", claims.FindFirst(ClaimTypes.GivenName)?.Value);
        Assert.Equal("555-0100", claims.FindFirst(ClaimTypes.HomePhone)?.Value);
        Assert.Null(claims.FindFirst(ClaimTypes.Surname));
        Assert.Null(claims.FindFirst(ClaimTypes.Email));

        // The same facts stay out of a token whose application did not ask for the profile.
        var withoutProfile = ProfileClaims.Create(profile, [Scopes.OpenId, Scopes.Email], []);
        Assert.Null(withoutProfile.FindFirst(ClaimTypes.WindowsAccountName));
        Assert.Null(withoutProfile.FindFirst(ClaimTypes.GivenName));
        Assert.Null(withoutProfile.FindFirst(ClaimTypes.HomePhone));
    }

    [Fact]
    public void Claims_RespectScopesAndGroupAllowlist_WithoutChangingClaimNames()
    {
        var profile = new UserProfile
        {
            Subject = "stable-id", Username = "alice", AccountName = "alice@EXAMPLE.COM", DisplayName = "Alice",
            Email = "alice@example.com", Groups = ["App Readers", "Domain Admins", "App Readers"], GivenName = "Alice"
        };
        var minimal = ProfileClaims.Create(profile, [Scopes.OpenId], [new Regex("^App ")]);
        Assert.Equal(2, minimal.Claims.Count());
        var full = ProfileClaims.Create(profile, [Scopes.OpenId, Scopes.Email, Scopes.Profile, Scopes.Roles], [new Regex("^App ")]);
        Assert.Equal("stable-id", full.FindFirst(Claims.Subject)?.Value);
        Assert.Equal("alice@example.com", full.FindFirst(ClaimTypes.Email)?.Value);
        Assert.Equal("App Readers", Assert.Single(full.FindAll(ClaimTypes.Role)).Value);
    }
}
