using System.Security.Claims;
using static IdentityServer.Tests.IdentityProviderTests;

namespace IdentityServer.Tests;

public sealed class LdapProfileTests
{
    [Theory]
    [InlineData("alice@OTHER.COM")]
    [InlineData("alice")]
    [InlineData("OTHER\\alice")]
    [InlineData("host/server@EXAMPLE.COM")]
    public void UntrustedOrAmbiguousPrincipal_NeverOpensLdap(string name)
    {
        var options = IdentityProviderOptions.Read(LdapConfiguration());
        var provider = new LdapUserProfileProvider(options, () => throw new Exception("LDAP must not be opened"));
        Assert.Throws<DirectoryIdentityException>(() => provider.GetProfile(Principal(name), true));
    }

    [Fact]
    public void RealmMismatch_IsAPolicyRejection()
    {
        var provider = new LdapUserProfileProvider(IdentityProviderOptions.Read(LdapConfiguration("ActiveDirectory")),
            () => throw new Exception("LDAP must not be opened"));
        var error = Assert.Throws<DirectoryIdentityException>(() => provider.GetProfile(Principal("alice@OTHER.COM"), true));
        Assert.Contains("IdentityServer:Directory:Realm", error.Message);
    }

    [Fact]
    public void LdapFilterEscapesUserInputWithoutTrimming()
    {
        var provider = new LdapUserProfileProvider(IdentityProviderOptions.Read(LdapConfiguration()));
        string filter = provider.UserFilter(Principal("a*)(uid=*)@EXAMPLE.COM"));
        Assert.Equal("(&(objectClass=posixAccount)(krbPrincipalName=a\\2a\\29\\28uid=\\2a\\29@EXAMPLE.COM))", filter);
        Assert.Equal(" a\\00\\5c\\c3\\a9 ", LdapUserProfileProvider.Escape(" a\0\\é "));
    }

    [Fact]
    public void AdFilterEscapesUserInput()
    {
        var provider = new LdapUserProfileProvider(IdentityProviderOptions.Read(LdapConfiguration("ActiveDirectory")));
        string filter = provider.UserFilter(Principal("a*)(uid=*)@EXAMPLE.COM"));
        Assert.Equal("(&(objectCategory=person)(objectClass=user)(|(userPrincipalName=a\\2a\\29\\28uid=\\2a\\29@EXAMPLE.COM)(sAMAccountName=a\\2a\\29\\28uid=\\2a\\29)))", filter);
    }

    [Fact]
    public void AdDomainName_IsAcceptedOnlyForTheConfiguredNetbiosDomain()
    {
        var options = IdentityProviderOptions.Read(LdapConfiguration("ActiveDirectory", ("IdentityServer:Directory:NetbiosDomain", "EXAMPLE")));
        var ldap = new FakeLdap([AdUser("CN=Alice,OU=People,DC=example,DC=com")], []);
        var user = new LdapUserProfileProvider(options, () => ldap).GetProfile(Principal("example\\alice"), false);
        Assert.Equal("(&(objectCategory=person)(objectClass=user)(|(userPrincipalName=example\\5calice)(sAMAccountName=alice)))", ldap.Filters[0]);
        Assert.Equal("EXAMPLE\\alice", user.AccountName);

        // A Kerberos principal of the realm is reported under the same Windows-style name.
        var kerberos = new FakeLdap([AdUser("CN=Alice,OU=People,DC=example,DC=com")], []);
        Assert.Equal("EXAMPLE\\alice", new LdapUserProfileProvider(options, () => kerberos).GetProfile(Principal(), false).AccountName);

        var unopened = new LdapUserProfileProvider(options, () => throw new Exception("LDAP must not be opened"));
        foreach (string name in new[] { "OTHER\\alice", "EXAMPLE\\", "EXAMPLE\\alice\\x", "EXAMPLE\\alice/admin" })
            Assert.Throws<DirectoryIdentityException>(() => unopened.GetProfile(Principal(name), false));

        // FreeIPA has no such names, whatever the setting says.
        var freeIpa = new LdapUserProfileProvider(
            IdentityProviderOptions.Read(LdapConfiguration("FreeIpa", ("IdentityServer:Directory:NetbiosDomain", "EXAMPLE"))),
            () => throw new Exception("LDAP must not be opened"));
        Assert.Throws<DirectoryIdentityException>(() => freeIpa.GetProfile(Principal("EXAMPLE\\alice"), false));
    }

    [Fact]
    public void GroupFilterEscapesTheUsersDistinguishedName()
    {
        var options = IdentityProviderOptions.Read(LdapConfiguration("ActiveDirectory"));
        // The directory returns the name with its own escaping; a parenthesis or backslash in it must not end the filter early.
        var ldap = new FakeLdap([AdUser("CN=Smith\\, Zo\u00eb (Ops),OU=People,DC=example,DC=com")],
            [new("CN=App Readers,DC=example,DC=com", new Dictionary<string, object[]> { ["cn"] = ["App Readers"] })]);
        var user = new LdapUserProfileProvider(options, () => ldap).GetProfile(Principal(), true);
        Assert.Equal("(&(objectClass=group)(member=CN=Smith\\5c, Zo\\c3\\ab \\28Ops\\29,OU=People,DC=example,DC=com))", ldap.Filters[1]);
        Assert.Equal(["App Readers"], user.Groups);
    }

    [Theory]
    [InlineData("Alice Display", "Alice Common", "Alice Display")]
    [InlineData("", "Alice Common", "Alice Common")]
    [InlineData(null, "Alice Common", "Alice Common")]
    [InlineData(null, null, "alice")]
    public void DisplayName_FallsBackToCommonNameThenUsername(string? displayName, string? commonName, string expected)
    {
        var attributes = new Dictionary<string, object[]>
        {
            ["objectSid"] = [LdapUserProfileProvider.SidFromString("S-1-5-21-123-456-789-1001")], ["sAMAccountName"] = ["alice"]
        };
        if (displayName is not null) attributes["displayName"] = [displayName];
        if (commonName is not null) attributes["cn"] = [commonName];
        var ldap = new FakeLdap([new("CN=Alice,OU=People,DC=example,DC=com", attributes)], []);
        var user = new LdapUserProfileProvider(IdentityProviderOptions.Read(LdapConfiguration("ActiveDirectory")), () => ldap).GetProfile(Principal(), false);
        Assert.Equal(expected, user.DisplayName);
    }

    [Fact]
    public void AdEntryWithoutObjectSid_IsAPolicyRejection()
    {
        var ldap = new FakeLdap([new("CN=Alice,OU=People,DC=example,DC=com", new Dictionary<string, object[]> { ["sAMAccountName"] = ["alice"] })], []);
        var provider = new LdapUserProfileProvider(IdentityProviderOptions.Read(LdapConfiguration("ActiveDirectory")), () => ldap);
        Assert.Contains("objectSid", Assert.Throws<DirectoryIdentityException>(() => provider.GetProfile(Principal(), true)).Message);
        Assert.Single(ldap.Filters);
        Assert.True(ldap.Disposed);
    }

    [Theory]
    [InlineData("ActiveDirectory")]
    [InlineData("SambaAd")]
    public void AdProvidersPreserveSid_AndQueryDirectGroupMembers(string providerName)
    {
        var options = IdentityProviderOptions.Read(LdapConfiguration(providerName));
        const string sid = "S-1-5-21-123-456-789-1001";
        var ldap = new FakeLdap([
            new("CN=Alice,OU=People,DC=example,DC=com", new Dictionary<string, object[]>
            {
                ["objectSid"] = [LdapUserProfileProvider.SidFromString(sid)],
                ["sAMAccountName"] = ["alice"], ["displayName"] = ["Alice"], ["mail"] = ["alice@example.com"]
            })], [new("CN=App Readers,DC=example,DC=com", new Dictionary<string, object[]> { ["cn"] = ["App Readers"] })]);
        var user = new LdapUserProfileProvider(options, () => ldap).GetProfile(Principal(), true);
        Assert.Equal(sid, user.Subject);
        Assert.Equal("alice@example.com", user.Email);
        Assert.Equal(["App Readers"], user.Groups);
        Assert.Contains("(userPrincipalName=alice@EXAMPLE.COM)", ldap.Filters[0]);
        Assert.Equal("(&(objectClass=group)(member=CN=Alice,OU=People,DC=example,DC=com))", ldap.Filters[1]);
        Assert.True(ldap.Disposed);
    }

    [Fact]
    public void FreeIpaUsesUuid_AndDoesNotQueryGroupsWithoutRolesScope()
    {
        var options = IdentityProviderOptions.Read(LdapConfiguration());
        var ldap = new FakeLdap([IpaUser()], []);
        var user = new LdapUserProfileProvider(options, () => ldap).GetProfile(Principal(), false);
        Assert.Equal("81f8a447-5bdd-4f57-9e35-678912302922", user.Subject);
        Assert.Equal("alice", user.Username);
        Assert.Equal("alice@EXAMPLE.COM", user.AccountName);
        Assert.Single(ldap.Filters);
        Assert.Equal("cn=users,cn=accounts,dc=example,dc=com", ldap.Bases[0]);
    }

    [Fact]
    public void FreeIpaQueriesOnlyDirectGroupsInItsGroupContainer()
    {
        var options = IdentityProviderOptions.Read(LdapConfiguration());
        var ldap = new FakeLdap([IpaUser()], [new("cn=app,cn=groups,cn=accounts,dc=example,dc=com", new Dictionary<string, object[]> { ["cn"] = ["app"] })]);
        var user = new LdapUserProfileProvider(options, () => ldap).GetProfile(Principal(), true);
        Assert.Equal(["app"], user.Groups);
        Assert.Equal("cn=groups,cn=accounts,dc=example,dc=com", ldap.Bases[1]);
        Assert.Equal("(&(objectClass=groupOfNames)(member=uid=alice,cn=users,cn=accounts,dc=example,dc=com))", ldap.Filters[1]);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    public void MissingOrDuplicateUsers_FailClosed(int count)
    {
        var ldap = new FakeLdap(Enumerable.Repeat(IpaUser(), count).ToArray(), []);
        var provider = new LdapUserProfileProvider(IdentityProviderOptions.Read(LdapConfiguration()), () => ldap);
        var error = Assert.Throws<DirectoryIdentityException>(() => provider.GetProfile(Principal(), true));
        Assert.Contains("exactly one", error.Message);
        Assert.Single(ldap.Filters);
        Assert.True(ldap.Disposed);
    }

    [Fact]
    public void MissingStableIdentifier_IsAPolicyRejection()
    {
        var ldap = new FakeLdap([new("uid=alice,cn=users,cn=accounts,dc=example,dc=com", new Dictionary<string, object[]> { ["uid"] = ["alice"] })], []);
        var provider = new LdapUserProfileProvider(IdentityProviderOptions.Read(LdapConfiguration()), () => ldap);
        Assert.Contains("ipaUniqueID", Assert.Throws<DirectoryIdentityException>(() => provider.GetProfile(Principal(), true)).Message);
    }

    [Fact]
    public void WindowsPrimarySid_IsUsedInsteadOfAnAmbiguousAccountName()
    {
        var principal = Principal("OTHER\\alice");
        ((ClaimsIdentity)principal.Identity!).AddClaim(new(ClaimTypes.PrimarySid, "S-1-5-21-1-2-3-1001"));
        var provider = new LdapUserProfileProvider(IdentityProviderOptions.Read(LdapConfiguration("SambaAd")));
        string filter = provider.UserFilter(principal);
        Assert.Contains("(objectSid=\\01\\05", filter);
        Assert.DoesNotContain("alice", filter);
    }

    [Theory]
    [InlineData("ActiveDirectory", "not-a-sid")]
    [InlineData("ActiveDirectory", "S-1-5-21-4294967296-2-3-1001")]
    [InlineData("SambaAd", "S-1-5-21-1-2-3-")]
    public void MalformedWindowsPrimarySid_IsAPolicyRejection_AndNeverOpensLdap(string providerName, string sid)
    {
        var principal = Principal();
        ((ClaimsIdentity)principal.Identity!).AddClaim(new(ClaimTypes.PrimarySid, sid));
        var provider = new LdapUserProfileProvider(IdentityProviderOptions.Read(LdapConfiguration(providerName)),
            () => throw new Exception("LDAP must not be opened"));

        // A refusal, as in the Windows provider: the sign-in ends in access_denied, not in server_error.
        var error = Assert.Throws<DirectoryIdentityException>(() => provider.GetProfile(principal, true));
        Assert.Contains("primary SID", error.Message);
    }

    [Fact]
    public void SidEncodingMatchesKnownWireFormat_AndRejectsTruncatedInput()
    {
        byte[] sid = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
        Assert.Equal("S-1-5-32-544", LdapUserProfileProvider.SidToString(sid));
        Assert.Equal(sid, LdapUserProfileProvider.SidFromString("S-1-5-32-544"));
        Assert.Throws<InvalidOperationException>(() => LdapUserProfileProvider.SidToString(sid[..^1]));
        Assert.Throws<InvalidOperationException>(() => LdapUserProfileProvider.SidFromString("S-1-5-4294967296"));
    }

    [Theory]
    [InlineData("S-1-5")]
    [InlineData("S-1-5-32-544")]
    [InlineData("S-1-5-21-4294967295-0-1-1001")]
    [InlineData("S-1-281474976710655-1")]
    [InlineData("S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15")]
    public void SidText_SurvivesTheBinaryForm(string sid)
    {
        byte[] bytes = LdapUserProfileProvider.SidFromString(sid);
        Assert.Equal(8 + 4 * (sid.Split('-').Length - 3), bytes.Length);
        Assert.Equal(sid, LdapUserProfileProvider.SidToString(bytes));
    }

    [Theory]
    [InlineData("")]
    [InlineData("S-1")]
    [InlineData("S-2-5-32")]
    [InlineData("S-1-5-x")]
    [InlineData("S-1-5-+5")]
    [InlineData("S-1-5-32-")]
    [InlineData("S-1-5-32 ")]
    [InlineData("S-1-281474976710656-1")]
    [InlineData("S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16")]
    public void MalformedSidText_IsRefused(string sid)
    {
        Assert.Throws<InvalidOperationException>(() => LdapUserProfileProvider.SidFromString(sid));
    }

    [Fact]
    public void MalformedBinarySid_IsRefused()
    {
        byte[] sid = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
        // Another revision, a count that disagrees with the length, and more sub-authorities than a SID can hold.
        Assert.Throws<InvalidOperationException>(() => LdapUserProfileProvider.SidToString([2, .. sid[1..]]));
        Assert.Throws<InvalidOperationException>(() => LdapUserProfileProvider.SidToString([1, 1, .. sid[2..]]));
        Assert.Throws<InvalidOperationException>(() => LdapUserProfileProvider.SidToString([1, 3, .. sid[2..]]));
        Assert.Throws<InvalidOperationException>(() => LdapUserProfileProvider.SidToString([1, 16, .. new byte[6 + 16 * 4]]));
        Assert.Throws<InvalidOperationException>(() => LdapUserProfileProvider.SidToString([]));
    }

    private static LdapEntry AdUser(string distinguishedName) => new(distinguishedName, new Dictionary<string, object[]>
    {
        ["objectSid"] = [LdapUserProfileProvider.SidFromString("S-1-5-21-123-456-789-1001")], ["sAMAccountName"] = ["alice"], ["displayName"] = ["Alice"]
    });

    private static LdapEntry IpaUser() => new("uid=alice,cn=users,cn=accounts,dc=example,dc=com", new Dictionary<string, object[]>
    {
        ["ipaUniqueID"] = ["81f8a447-5bdd-4f57-9e35-678912302922"], ["uid"] = ["alice"], ["cn"] = ["Alice"]
    });

    private sealed class FakeLdap(IReadOnlyList<LdapEntry> users, IReadOnlyList<LdapEntry> groups) : ILdapSearch
    {
        internal List<string> Filters { get; } = [];
        internal List<string> Bases { get; } = [];
        internal bool Disposed { get; private set; }
        public IReadOnlyList<LdapEntry> Search(string searchBase, string filter, string[] attributes, int sizeLimit = 0)
        {
            Filters.Add(filter); Bases.Add(searchBase);
            return Filters.Count == 1 ? users : groups;
        }
        public void Dispose() => Disposed = true;
    }
}
