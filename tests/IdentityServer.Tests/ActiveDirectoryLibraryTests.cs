using ActiveDirectory;

namespace IdentityServer.Tests;

/// <summary>The parts of the Active Directory library that need no directory: escaping, identifiers and cached attribute reads.</summary>
public sealed class ActiveDirectoryLibraryTests
{
    [Theory]
    [InlineData(null, "")]
    [InlineData("", "")]
    [InlineData("  smith  ", "smith")]
    [InlineData("Zo\u00eb", "Zo\u00eb")]
    [InlineData("(cn=*)", "\\28cn=\\2a\\29")]
    [InlineData("a\\*b", "a\\5c\\2ab")]
    [InlineData("a\0b", "a\\00b")]
    [InlineData("smith\0\0", "smith")]
    public void CleanLDAPString_EscapesFilterSyntax_AndTrimsTheValue(string? value, string expected)
    {
        Assert.Equal(expected, LdapHelper.CleanLDAPString(value));
    }

    [Fact]
    public void ADGuid_KeepsTheDirectoryByteOrder_InLowerCaseHex()
    {
        byte[] stored = new Guid("d0b6f8d2-3c4e-4f5a-8b9c-0d1e2f3a4b5c").ToByteArray();
        var guid = new ADGuid(stored);

        // This is the text an LDAP://<GUID=...> path takes, which is not how .NET prints the same GUID.
        Assert.Equal("d2f8b6d04e3c5a4f8b9c0d1e2f3a4b5c", guid.ToString());
        Assert.Equal(guid.ToString(), guid.Guid);
        Assert.Equal(guid.ToString(), ADGuid.Convert(stored));

        Assert.Equal(stored, new ADGuid("D2F8B6D04E3C5A4F8B9C0D1E2F3A4B5C").Bytes);
        Assert.Equal(stored, ADGuid.Convert(guid.ToString()));
        Assert.Throws<FormatException>(() => new ADGuid("not-hexadecimal-text"));
    }

    [Fact]
    public void ADGuid_WithoutBytes_IsEmptyText()
    {
        var guid = new ADGuid();

        Assert.Null(guid.Bytes);
        Assert.Null(guid.ToByteArray());
        Assert.Equal("", guid.ToString());
    }

    [Theory]
    [InlineData(512, false, false)]
    [InlineData(514, true, false)]
    [InlineData(66048, false, true)]
    [InlineData(66050, true, true)]
    public void AccountFlags_AreReadFromUserAccountControl(int userAccountControl, bool disabled, bool passwordNeverExpires)
    {
        using var user = new ADUser();
        user.SetCachedProperty(ADProperties.UserAccountControl, userAccountControl);

        Assert.Equal(disabled, user.IsDisabled);
        Assert.Equal(passwordNeverExpires, user.PasswordNeverExpires);
        Assert.False(user.IsLockedOut);
        Assert.False(user.SmartCardRequired);
    }

    [Fact]
    public void AccountWithoutUserAccountControl_ReadsAsEnabled()
    {
        using var user = new ADUser();
        user.SetCachedProperty(ADProperties.CommonName, "Alice");

        Assert.Null(user.GetInt32(ADProperties.UserAccountControl));
        Assert.False(user.IsDisabled);
    }

    [Fact]
    public void CachedEntry_ReadsAnAttributeItDoesNotHoldAsAbsent()
    {
        using var user = new ADUser();
        user.SetCachedProperty(ADProperties.CommonName, "Alice");
        user.SetCachedProperty(ADProperties.MemberOf, "CN=Staff,DC=example,DC=com", "CN=Readers,DC=example,DC=com");
        user.SetCachedProperty(ADProperties.User.SamAccountName);

        Assert.Equal("Alice", user.Name);
        Assert.Equal("Alice", user.GetProperty("CN"));
        Assert.Equal(["CN=Staff,DC=example,DC=com", "CN=Readers,DC=example,DC=com"], user.Groups);
        Assert.Equal("", user.Email);
        Assert.Equal("", user.Username);
        Assert.Empty(user.GetList(ADProperties.User.Email));
        Assert.Null(user.GetBytes(ADProperties.ObjectSid));
        Assert.Null(user.GetInt64(ADProperties.User.PasswordLastSet));
        Assert.True(user.GetBool("msExchHideFromAddressLists", defaultValue: true));
        Assert.Null(user.ADGuid.Bytes);
    }

    [Fact]
    public void UnboundEntry_RefusesReadsInsteadOfReturningEmptyValues()
    {
        using var user = new ADUser();

        Assert.Throws<InvalidOperationException>(() => user.Name);
        Assert.Throws<InvalidOperationException>(() => user.IsDisabled);
        Assert.Throws<InvalidOperationException>(() => user.Bind());
    }

    [Fact]
    public void FileTimes_TreatZeroAndTheLargestValueAsNever()
    {
        using var user = new ADUser();
        user.SetCachedProperty(ADProperties.User.PasswordLastSet, 0L);
        user.SetCachedProperty(ADProperties.User.AccountExpires, long.MaxValue);
        user.SetCachedProperty(ADProperties.User.LastLogonTimestamp, 133537680000000000L);

        Assert.Null(user.PasswordLastSet);
        Assert.Null(user.AccountExpires);
        Assert.Equal(new DateTime(2024, 3, 1, 12, 0, 0, DateTimeKind.Utc), user.LastLogonTimestamp);
        Assert.Equal(DateTimeKind.Utc, user.LastLogonTimestamp!.Value.Kind);
    }

    [Fact]
    public void LargeIntegers_AcceptBothIntegerWidthsADirectoryReturns()
    {
        using var user = new ADUser();
        user.SetCachedProperty("usnChanged", 42);
        user.SetCachedProperty("usnCreated", 9_000_000_000L);
        user.SetCachedProperty("description", "not a number");

        Assert.Equal(42L, user.GetInt64("usnChanged"));
        Assert.Equal(9_000_000_000L, user.GetInt64("usnCreated"));
        Assert.Null(user.GetInt64("description"));
        Assert.Null(user.GetInt32("description"));
    }
}
