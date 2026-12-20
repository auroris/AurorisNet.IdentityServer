using ActiveDirectory;
using Microsoft.Extensions.Logging.Abstractions;
using System.Runtime.InteropServices;

namespace IdentityServer.Directory.Tests;

/// <summary>
/// <see cref="ActiveDirectoryLookup"/> without a domain: requests are validated before anything is
/// sent to the directory, and a directory that cannot be reached surfaces as
/// <see cref="DirectoryUnavailableException"/> rather than a COM error.
/// </summary>
public class ActiveDirectoryLookupTests
{
    private static ActiveDirectoryLookup Lookup(DirectoryOptions? options = null) =>
        new(new StaticOptionsMonitor<DirectoryOptions>(options ?? new DirectoryOptions()), NullLogger<ActiveDirectoryLookup>.Instance);

    [Fact]
    public void DefaultPeopleSearch_OnlyRequiresAnEnabledPersonAccount()
    {
        DirectorySearch search = Lookup().CreatePeopleSearch(new DirectoryOptions(), [], DirectoryScope.Local, includeDisabled: false);

        Assert.Equal("&(objectCategory=person)(!(userAccountControl:1.2.840.113556.1.4.803:=2))", search.AdditionalFilter);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ApplicationFilter_IsAppliedAndPrefetchedOnlyForFilteredSearches(bool includeDisabled)
    {
        var lookup = new ActiveDirectoryLookup(new StaticOptionsMonitor<DirectoryOptions>(new()), userFilter: new StaffFilter());

        DirectorySearch search = lookup.CreatePeopleSearch(new DirectoryOptions(), [], DirectoryScope.Local, includeDisabled);

        Assert.Equal(!includeDisabled, search.PropertiesToLoad.Contains("employeeType"));
        Assert.Equal(includeDisabled
            ? "&(objectCategory=person)"
            : "&(objectCategory=person)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(employeeType=staff)", search.AdditionalFilter);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CallerFilter_ReplacesTheRegisteredOne_AndAppliesEvenWithIncludeDisabled(bool includeDisabled)
    {
        var lookup = new ActiveDirectoryLookup(new StaticOptionsMonitor<DirectoryOptions>(new()), userFilter: new StaffFilter());

        DirectorySearch search = lookup.CreatePeopleSearch(new DirectoryOptions(), [], DirectoryScope.Local, includeDisabled, filter: new NamedFilter());

        Assert.Contains("extensionAttribute1", search.PropertiesToLoad);
        Assert.DoesNotContain("employeeType", search.PropertiesToLoad);
        Assert.Equal(includeDisabled
            ? "&(objectCategory=person)(givenName=*)"
            : "&(objectCategory=person)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(givenName=*)", search.AdditionalFilter);
    }

    [Fact]
    public void CallerFilter_WithDisplayNameMode_SearchesOnlyTheDisplayName()
    {
        DirectorySearch search = Lookup().CreatePeopleSearch(new DirectoryOptions(), ["Smith*"], DirectoryScope.Global, includeDisabled: false,
            filter: new NamedFilter(), mode: DirectorySearchMode.DisplayName);

        Assert.Contains("extensionAttribute1", search.PropertiesToLoad);
        Assert.Contains("(givenName=*)", search.AdditionalFilter);
        Assert.Contains(@"(displayName=*Smith\2a*)", search.AdditionalFilter);
        Assert.DoesNotContain(ADProperties.User.SamAccountName, search.AdditionalFilter);
        Assert.DoesNotContain(ADProperties.User.EmployeeID, search.AdditionalFilter);

        DirectorySearch normal = Lookup().CreatePeopleSearch(new DirectoryOptions(), ["Smith"], DirectoryScope.Local, includeDisabled: false);
        Assert.DoesNotContain("(givenName=*)", normal.AdditionalFilter);
        Assert.DoesNotContain("extensionAttribute1", normal.PropertiesToLoad);
        Assert.Contains(ADProperties.User.SamAccountName, normal.AdditionalFilter);
    }

    [Fact]
    public void DefaultPeopleSearch_FetchesTheFieldsOfDirectoryUser()
    {
        DirectorySearch search = Lookup().CreatePeopleSearch(new DirectoryOptions(), [], DirectoryScope.Global, includeDisabled: false);

        // A field the search does not ask for reads as empty on every result, with no error to show for it.
        string[] fields =
        [
            "objectSid", "cn", "distinguishedName", "userAccountControl", "sAMAccountName", "displayName", "givenName", "sn", "mail",
            "telephoneNumber", "mobile", "facsimileTelephoneNumber", "physicalDeliveryOfficeName", "title", "department", "employeeID",
        ];
        Assert.All(fields, field => Assert.Contains(field, search.PropertiesToLoad));
    }

    [Fact]
    public void Attributes_AreNullWhenNoneWereRequested()
    {
        using var user = new ADUser();

        Assert.Null(ActiveDirectoryLookup.AttributesOf(user, null));
        Assert.Null(ActiveDirectoryLookup.AttributesOf(user, []));
    }

    [Fact]
    public void Attributes_HoldRequestedValues_TrimmedAndKeyedIgnoringCase()
    {
        using var user = new ADUser();
        user.SetCachedProperty("extensionAttribute1", " A-1 ");
        user.SetCachedProperty("extensionAttribute2", "   ");

        var attributes = ActiveDirectoryLookup.AttributesOf(user, ["extensionAttribute1", "EXTENSIONATTRIBUTE1", " ", "extensionAttribute2", "missing"]);

        Assert.NotNull(attributes);
        var only = Assert.Single(attributes);
        Assert.Equal("extensionAttribute1", only.Key);
        Assert.Equal("A-1", only.Value);
        Assert.Equal("A-1", attributes["EXTENSIONATTRIBUTE1"]);

        // Asking for attributes that have no value gives an empty set, which differs from not asking.
        var none = ActiveDirectoryLookup.AttributesOf(user, ["missing"]);
        Assert.NotNull(none);
        Assert.Empty(none);
    }

    private sealed class StaffFilter : IDirectoryUserFilter
    {
        public IReadOnlyList<string> AdditionalProperties => ["employeeType"];
        public string LdapFilter => "(employeeType=staff)";
        public bool IsIncluded(ADUser user) => user.GetProperty("employeeType") == "staff";
    }

    private sealed class NamedFilter : IDirectoryUserFilter
    {
        public IReadOnlyList<string> AdditionalProperties => ["extensionAttribute1"];
        public string LdapFilter => "(givenName=*)";
        public bool IsIncluded(ADUser user) => true;
    }

    [Theory]
    [InlineData("j smith")]
    [InlineData("")]
    [InlineData("  ")]
    public async Task GlobalSearch_IsValidatedBeforeTheDirectoryIsAsked(string query)
    {
        await Assert.ThrowsAsync<DirectoryQueryException>(() => Lookup().SearchUsersAsync(query, scope: DirectoryScope.Global, cancellationToken: TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task GroupSearch_NeedsATerm()
    {
        await Assert.ThrowsAsync<DirectoryQueryException>(() => Lookup().SearchGroupsAsync("  ", cancellationToken: TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData("not an id")]
    [InlineData("*")]
    [InlineData("S-1-5-21-x")]
    public async Task UserLookup_RefusesMalformedIds(string id)
    {
        await Assert.ThrowsAsync<DirectoryQueryException>(() => Lookup().FindUserAsync(id, TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<DirectoryQueryException>(() => Lookup().GetUserGroupsAsync(id, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task GroupLookup_RefusesAccountNames()
    {
        await Assert.ThrowsAsync<DirectoryQueryException>(() => Lookup().FindGroupAsync(@"EXAMPLE\Directory Admins", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task GroupListing_NeedsAGroup()
    {
        await Assert.ThrowsAsync<DirectoryQueryException>(() => Lookup().ListGroupMembersAsync(" ", cancellationToken: TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task GroupListing_IsValidatedBeforeTheDirectoryIsAsked()
    {
        // The longest accepted name, then one character more.
        string longName = new('g', DirectoryQuery.MaxQueryLength + 1);
        var tooLong = await Assert.ThrowsAsync<DirectoryQueryException>(() => Lookup().ListGroupMembersAsync(longName, cancellationToken: TestContext.Current.CancellationToken));
        Assert.Contains("256", tooLong.Message);

        // A listing across the whole directory may have no search term, but not one that is too short.
        await Assert.ThrowsAsync<DirectoryQueryException>(() => Lookup().ListGroupMembersAsync("Staff", query: "j", scope: DirectoryScope.Global, cancellationToken: TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Cancellation_IsHonouredBeforeTheQuery()
    {
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Lookup().SearchUsersAsync("smith", cancellationToken: cancelled.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Lookup().FindUserAsync("S-1-5-21-1-2-3-1001", cancelled.Token));
    }

    [Theory]
    [InlineData(DirectoryScope.Local, "local people search using Directory:UserRoot (")]
    [InlineData(DirectoryScope.Global, "global people search using Directory:UserRootGlobal (")]
    public async Task UnreachableDirectory_ReportsTheSearchAndItsSetting(DirectoryScope scope, string expectedContext)
    {
        // .invalid never resolves (RFC 2606), so on Windows this fails the same way on and off a domain.
        const string root = "LDAP://directory.invalid/DC=directory,DC=invalid";
        var options = new DirectoryOptions { UserRoot = root, UserRootGlobal = root };

        var failure = await Assert.ThrowsAsync<DirectoryUnavailableException>(() => Lookup(options).SearchUsersAsync("smith", scope: scope, cancellationToken: TestContext.Current.CancellationToken));

        // On Windows the directory was asked and did not answer. Elsewhere System.DirectoryServices
        // refuses to run before any directory is named, so there this proves only that a lookup that
        // cannot run is reported with the search and its setting.
        if (OperatingSystem.IsWindows())
            Assert.IsAssignableFrom<COMException>(failure.InnerException);
        else
            Assert.IsType<PlatformNotSupportedException>(failure.InnerException);
        Assert.Contains(expectedContext, failure.Message);
        Assert.Contains($"0x{failure.InnerException!.HResult:X8}", failure.Message);
        Assert.DoesNotContain("smith", failure.Message);
    }

    [Theory]
    [InlineData(0x8007202B, "A referral was returned from the server.", "can reach the referred domain")]
    [InlineData(0x80072030, "There is no such object on the server.", "search base exists")]
    [InlineData(0x80070005, "Access is denied.", "has read access to the directory objects")]
    [InlineData(0x8007203A, "The server is not operational.", "Check domain controller connectivity")]
    public void FailureDetailPreservesTheWindowsErrorAndExplainsWhatToCheck(uint code, string message, string advice)
    {
        var cause = new COMException(message, unchecked((int)code));
        var failure = ActiveDirectoryLookup.DescribeFailure(cause, "global people search", "Directory:UserRootGlobal");

        Assert.Same(cause, failure.InnerException);
        Assert.Contains($"global people search using Directory:UserRootGlobal (0x{code:X8})", failure.Message);
        Assert.Contains(cause.Message, failure.Message);
        Assert.Contains(advice, failure.Message);
    }

    [Fact]
    public void FailureDetailWithoutASearchBase_NamesThePurposeAlone()
    {
        var failure = ActiveDirectoryLookup.DescribeFailure(new InvalidOperationException("The directory returned an unexpected type."), "directory lookup", null);

        Assert.Contains("during directory lookup (0x", failure.Message);
        Assert.DoesNotContain(" using ", failure.Message);
    }
}
