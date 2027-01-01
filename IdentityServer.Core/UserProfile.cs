using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Claims;
using ActiveDirectory;

namespace IdentityServer;

/// <summary>Directory-independent facts used to issue tokens. Subject must survive account renames.</summary>
public sealed record UserProfile
{
    public required string Subject { get; init; }
    public required string Username { get; init; }
    public required string AccountName { get; init; }
    public required string DisplayName { get; init; }
    public string Email { get; init; } = "";
    public string GivenName { get; init; } = "";
    public string Surname { get; init; } = "";
    public string TelephoneNumber { get; init; } = "";
    public IReadOnlyList<string> Groups { get; init; } = Array.Empty<string>();
    public bool IsLocal { get; init; }
}

/// <summary>Resolves an already authenticated identity; never authenticates a supplied username.</summary>
public interface IUserProfileProvider
{
    UserProfile GetProfile(ClaimsPrincipal principal, bool includeGroups);
}

/// <summary>Directory policy refuses this authenticated identity. Denies access; not a server fault.</summary>
internal sealed class DirectoryIdentityException(string message) : InvalidOperationException(message);

/// <summary>Resolves Windows domain accounts using process credentials and handles local accounts without directory access.</summary>
[SupportedOSPlatform("windows")]
internal sealed class WindowsUserProfileProvider : IUserProfileProvider
{
    private readonly Func<string, string, ADUser> _resolveUser;
    private readonly string _groupBaseDn;

    /// <param name="groupBaseDn">The container a group must lie below to count, or empty for groups anywhere.</param>
    public WindowsUserProfileProvider(string groupBaseDn = "") : this(null, groupBaseDn) { }

    internal WindowsUserProfileProvider(Func<string, string, ADUser>? resolveUser, string groupBaseDn = "")
    {
        _resolveUser = resolveUser ?? ResolveActiveDirectoryUser;
        _groupBaseDn = groupBaseDn;
    }

    public UserProfile GetProfile(ClaimsPrincipal principal, bool includeGroups)
    {
        if (principal.Identity?.IsAuthenticated != true)
            throw new DirectoryIdentityException("An authenticated Windows identity is required.");
        string account = principal.Identity.Name ?? throw new DirectoryIdentityException("The authenticated account has no name.");
        string subject = principal.FindFirst(ClaimTypes.PrimarySid)?.Value
            ?? throw new DirectoryIdentityException("The authenticated Windows account has no primary SID.");
        try
        {
            _ = LdapUserProfileProvider.SidFromString(subject);
        }
        catch (InvalidOperationException ex)
        {
            throw new DirectoryIdentityException(ex.Message);
        }

        string username = ExtractUserName(account);
        if (principal.HasClaim(ClaimTypes.GroupSid, "S-1-5-113"))
            return new() { Subject = subject, Username = username, AccountName = account, DisplayName = username, IsLocal = true };

        using var user = _resolveUser(subject, account);
        if (string.IsNullOrEmpty(user.Sid) || !string.Equals(user.Sid, subject, StringComparison.OrdinalIgnoreCase))
            throw new DirectoryIdentityException("The resolved Active Directory account SID does not match the authenticated Windows identity.");

        string resolvedUsername = !string.IsNullOrWhiteSpace(user.Username) ? user.Username : username;
        string displayName = !string.IsNullOrWhiteSpace(user.DisplayName) ? user.DisplayName
            : !string.IsNullOrWhiteSpace(user.Name) ? user.Name
            : !string.IsNullOrWhiteSpace(user.Username) ? user.Username
            : username;

        return new()
        {
            Subject = subject,
            Username = resolvedUsername,
            AccountName = account,
            DisplayName = displayName,
            Email = user.Email,
            GivenName = user.GivenName,
            Surname = user.Surname,
            TelephoneNumber = user.TelephoneNumber,
            Groups = includeGroups ? GroupNames(user) : Array.Empty<string>()
        };
    }

    private IReadOnlyList<string> GroupNames(ADUser user) => _groupBaseDn.Length == 0
        ? user.GroupsCommonName
        : [.. user.Groups.Where(group => LdapHelper.IsBelow(group, _groupBaseDn)).Select(LdapHelper.ExtractCommonName).OfType<string>()];

    private static string ExtractUserName(string account)
    {
        int slash = account.IndexOf('\\');
        if (slash >= 0) return account[(slash + 1)..];
        int at = account.IndexOf('@');
        if (at > 0) return account[..at];
        return account;
    }

    private static ADUser ResolveActiveDirectoryUser(string subject, string account)
    {
        string sidPath = $"LDAP://<SID={subject}>";
        ADUser? bySid = null;
        try
        {
            bySid = new ADUser(sidPath);
            _ = bySid.Get.NativeObject;
            return bySid;
        }
        catch (Exception ex) when (ex is COMException or InvalidOperationException)
        {
            bySid?.Dispose();
        }

        if (!account.Contains('\\') && account.LastIndexOf('@') is int at && at > 0 && at < account.Length - 1)
        {
            string domain = account[(at + 1)..];
            if (!domain.Any(c => c is ':' or '/' or '@' or '\\' or '\0' || char.IsWhiteSpace(c)))
            {
                var domainUpnSearch = new DirectorySearch($"LDAP://{domain}", ADObject.ObjectClass.User);
                domainUpnSearch.PropertiesToSearch.Add("userPrincipalName", account);
                domainUpnSearch.PropertiesToLoad.Add(ADProperties.CommonName);
                if (domainUpnSearch.FindOneEntry() is { } domainEntry)
                    return new ADUser(domainEntry);
            }

            var defaultUpnSearch = new DirectorySearch(null, ADObject.ObjectClass.User);
            defaultUpnSearch.PropertiesToSearch.Add("userPrincipalName", account);
            defaultUpnSearch.PropertiesToLoad.Add(ADProperties.CommonName);
            if (defaultUpnSearch.FindOneEntry() is { } defaultEntry)
                return new ADUser(defaultEntry);

            throw new InvalidOperationException($"User '{account}' was not found in Active Directory.");
        }

        return new ADUser(account);
    }
}
