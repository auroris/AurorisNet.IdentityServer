using System;
using System.Collections.Generic;
using System.Text;

namespace ActiveDirectory
{
    /// <summary>
    /// Shared LDAP utility methods used across controllers and AD wrapper classes.
    /// </summary>
    public static class LdapHelper
    {
        /// <summary>
        /// Sanitizes a string for safe use in an LDAP filter expression (<see cref="System.DirectoryServices.DirectorySearcher.Filter"/>)
        /// by escaping all characters that have special meaning in LDAP filter syntax (RFC 4515).
        /// Safe to use with arbitrary, untrusted input.
        /// <para>
        /// The backslash replacement is performed first to prevent double-escaping any of the
        /// subsequently inserted escape sequences.
        /// </para>
        /// </summary>
        /// <param name="value">The raw, untrusted input string (e.g. from a query parameter or user form field).</param>
        /// <returns>
        /// A copy of <paramref name="value"/> with all RFC 4515 special characters escaped,
        /// or an empty string if <paramref name="value"/> is <c>null</c>.
        /// </returns>
        public static string CleanLDAPString(string? value)
        {
            if (value == null) return "";
            value = value.Trim().Trim((char)0);
            value = value.Replace("\\", "\\5c"); // must be first to avoid double-escaping
            value = value.Replace("*", "\\2a");
            value = value.Replace("(", "\\28");
            value = value.Replace(")", "\\29");
            value = value.Replace("\0", "\\00");
            return value;
        }

        /// <summary>
        /// Extracts and unescapes the common name (<c>CN=...</c>) from ONLY the first RDN component
        /// of an RFC 4514 distinguished name (e.g. <c>CN=Smith\, John,CN=Users,DC=example,DC=com</c>
        /// returns <c>Smith, John</c>). Returns <c>null</c> when the first RDN is not a <c>CN</c>
        /// attribute, so parent containers such as <c>CN=Users</c> or <c>CN=Builtin</c> are never returned.
        /// </summary>
        /// <param name="distinguishedName">An LDAP distinguished name.</param>
        public static string? ExtractCommonName(string? distinguishedName)
        {
            if (string.IsNullOrEmpty(distinguishedName)) return null;
            int equals = distinguishedName.IndexOf('=');
            if (equals < 0 || !distinguishedName.AsSpan(0, equals).Trim().Equals("CN", StringComparison.OrdinalIgnoreCase))
                return null;

            // RFC 4514: a backslash escapes the next character, or introduces two hex digits of a
            // UTF-8 byte; an unescaped comma or plus ends the first RDN component.
            var value = new StringBuilder();
            var utf8 = new List<byte>();
            for (int i = equals + 1; i < distinguishedName.Length; i++)
            {
                char c = distinguishedName[i];
                if (c == '\\' && i + 2 < distinguishedName.Length
                    && char.IsAsciiHexDigit(distinguishedName[i + 1]) && char.IsAsciiHexDigit(distinguishedName[i + 2]))
                {
                    utf8.Add(Convert.ToByte(distinguishedName.Substring(i + 1, 2), 16));
                    i += 2;
                    continue;
                }

                FlushUtf8(value, utf8);
                if (c == '\\' && i + 1 < distinguishedName.Length)
                {
                    value.Append(distinguishedName[++i]);
                    continue;
                }
                if (c == ',' || c == '+') break;
                value.Append(c);
            }
            FlushUtf8(value, utf8);

            string name = value.ToString().Trim();
            return name.Length > 0 ? name : null;
        }

        private static void FlushUtf8(StringBuilder value, List<byte> utf8)
        {
            if (utf8.Count == 0) return;
            value.Append(Encoding.UTF8.GetString(utf8.ToArray()));
            utf8.Clear();
        }
    }
}