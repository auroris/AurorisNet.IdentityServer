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
        /// Whether an entry lies below a container, comparing the two distinguished names part by part without
        /// regard to case or to spaces around the commas. An escaped comma does not end a part.
        /// </summary>
        /// <param name="distinguishedName">The entry's distinguished name.</param>
        /// <param name="containerName">The container's distinguished name.</param>
        public static bool IsBelow(string? distinguishedName, string containerName)
        {
            List<string> entry = Parts(distinguishedName), container = Parts(containerName);
            if (container.Count == 0 || entry.Count <= container.Count) return false;
            for (int i = 1; i <= container.Count; i++)
                if (!entry[^i].Equals(container[^i], StringComparison.OrdinalIgnoreCase)) return false;
            return true;
        }

        private static List<string> Parts(string? distinguishedName)
        {
            var parts = new List<string>();
            int start = 0;
            for (int i = 0; i < (distinguishedName?.Length ?? 0); i++)
            {
                if (distinguishedName![i] == '\\') i++;
                else if (distinguishedName[i] == ',')
                {
                    parts.Add(Part(distinguishedName[start..i]));
                    start = i + 1;
                }
            }
            if (!string.IsNullOrWhiteSpace(distinguishedName)) parts.Add(Part(distinguishedName[start..]));
            return parts;

            static string Part(string text)
            {
                int equals = text.IndexOf('=');
                return equals < 0 ? text.Trim() : text[..equals].Trim() + "=" + text[(equals + 1)..].Trim();
            }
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