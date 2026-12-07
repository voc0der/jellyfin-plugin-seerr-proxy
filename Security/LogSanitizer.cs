using System.Globalization;
using System.Text;

namespace Jellyfin.Plugin.SeerrProxy.Security;

/// <summary>
/// Renders caller-supplied and upstream-supplied values safe to write into a log line.
/// </summary>
/// <remarks>
/// Defence in depth, not the primary control. <see cref="ApiAllowlist"/> already
/// constrains every forwarded path segment to a conservative character set. This exists
/// so an audit line stays un-forgeable on its own terms: a log statement should not
/// depend on a validator declared in a different file to keep an attacker from
/// injecting a second line into the log (CWE-117). It also covers values this plugin
/// does not control at all, such as error text returned by Seerr.
/// </remarks>
public static class LogSanitizer
{
    /// <summary>
    /// Longest value written to a log line.
    /// </summary>
    private const int MaxLoggedLength = 256;

    private const string EmptyPlaceholder = "(empty)";
    private const string TruncationMarker = "...";
    private const char ReplacementCharacter = '?';

    /// <summary>
    /// Returns a value that cannot alter the structure of the log line carrying it.
    /// </summary>
    /// <param name="value">The untrusted value.</param>
    /// <returns>
    /// The value with control and format characters replaced and its length bounded, or
    /// a placeholder when it is null or empty.
    /// </returns>
    public static string ForLog(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return EmptyPlaceholder;
        }

        var bounded = value.Length <= MaxLoggedLength
            ? value
            : value[..MaxLoggedLength] + TruncationMarker;

        // Judged a code point at a time, not a UTF-16 unit at a time. A format character
        // outside the Basic Multilingual Plane, such as the tag characters U+E0000 to
        // U+E007F that can hide text inside a line, is a surrogate pair in UTF-16, and a
        // pattern over units sees only two surrogates and lets it through. A lone
        // surrogate, which is no character at all, comes out as U+FFFD.
        var sanitized = new StringBuilder(bounded.Length);
        Span<char> units = stackalloc char[2];
        foreach (var rune in bounded.EnumerateRunes())
        {
            if (IsUnsafeForLog(rune))
            {
                sanitized.Append(ReplacementCharacter);
            }
            else
            {
                // The rune's own UTF-16 units, without a string or a box per character.
                sanitized.Append(units[..rune.EncodeToUtf16(units)]);
            }
        }

        return sanitized.ToString();
    }

    /// <summary>
    /// Whether a character can forge a log entry or disguise one.
    /// </summary>
    /// <remarks>
    /// <c>Cc</c> covers carriage returns and newlines, which start a new entry;
    /// <c>Cf</c> covers bidi overrides and invisible tag characters, which reorder or hide
    /// what an existing one says. <c>Zl</c> and <c>Zp</c> are added because U+2028 and
    /// U+2029 are neither, yet .NET's own <c>ReplaceLineEndings</c> and many log viewers
    /// do break lines on them.
    /// <para>
    /// Deliberately not the whole <c>C</c> group, which would also take private-use
    /// characters. Emoji and other characters outside the Basic Multilingual Plane are
    /// judged as the characters they are, so they survive intact.
    /// </para>
    /// </remarks>
    private static bool IsUnsafeForLog(Rune rune)
    {
        return Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control
            or UnicodeCategory.Format
            or UnicodeCategory.LineSeparator
            or UnicodeCategory.ParagraphSeparator;
    }
}
