#nullable enable

using System.Globalization;
using System.Text;
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Logging;

internal sealed partial class DnsServerLoggerProvider
{
    private static string RenderPlainEntry(
        DateTimeOffset timestamp,
        LogLevel logLevel,
        string categoryName,
        EventId eventId,
        List<ScopeEntry> scopeEntries,
        string message,
        string? exceptionString)
    {
        var sb = new StringBuilder(256);
        sb.Append(timestamp.ToString("yyyy-MM-dd HH:mm:ss.fff ", CultureInfo.InvariantCulture));
        sb.Append(FormatLogLevel(logLevel));
        sb.Append(": ");
        sb.Append(categoryName);
        sb.Append('[');
        sb.Append(eventId.Id);
        sb.Append(']');
        sb.AppendLine();

        foreach (ScopeEntry scope in scopeEntries)
        {
            sb.Append("      => ");
            sb.AppendLine(scope.Rendered);
        }

        if (!string.IsNullOrEmpty(message))
        {
            sb.Append("      ");
            sb.AppendLine(message);
        }

        if (exceptionString is not null)
        {
            sb.Append("      ");
            sb.AppendLine(exceptionString);
        }

        return sb.ToString();
    }

    private static string RenderColoredEntry(
        DateTimeOffset timestamp,
        LogLevel logLevel,
        string categoryName,
        EventId eventId,
        List<ScopeEntry> scopeEntries,
        List<KeyValuePair<string, object?>>? statePairs,
        string message,
        string? exceptionString)
    {
        var sb = new StringBuilder(384);

        sb.Append(AnsiDim);
        sb.Append(timestamp.ToString("yyyy-MM-dd HH:mm:ss.fff ", CultureInfo.InvariantCulture));
        sb.Append(GetLevelColor(logLevel));
        sb.Append(FormatLogLevel(logLevel));
        sb.Append(AnsiDim);
        sb.Append(": ");

        int lastDot = categoryName.LastIndexOf('.');
        if (lastDot >= 0 && lastDot < categoryName.Length - 1)
        {
            sb.Append(categoryName.AsSpan(0, lastDot + 1));
            sb.Append(AnsiReset);
            sb.Append(AnsiBold);
            sb.Append(categoryName.AsSpan(lastDot + 1));
            sb.Append(AnsiReset);
        }
        else
        {
            sb.Append(AnsiReset);
            sb.Append(AnsiBold);
            sb.Append(categoryName);
            sb.Append(AnsiReset);
        }

        sb.Append(AnsiDim);
        sb.Append('[');
        sb.Append(eventId.Id);
        sb.Append(']');
        sb.Append(AnsiReset);
        sb.AppendLine();

        foreach (ScopeEntry scope in scopeEntries)
        {
            sb.Append(AnsiDim);
            sb.Append("      => ");
            sb.Append(AnsiReset);

            var scopePairs = scope.RawScope as IEnumerable<KeyValuePair<string, object?>>;
            AppendColorizedStructuredText(sb, scope.Rendered, scopePairs, baseColor: AnsiReset, isScope: true);
            sb.Append(AnsiReset);
            sb.AppendLine();
        }

        if (!string.IsNullOrEmpty(message))
        {
            string messageBaseColor = logLevel switch
            {
                LogLevel.Trace => AnsiDim,
                LogLevel.Warning => AnsiYellow,
                LogLevel.Error or LogLevel.Critical => AnsiRed,
                _ => AnsiReset
            };

            sb.Append("      ");
            sb.Append(messageBaseColor);
            AppendColorizedStructuredText(sb, message, statePairs, messageBaseColor, isScope: false);
            sb.Append(AnsiReset);
            sb.AppendLine();
        }

        if (exceptionString is not null)
        {
            sb.Append("      ");
            AppendColorizedException(sb, exceptionString);
            sb.Append(AnsiReset);
            sb.AppendLine();
        }

        return sb.ToString();
    }

    private static void AppendColorizedStructuredText(
        StringBuilder sb,
        string text,
        IEnumerable<KeyValuePair<string, object?>>? pairs,
        string baseColor,
        bool isScope)
    {
        List<(string Key, string Value)>? paramValues = ExtractParamValues(pairs);

        int i = 0;
        while (i < text.Length)
        {
            if ((i == 0 || !IsWordChar(text[i - 1])) && char.IsLetter(text[i]))
            {
                int keyEnd = i + 1;
                while (keyEnd < text.Length && IsKeyChar(text[keyEnd]))
                {
                    keyEnd++;
                }

                bool isEqualsKv = keyEnd < text.Length &&
                                  text[keyEnd] == '=' &&
                                  (keyEnd + 1 >= text.Length || (text[keyEnd + 1] != '=' && text[keyEnd + 1] != '>'));
                bool isColonSpaceKv = isScope &&
                                      keyEnd + 1 < text.Length &&
                                      text[keyEnd] == ':' &&
                                      text[keyEnd + 1] == ' ';

                if (isEqualsKv || isColonSpaceKv)
                {
                    string key = text[i..keyEnd];
                    int sepLen = isColonSpaceKv ? 2 : 1;
                    int valStart = keyEnd + sepLen;
                    int valEnd = ScanValueEnd(text, valStart);

                    sb.Append(AnsiCyan);
                    sb.Append(text.AsSpan(i, keyEnd - i));
                    sb.Append(AnsiDim);
                    sb.Append(text.AsSpan(keyEnd, sepLen));

                    if (valEnd > valStart)
                    {
                        string val = text[valStart..valEnd];
                        sb.Append(GetValueColor(key, val, baseColor));
                        sb.Append(val);
                    }

                    sb.Append(baseColor);
                    i = valEnd;
                    continue;
                }
            }

            if (paramValues is not null && (i == 0 || !IsWordChar(text[i - 1])))
            {
                bool matchedParam = false;
                ReadOnlySpan<char> remaining = text.AsSpan(i);
                foreach ((string key, string val) in paramValues)
                {
                    if (remaining.StartsWith(val, StringComparison.Ordinal))
                    {
                        int afterIdx = i + val.Length;
                        if (afterIdx == text.Length || !IsWordChar(text[afterIdx]))
                        {
                            sb.Append(GetValueColor(key, val, baseColor));
                            sb.Append(val);
                            sb.Append(baseColor);
                            i = afterIdx;
                            matchedParam = true;
                            break;
                        }
                    }
                }

                if (matchedParam)
                {
                    continue;
                }
            }

            if (i == 0 || !IsWordChar(text[i - 1]))
            {
                int tokEnd = i;
                while (tokEnd < text.Length && IsTokenChar(text[tokEnd]))
                {
                    tokEnd++;
                }

                if (tokEnd > i)
                {
                    ReadOnlySpan<char> token = text.AsSpan(i, tokEnd - i);
                    string? tokenColor = GetStandaloneTokenColor(token);
                    if (tokenColor is not null)
                    {
                        sb.Append(tokenColor);
                        sb.Append(token);
                        sb.Append(baseColor);
                        i = tokEnd;
                        continue;
                    }
                }
            }

            char ch = text[i];
            if (baseColor == AnsiReset && ch is ',' or ';' or '|' or '(' or ')' or '[' or ']')
            {
                sb.Append(AnsiDim);
                sb.Append(ch);
                sb.Append(AnsiReset);
            }
            else
            {
                sb.Append(ch);
            }

            i++;
        }
    }

    private static void AppendColorizedException(StringBuilder sb, string exceptionText)
    {
        int start = 0;
        while (start < exceptionText.Length)
        {
            int newlineIdx = exceptionText.IndexOf('\n', start);
            int lineEnd = newlineIdx >= 0 ? newlineIdx + 1 : exceptionText.Length;
            ReadOnlySpan<char> line = exceptionText.AsSpan(start, lineEnd - start);

            ReadOnlySpan<char> trimmed = line.TrimStart();
            bool isStackFrame = trimmed.StartsWith("at ", StringComparison.Ordinal) ||
                                trimmed.StartsWith("--- End of ", StringComparison.Ordinal);

            sb.Append(isStackFrame ? AnsiDim : AnsiRed);
            sb.Append(line);
            start = lineEnd;
        }
    }

    private static List<(string Key, string Value)>? ExtractParamValues(IEnumerable<KeyValuePair<string, object?>>? pairs)
    {
        if (pairs is null)
        {
            return null;
        }

        List<(string Key, string Value)>? list = null;
        foreach (KeyValuePair<string, object?> kvp in pairs)
        {
            if (string.Equals(kvp.Key, "{OriginalFormat}", StringComparison.Ordinal))
            {
                continue;
            }

            string? val = kvp.Value switch
            {
                null => null,
                string s => s,
                IFormattable f => f.ToString(null, CultureInfo.InvariantCulture),
                _ => kvp.Value.ToString()
            };

            if (string.IsNullOrWhiteSpace(val))
            {
                continue;
            }

            list ??= new List<(string Key, string Value)>(6);
            list.Add((kvp.Key, val));
        }

        if (list is { Count: > 1 })
        {
            list.Sort(static (a, b) => b.Value.Length.CompareTo(a.Value.Length));
        }

        return list;
    }

    private static int ScanValueEnd(string text, int start)
    {
        if (start >= text.Length)
        {
            return start;
        }

        char first = text[start];
        if (first is '\'' or '"')
        {
            int idx = start + 1;
            while (idx < text.Length)
            {
                if (text[idx] == '\\' && idx + 1 < text.Length)
                {
                    idx += 2;
                    continue;
                }
                if (text[idx] == first)
                {
                    return idx + 1;
                }
                idx++;
            }
            return text.Length;
        }

        if (first == '[')
        {
            int depth = 1;
            int idx = start + 1;
            while (idx < text.Length && depth > 0)
            {
                if (text[idx] == '[') depth++;
                else if (text[idx] == ']') depth--;
                idx++;
            }
            return idx;
        }

        int end = start;
        while (end < text.Length)
        {
            char c = text[end];
            if (char.IsWhiteSpace(c) || c is ',' or ')' or ']' or ';' or '|')
            {
                break;
            }
            end++;
        }

        return end;
    }

    private static string GetValueColor(string? key, string value, string fallbackColor)
    {
        if (string.Equals(key, "ScopeType", StringComparison.OrdinalIgnoreCase))
        {
            if (string.Equals(value, "Request", StringComparison.OrdinalIgnoreCase))
            {
                return AnsiBoldCyan;
            }
            if (string.Equals(value, "Internal", StringComparison.OrdinalIgnoreCase))
            {
                return AnsiBoldMagenta;
            }
        }

        string? tokenColor = GetStandaloneTokenColor(value);
        if (tokenColor is not null)
        {
            return tokenColor;
        }

        if (string.Equals(key, "QType", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(key, "RecordType", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(key, "Type", StringComparison.OrdinalIgnoreCase))
        {
            return AnsiMagenta;
        }

        return fallbackColor == AnsiReset ? AnsiBold : fallbackColor;
    }

    private static string? GetStandaloneTokenColor(ReadOnlySpan<char> token)
    {
        if (token.IsEmpty)
        {
            return null;
        }

        if (token.Equals("NOERROR", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("CACHE_HIT", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("CacheHit", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("SECURE", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("VALID", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("true", StringComparison.OrdinalIgnoreCase))
        {
            return AnsiGreen;
        }

        if (token.Equals("NXDOMAIN", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("NODATA", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("CACHE_MISS", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("CacheMiss", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("INSECURE", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("TIMEOUT", StringComparison.OrdinalIgnoreCase))
        {
            return AnsiYellow;
        }

        if (token.Equals("SERVFAIL", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("REFUSED", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("FORMERR", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("BOGUS", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("FAILED", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("false", StringComparison.OrdinalIgnoreCase))
        {
            return AnsiRed;
        }

        if (token.Equals("AAAA", StringComparison.Ordinal) ||
            token.Equals("CNAME", StringComparison.Ordinal) ||
            token.Equals("DNSKEY", StringComparison.Ordinal) ||
            token.Equals("RRSIG", StringComparison.Ordinal) ||
            token.Equals("HTTPS", StringComparison.Ordinal) ||
            token.Equals("SVCB", StringComparison.Ordinal) ||
            token.Equals("TXT", StringComparison.Ordinal) ||
            token.Equals("SOA", StringComparison.Ordinal) ||
            token.Equals("PTR", StringComparison.Ordinal) ||
            token.Equals("SRV", StringComparison.Ordinal) ||
            token.Equals("MX", StringComparison.Ordinal) ||
            token.Equals("NS", StringComparison.Ordinal) ||
            token.Equals("DS", StringComparison.Ordinal))
        {
            return AnsiMagenta;
        }

        if (IsNumericOrDurationOrIp(token))
        {
            return AnsiYellow;
        }

        return null;
    }

    private static bool IsNumericOrDurationOrIp(ReadOnlySpan<char> token)
    {
        if (token.IsEmpty || !char.IsAsciiDigit(token[0]))
        {
            return false;
        }

        ReadOnlySpan<char> body = token;
        if (body.EndsWith("ms", StringComparison.Ordinal))
        {
            body = body[..^2];
        }
        else if (body.Length > 1 && body[^1] is 's' or 'm' or 'h')
        {
            body = body[..^1];
        }

        if (body.IsEmpty)
        {
            return false;
        }

        foreach (char c in body)
        {
            if (!char.IsAsciiDigit(c) && c != '.')
            {
                return false;
            }
        }

        return char.IsAsciiDigit(body[^1]);
    }

    private static bool IsWordChar(char c) => char.IsLetterOrDigit(c) || c is '_' or '-';
    private static bool IsKeyChar(char c) => char.IsLetterOrDigit(c) || c is '_' or '.' or '-';
    private static bool IsTokenChar(char c) => char.IsLetterOrDigit(c) || c is '_' or '.' or '-';

    private static string FormatLogLevel(LogLevel level) => level switch
    {
        LogLevel.Trace => "trce",
        LogLevel.Debug => "dbug",
        LogLevel.Information => "info",
        LogLevel.Warning => "warn",
        LogLevel.Error => "fail",
        LogLevel.Critical => "crit",
        _ => "none"
    };

    private static string GetLevelColor(LogLevel level) => level switch
    {
        LogLevel.Trace => AnsiDim,
        LogLevel.Debug => AnsiCyan,
        LogLevel.Information => AnsiGreen,
        LogLevel.Warning => AnsiYellow,
        LogLevel.Error => AnsiRed,
        LogLevel.Critical => AnsiCriticalBadge,
        _ => AnsiReset
    };
}
