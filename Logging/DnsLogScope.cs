#nullable enable

using System.Collections;
using System.Text;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Logging;

/// <summary>
/// Structured <see cref="Microsoft.Extensions.Logging.ILogger"/> scope state implementing
/// <see cref="IReadOnlyList{T}"/> for structured log sinks and deterministic <c>Key=Value</c>
/// <see cref="ToString"/> formatting for console log output.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Ensures every log entry emitted inside either a client request scope or an explicit
/// internal background scope prints compact, grep-friendly <c>Key=Value</c> pairs under
/// <c>SimpleConsole</c> while preserving typed structured properties for external logging providers.
/// </para>
/// <para>
/// <b>Contract:</b> Immutable after construction; thread-safe to capture and replay across background workers.
/// </para>
/// </remarks>
internal sealed class DnsLogScope : IReadOnlyList<KeyValuePair<string, object?>>
{
    private readonly KeyValuePair<string, object?>[] _items;
    private readonly string _formatted;

    /// <summary>
    /// Initializes a new <see cref="DnsLogScope"/> from an ordered list of key-value tuples.
    /// </summary>
    /// <param name="entries">Ordered scope attributes; <see langword="null"/> values are rendered as <c>&lt;null&gt;</c>.</param>
    public DnsLogScope(params (string Key, object? Value)[] entries)
    {
        // Copy tuple pairs into an array and pre-build the formatted console string once.
        _items = new KeyValuePair<string, object?>[entries.Length];
        var sb = new StringBuilder();
        for (int i = 0; i < entries.Length; i++)
        {
            _items[i] = new KeyValuePair<string, object?>(entries[i].Key, entries[i].Value);
            if (i > 0) sb.Append(' ');
            sb.Append(entries[i].Key).Append('=').Append(entries[i].Value ?? "<null>");
        }
        _formatted = sb.ToString();
    }

    /// <summary>
    /// Initializes a new <see cref="DnsLogScope"/> from a pre-merged scope property dictionary.
    /// </summary>
    /// <param name="merged">Read-only dictionary containing cumulative scope entries across async frames.</param>
    public DnsLogScope(IReadOnlyDictionary<string, object?> merged)
    {
        // Materialize merged dictionary pairs and pre-render the console string snapshot.
        _items = new KeyValuePair<string, object?>[merged.Count];
        var sb = new StringBuilder();
        int i = 0;
        foreach (KeyValuePair<string, object?> kvp in merged)
        {
            _items[i] = kvp;
            if (i > 0) sb.Append(' ');
            sb.Append(kvp.Key).Append('=').Append(kvp.Value ?? "<null>");
            i++;
        }
        _formatted = sb.ToString();
    }

    /// <summary>
    /// Gets the number of key-value pairs stored in this scope snapshot.
    /// </summary>
    public int Count => _items.Length;

    /// <summary>
    /// Gets the structured scope entry at the specified zero-based index.
    /// </summary>
    /// <param name="index">Zero-based index into the scope entry array.</param>
    /// <returns>The <see cref="KeyValuePair{TKey, TValue}"/> at <paramref name="index"/>.</returns>
    public KeyValuePair<string, object?> this[int index] => _items[index];

    /// <summary>
    /// Returns a strongly-typed enumerator over the structured scope properties.
    /// </summary>
    /// <returns>An enumerator yielding each key-value pair.</returns>
    public IEnumerator<KeyValuePair<string, object?>> GetEnumerator() =>
        ((IEnumerable<KeyValuePair<string, object?>>)_items).GetEnumerator();

    /// <summary>
    /// Returns a non-generic enumerator over the structured scope properties.
    /// </summary>
    /// <returns>A non-generic enumerator for interface compatibility.</returns>
    IEnumerator IEnumerable.GetEnumerator() => _items.GetEnumerator();

    /// <summary>
    /// Returns the pre-rendered space-delimited <c>Key=Value</c> string used by <c>ILogger</c> console formatters.
    /// </summary>
    /// <returns>Formatted scope text representation.</returns>
    public override string ToString() => _formatted;
}
