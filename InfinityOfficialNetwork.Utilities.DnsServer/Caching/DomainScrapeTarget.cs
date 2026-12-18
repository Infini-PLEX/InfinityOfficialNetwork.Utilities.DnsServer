#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Caching;

/// <summary>
/// Immutable descriptor representing a domain queued by <see cref="IDnsRecordCache"/> for background
/// non-recursive all-record scraping by the cache scrubber service.
/// </summary>
/// <param name="Domain">Normalized lowercase FQDN whose records should be scraped.</param>
/// <param name="QClass">16-bit DNS class code (typically <c>1</c> = IN).</param>
/// <param name="DnssecOk">Effective DNSSEC partition flag used when querying and caching scraped RRSets.</param>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Decouples comprehensive per-domain record population from the first incoming client query
/// so client latency stays minimal while subsequent queries benefit from warm multi-type cache coverage.
/// </para>
/// <para>
/// <b>Contract:</b> Targets only the exact <see cref="Domain"/> without recursing into subdomains or chasing alias targets.
/// </para>
/// </remarks>
internal sealed record DomainScrapeTarget(
    string Domain,
    ushort QClass,
    bool DnssecOk);
