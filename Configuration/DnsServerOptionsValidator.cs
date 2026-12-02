#nullable enable

using System.Net;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

/// <summary>
/// Validates <see cref="DnsServerOptions"/> at host startup, enforcing port bounds, IP-only predefined
/// upstream endpoints (zero system DNS usage), self-loop rejection, keep-alive/dummy query validity,
/// and safe cache/concurrency thresholds.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Prevents silent misconfiguration or startup port/routing loops before sockets are bound.
/// </para>
/// <para>
/// <b>Contract:</b> Registered as <see cref="IValidateOptions{TOptions}"/> and automatically invoked
/// when <see cref="IOptions{TOptions}.Value"/> is accessed at startup.
/// </para>
/// </remarks>
internal sealed class DnsServerOptionsValidator : IValidateOptions<DnsServerOptions>
{
    /// <summary>
    /// Validates every configuration field on <paramref name="options"/> and returns aggregated failures if any check fails.
    /// </summary>
    /// <param name="name">Named options instance (unused; validates default instance).</param>
    /// <param name="options">Bound <see cref="DnsServerOptions"/> instance to validate.</param>
    /// <returns><see cref="ValidateOptionsResult.Success"/> or <see cref="ValidateOptionsResult.Fail(IEnumerable{string})"/>.</returns>
    public ValidateOptionsResult Validate(string? name, DnsServerOptions options)
    {
        var failures = new List<string>();

        // Validate listener bind IP address and UDP/TCP port ranges.
        if (string.IsNullOrWhiteSpace(options.BindHost) || !IPAddress.TryParse(options.BindHost, out IPAddress? bindIp))
        {
            failures.Add($"BindHost '{options.BindHost}' must be a valid IP address.");
            bindIp = null;
        }
        else if (bindIp.IsIPv4MappedToIPv6)
        {
            bindIp = bindIp.MapToIPv4();
        }

        if (options.UdpPort is < 1 or > 65535)
            failures.Add($"UdpPort {options.UdpPort} must be between 1 and 65535.");

        if (options.TcpPort is < 1 or > 65535)
            failures.Add($"TcpPort {options.TcpPort} must be between 1 and 65535.");

        if (!Enum.IsDefined(options.ResolutionMode))
            failures.Add($"Invalid ResolutionMode '{options.ResolutionMode}'.");

        // Verify PredefinedUpstreamServers contains only IP/IP:Port targets and does not loop back to our own TCP listener.
        if (options.ResolutionMode == DnsResolutionMode.PredefinedUpstream)
        {
            if (options.PredefinedUpstreamServers is null || options.PredefinedUpstreamServers.Count == 0)
            {
                failures.Add("PredefinedUpstreamServers must contain at least one IP or IP:Port endpoint when ResolutionMode is PredefinedUpstream.");
            }
            else
            {
                foreach (string entry in options.PredefinedUpstreamServers)
                {
                    if (!TryParseUpstreamIpEndPoint(entry, out IPEndPoint? ep))
                    {
                        failures.Add($"PredefinedUpstreamServers entry '{entry}' must be a valid IP address or IP:Port with port 1..65535 (hostnames are disallowed because system DNS is disabled).");
                    }
                    else if (bindIp is not null && ep!.Port == options.TcpPort)
                    {
                        IPAddress epIp = ep.Address.IsIPv4MappedToIPv6 ? ep.Address.MapToIPv4() : ep.Address;
                        if (epIp.Equals(bindIp) ||
                            ((bindIp.Equals(IPAddress.Any) || bindIp.Equals(IPAddress.IPv6Any)) && IPAddress.IsLoopback(epIp)))
                        {
                            failures.Add($"PredefinedUpstreamServers entry '{entry}' points to this DNS server's own listening TCP port.");
                        }
                    }
                }
            }
        }

        // Validate concurrency limits, server idle bounds, and timeout settings.
        if (options.UpstreamHedgingDelay <= TimeSpan.Zero)
            failures.Add("UpstreamHedgingDelay must be positive.");

        if (options.MaxConcurrentClientHandlers < 1)
            failures.Add("MaxConcurrentClientHandlers must be >= 1.");

        if (options.MaxConcurrentTcpConnections < 1)
            failures.Add("MaxConcurrentTcpConnections must be >= 1.");

        if (options.MaxInFlightQueriesPerTcpConnection < 1)
            failures.Add("MaxInFlightQueriesPerTcpConnection must be >= 1.");

        if (options.ServerTcpIdleTimeoutSeconds is < 5 or > 6553)
            failures.Add("ServerTcpIdleTimeoutSeconds must be between 5 and 6553 (RFC 7828 100ms unit range).");

        if (options.MaxResponseUdpSize is < 512 or > 4096)
            failures.Add("MaxResponseUdpSize must be between 512 and 4096.");

        if (options.PerClientQueryBudget <= TimeSpan.Zero)
            failures.Add("PerClientQueryBudget must be positive.");

        if (options.UpstreamQueryTimeout <= TimeSpan.Zero)
            failures.Add("UpstreamQueryTimeout must be positive.");

        if (options.UpstreamConnectTimeout <= TimeSpan.Zero)
            failures.Add("UpstreamConnectTimeout must be positive.");

        if (options.UpstreamIdleTimeout <= TimeSpan.Zero)
            failures.Add("UpstreamIdleTimeout must be positive.");

        if (options.UpstreamKeepAliveInterval <= TimeSpan.Zero)
            failures.Add("UpstreamKeepAliveInterval must be positive.");

        // Validate dummy keep-alive query interval, QNAME syntax, and QTYPE mnemonic/code when enabled.
        if (options.DummyKeepAliveQueryInterval <= TimeSpan.Zero)
            failures.Add("DummyKeepAliveQueryInterval must be positive.");

        if (options.EnableDummyKeepAliveQuery)
        {
            if (string.IsNullOrWhiteSpace(options.DummyKeepAliveQueryName))
            {
                failures.Add("DummyKeepAliveQueryName cannot be empty when EnableDummyKeepAliveQuery is true (use '.' for root).");
            }
            else
            {
                try
                {
                    _ = DnsNameUtil.ParseWireLabels(options.DummyKeepAliveQueryName);
                }
                catch (ArgumentException ex)
                {
                    failures.Add($"DummyKeepAliveQueryName '{options.DummyKeepAliveQueryName}' is invalid: {ex.Message}");
                }
            }

            if (!DnsTypes.TryParseRecordType(options.DummyKeepAliveQueryType, out ushort keepAliveType) ||
                keepAliveType is 0 or 41 or 249 or 250 or 251 or 252)
            {
                failures.Add($"DummyKeepAliveQueryType '{options.DummyKeepAliveQueryType}' must be a valid non-meta query RR type (e.g., 'NS', 'A', 'SOA').");
            }
        }

        // Validate backoff duration, cache capacities, and telemetry frequency.
        if (options.EndpointBackoffDuration < TimeSpan.Zero)
            failures.Add("EndpointBackoffDuration cannot be negative.");

        if (options.MaxRecordCacheEntries < 5000)
            failures.Add("MaxRecordCacheEntries must be >= 5000.");

        if (options.MaxDelegationCacheEntries < 100)
            failures.Add("MaxDelegationCacheEntries must be >= 100.");

        if (options.TelemetryIntervalSeconds < 0)
            failures.Add("TelemetryIntervalSeconds cannot be negative.");

        if (options.DnssecClockSkewSeconds is < 0 or > 86400)
            failures.Add("DnssecClockSkewSeconds must be between 0 and 86400.");

        if (options.NamespaceHarvestTimeout <= TimeSpan.Zero)
            failures.Add("NamespaceHarvestTimeout must be positive.");

        if (options.MaximizeNamespaceResponses && options.NamespaceHarvestTypes is not null)
        {
            foreach (string rrTypeName in options.NamespaceHarvestTypes)
            {
                if (!DnsTypes.TryParseRecordType(rrTypeName, out ushort ht) ||
                    ht is 0 or 41 or 46 or 47 or 50 or 249 or 250 or 251 or 252 or 253 or 254 or 255)
                {
                    failures.Add($"NamespaceHarvestTypes entry '{rrTypeName}' is not a valid queryable RR type.");
                }
            }
        }

        if (options.PriorityDomainRequestThreshold < 0)
            failures.Add("PriorityDomainRequestThreshold cannot be negative.");

        if (options.PriorityRefreshLeadTimeSeconds < 1)
            failures.Add("PriorityRefreshLeadTimeSeconds must be >= 1.");

        if (options.CacheScrubberIntervalSeconds < 1)
            failures.Add("CacheScrubberIntervalSeconds must be >= 1.");

        if (options.CacheStatsIntervalSeconds < 1)
            failures.Add("CacheStatsIntervalSeconds must be >= 1.");

        return failures.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }

    /// <summary>
    /// Parses a bare IP literal or <c>IP:Port</c> string into an <see cref="IPEndPoint"/>, defaulting bare IPs to TCP port 53
    /// while rejecting hostnames or explicit port <c>0</c>.
    /// </summary>
    /// <param name="raw">Raw configuration endpoint string.</param>
    /// <param name="endPoint">When successful, receives the parsed <see cref="IPEndPoint"/>; otherwise <see langword="null"/>.</param>
    /// <returns><see langword="true"/> if <paramref name="raw"/> is a valid upstream IP endpoint.</returns>
    public static bool TryParseUpstreamIpEndPoint(string raw, out IPEndPoint? endPoint)
    {
        endPoint = null;
        if (string.IsNullOrWhiteSpace(raw)) return false;

        string trimmed = raw.Trim();

        // Check bare IP first so "1.1.1.1" or "::1" defaults cleanly to port 53 without confusing port presence.
        if (IPAddress.TryParse(trimmed, out IPAddress? parsedIp))
        {
            endPoint = new IPEndPoint(parsedIp, 53);
            return true;
        }

        // Otherwise require explicit IP:Port or [IPv6]:Port with a non-zero port number.
        if (IPEndPoint.TryParse(trimmed, out IPEndPoint? parsedEp))
        {
            if (parsedEp.Port is < 1 or > 65535)
            {
                return false;
            }
            endPoint = parsedEp;
            return true;
        }

        return false;
    }
}
