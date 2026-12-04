#nullable enable

using System.Net;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

/// <summary>
/// Validates <see cref="DnsServerOptions"/> and all nested configuration sections at host startup,
/// enforcing port bounds, IP-only predefined/routed upstream endpoints (zero system DNS usage),
/// self-loop rejection, retry/backoff bounds, adaptive keep-alive floors, cache scrape/prefetch parameters,
/// CIDR/zone syntax, and safe concurrency thresholds.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Prevents silent misconfiguration or startup port/routing loops before sockets are bound.
/// </para>
/// <para>
/// <b>Contract:</b> Registered as <see cref="IValidateOptions{TOptions}"/> and automatically invoked
/// when <see cref="IOptions{TOptions}.Value"/> is accessed at startup. Uses non-throwing domain validation.
/// </para>
/// </remarks>
internal sealed class DnsServerOptionsValidator : IValidateOptions<DnsServerOptions>
{
    /// <summary>
    /// Validates every configuration section on <paramref name="options"/> and returns aggregated failures if any check fails.
    /// </summary>
    /// <param name="name">Named options instance (unused; validates default instance).</param>
    /// <param name="options">Bound <see cref="DnsServerOptions"/> instance to validate.</param>
    /// <returns><see cref="ValidateOptionsResult.Success"/> or <see cref="ValidateOptionsResult.Fail(IEnumerable{string})"/>.</returns>
    public ValidateOptionsResult Validate(string? name, DnsServerOptions options)
    {
        var failures = new List<string>();

        DnsListenerOptions listener = options.Listener;
        DnsResolutionOptions resolution = options.Resolution;
        DnsUpstreamOptions upstream = options.Upstream;
        DnssecOptions dnssec = options.Dnssec;
        DnsCacheOptions cache = options.Cache;
        DnsRoutingOptions routing = options.Routing;
        DnsLoggingOptions logging = options.Logging;

        if (listener.EnableIPv6.HasValue) options.EnableIPv6 = listener.EnableIPv6.Value;
        if (resolution.EnableIPv6.HasValue) options.EnableIPv6 = resolution.EnableIPv6.Value;

        // Validate listener bind IP address, UDP/TCP port ranges, and socket concurrency bounds.
        if (string.IsNullOrWhiteSpace(listener.BindHost) || !IPAddress.TryParse(listener.BindHost, out IPAddress? bindIp))
        {
            failures.Add($"Listener.BindHost '{listener.BindHost}' must be a valid IP address.");
            bindIp = null;
        }
        else if (bindIp.IsIPv4MappedToIPv6)
        {
            bindIp = bindIp.MapToIPv4();
        }

        if (!options.EnableIPv6 && bindIp is not null && bindIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && !bindIp.Equals(IPAddress.IPv6Any))
        {
            failures.Add($"Listener.BindHost '{listener.BindHost}' is an IPv6 address, but EnableIPv6 is set to false.");
        }

        if (listener.UdpPort is < 1 or > 65535)
            failures.Add($"Listener.UdpPort {listener.UdpPort} must be between 1 and 65535.");

        if (listener.TcpPort is < 1 or > 65535)
            failures.Add($"Listener.TcpPort {listener.TcpPort} must be between 1 and 65535.");

        if (listener.MaxConcurrentClientHandlers < 1)
            failures.Add("Listener.MaxConcurrentClientHandlers must be >= 1.");

        if (listener.MaxConcurrentTcpConnections < 1)
            failures.Add("Listener.MaxConcurrentTcpConnections must be >= 1.");

        if (listener.MaxInFlightQueriesPerTcpConnection < 1)
            failures.Add("Listener.MaxInFlightQueriesPerTcpConnection must be >= 1.");

        if (listener.ServerTcpIdleTimeoutSeconds is < 5 or > 6553)
            failures.Add("Listener.ServerTcpIdleTimeoutSeconds must be between 5 and 6553 (RFC 7828 100ms unit range).");

        if (listener.MaxResponseUdpSize is < 512 or > 4096)
            failures.Add("Listener.MaxResponseUdpSize must be between 512 and 4096.");

        // Validate global resolution mode, predefined upstream IP-only targets, and query budgets.
        if (!Enum.IsDefined(resolution.Mode))
            failures.Add($"Invalid Resolution.Mode '{resolution.Mode}'.");

        if (resolution.Mode == DnsResolutionMode.PredefinedUpstream)
        {
            if (resolution.PredefinedUpstreamServers is null || resolution.PredefinedUpstreamServers.Count == 0)
            {
                failures.Add("Resolution.PredefinedUpstreamServers must contain at least one IP or IP:Port endpoint when Resolution.Mode is PredefinedUpstream.");
            }
            else
            {
                foreach (string entry in resolution.PredefinedUpstreamServers)
                {
                    ValidateUpstreamEndpointEntry(
                        "Resolution.PredefinedUpstreamServers",
                        entry,
                        bindIp,
                        listener.TcpPort,
                        failures);
                }
            }
        }

        if (resolution.PerClientQueryBudget <= TimeSpan.Zero)
            failures.Add("Resolution.PerClientQueryBudget must be positive.");

        // Validate upstream transport, retry/backoff, TCP rejection, and keep-alive settings.
        if (upstream.UdpFallbackDelay < TimeSpan.Zero)
            failures.Add("Upstream.UdpFallbackDelay cannot be negative.");

        if (upstream.ConnectTimeout <= TimeSpan.Zero)
            failures.Add("Upstream.ConnectTimeout must be positive.");

        if (upstream.QueryTimeout <= TimeSpan.Zero)
            failures.Add("Upstream.QueryTimeout must be positive.");

        DnsUpstreamRetryOptions retry = upstream.Retry;
        if (retry.MaxRetries < 0 || retry.MaxRetries > 20)
            failures.Add("Upstream.Retry.MaxRetries must be between 0 and 20.");

        if (retry.RetryBaseDelay < TimeSpan.Zero)
            failures.Add("Upstream.Retry.RetryBaseDelay cannot be negative.");

        if (retry.RetryMaxDelay < retry.RetryBaseDelay)
            failures.Add("Upstream.Retry.RetryMaxDelay must be >= RetryBaseDelay.");

        if (retry.BaseBackoffDuration < TimeSpan.Zero)
            failures.Add("Upstream.Retry.BaseBackoffDuration cannot be negative.");

        if (retry.MaxBackoffDuration < retry.BaseBackoffDuration)
            failures.Add("Upstream.Retry.MaxBackoffDuration must be >= BaseBackoffDuration.");

        if (retry.TcpRejectionThreshold < 1)
            failures.Add("Upstream.Retry.TcpRejectionThreshold must be >= 1.");

        if (retry.TcpRejectionCooldown < TimeSpan.Zero)
            failures.Add("Upstream.Retry.TcpRejectionCooldown cannot be negative.");

        if (retry.TcpEstablishmentFailureThreshold < 1)
            failures.Add("Upstream.Retry.TcpEstablishmentFailureThreshold must be >= 1.");

        if (retry.TcpEstablishmentBanDuration < TimeSpan.Zero)
            failures.Add("Upstream.Retry.TcpEstablishmentBanDuration cannot be negative.");

        if (retry.TcpEstablishmentPermanentDisableCycles < 0)
            failures.Add("Upstream.Retry.TcpEstablishmentPermanentDisableCycles cannot be negative.");

        DnsUpstreamKeepAliveOptions keepAlive = upstream.KeepAlive;
        if (keepAlive.IdleTimeout <= TimeSpan.Zero)
            failures.Add("Upstream.KeepAlive.IdleTimeout must be positive.");

        if (keepAlive.MinAdaptiveIdleTimeout <= TimeSpan.Zero || keepAlive.MinAdaptiveIdleTimeout > keepAlive.IdleTimeout)
            failures.Add("Upstream.KeepAlive.MinAdaptiveIdleTimeout must be > 0 and <= IdleTimeout.");

        if (keepAlive.Interval <= TimeSpan.Zero)
            failures.Add("Upstream.KeepAlive.Interval must be positive.");

        if (keepAlive.MinAdaptiveInterval <= TimeSpan.Zero || keepAlive.MinAdaptiveInterval > keepAlive.Interval)
            failures.Add("Upstream.KeepAlive.MinAdaptiveInterval must be > 0 and <= Interval.");

        if (keepAlive.AdaptiveShrinkFactor is < 0.2 or > 0.95)
            failures.Add("Upstream.KeepAlive.AdaptiveShrinkFactor must be between 0.2 and 0.95.");

        if (keepAlive.DummyQueryInterval <= TimeSpan.Zero)
            failures.Add("Upstream.KeepAlive.DummyQueryInterval must be positive.");

        if (keepAlive.EnableDummyQuery)
        {
            if (string.IsNullOrWhiteSpace(keepAlive.DummyQueryName))
            {
                failures.Add("Upstream.KeepAlive.DummyQueryName cannot be empty when EnableDummyQuery is true (use '.' for root).");
            }
            else if (!DnsNameUtil.TryParseWireLabels(keepAlive.DummyQueryName, out _, out string? nameError))
            {
                failures.Add($"Upstream.KeepAlive.DummyQueryName '{keepAlive.DummyQueryName}' is invalid: {nameError}");
            }

            if (!DnsTypes.TryParseRecordType(keepAlive.DummyQueryType, out ushort keepAliveType) ||
                keepAliveType is 0 or 41 or 249 or 250 or 251 or 252)
            {
                failures.Add($"Upstream.KeepAlive.DummyQueryType '{keepAlive.DummyQueryType}' must be a valid non-meta query RR type (e.g., 'NS', 'A', 'SOA').");
            }
        }

        // Validate DNSSEC parameters.
        if (dnssec.ClockSkewSeconds is < 0 or > 86400)
            failures.Add("Dnssec.ClockSkewSeconds must be between 0 and 86400.");

        // Validate cache sizing, priority thresholds, 75%/10m prefetch rules, scrape rate limits, and scrape type lists.
        if (cache.MaxRecordCacheEntries < 5000)
            failures.Add("Cache.MaxRecordCacheEntries must be >= 5000.");

        if (cache.MaxDelegationCacheEntries < 100)
            failures.Add("Cache.MaxDelegationCacheEntries must be >= 100.");

        if (cache.ScrapeTimeout <= TimeSpan.Zero)
            failures.Add("Cache.ScrapeTimeout must be positive.");

        if (cache.MaxScrapeRequestsPerUpstreamPerMinute < 0)
            failures.Add("Cache.MaxScrapeRequestsPerUpstreamPerMinute cannot be negative.");

        if (cache.MaxConsecutiveScrapeFailures < 1)
            failures.Add("Cache.MaxConsecutiveScrapeFailures must be >= 1.");

        if (cache.ScrapeFailureDeferralDuration < TimeSpan.Zero)
            failures.Add("Cache.ScrapeFailureDeferralDuration cannot be negative.");

        if (cache.MaximizeNamespaceResponses && cache.ScrapeTypes is not null)
        {
            foreach (string rrTypeName in cache.ScrapeTypes)
            {
                if (!DnsTypes.TryParseRecordType(rrTypeName, out ushort ht) ||
                    ht is 0 or 41 or 46 or 47 or 50 or 249 or 250 or 251 or 252 or 253 or 254 or 255)
                {
                    failures.Add($"Cache.ScrapeTypes entry '{rrTypeName}' is not a valid queryable RR type.");
                }
            }
        }

        if (cache.PriorityDomainRequestThreshold < 0)
            failures.Add("Cache.PriorityDomainRequestThreshold cannot be negative.");

        if (cache.PriorityRefetchTtlPercentElapsed is < 1 or > 99)
            failures.Add("Cache.PriorityRefetchTtlPercentElapsed must be between 1 and 99.");

        if (cache.PriorityRefetchMaxLeadTimeSeconds < 1)
            failures.Add("Cache.PriorityRefetchMaxLeadTimeSeconds must be >= 1.");

        if (cache.ScrubberIntervalSeconds < 1)
            failures.Add("Cache.ScrubberIntervalSeconds must be >= 1.");

        if (cache.StatsIntervalSeconds < 1)
            failures.Add("Cache.StatsIntervalSeconds must be >= 1.");

        // Validate conditional forward domain and reverse CIDR/ARPA routing rules.
        if (routing.Rules is not null)
        {
            for (int i = 0; i < routing.Rules.Count; i++)
            {
                DnsRoutingRuleOptions? rule = routing.Rules[i];
                if (rule is null)
                {
                    failures.Add($"Routing.Rules[{i}] cannot be null.");
                    continue;
                }

                if (string.IsNullOrWhiteSpace(rule.Zone))
                {
                    failures.Add($"Routing.Rules[{i}].Zone cannot be empty.");
                }
                else if (!DnsRoutingMatcher.TryParseIpCidr(rule.Zone, out _, out _, out _, out _) &&
                         !DnsNameUtil.TryParseWireLabels(rule.Zone, out _, out string? zoneErr))
                {
                    failures.Add($"Routing.Rules[{i}].Zone '{rule.Zone}' must be a valid DNS domain name, reverse '.in-addr.arpa'/'.ip6.arpa' suffix, or IP/CIDR: {zoneErr}");
                }

                if (rule.Nameservers is null || rule.Nameservers.Count == 0)
                {
                    failures.Add($"Routing.Rules[{i}].Nameservers must contain at least one IP or IP:Port endpoint.");
                }
                else
                {
                    foreach (string nsEntry in rule.Nameservers)
                    {
                        ValidateUpstreamEndpointEntry(
                            $"Routing.Rules[{i}].Nameservers",
                            nsEntry,
                            bindIp,
                            listener.TcpPort,
                            failures);
                    }
                }
            }
        }

        // Validate logging and telemetry cadence.
        if (logging.TelemetryIntervalSeconds < 0)
            failures.Add("Logging.TelemetryIntervalSeconds cannot be negative.");

        return failures.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }

    /// <summary>
    /// Parses a bare IP literal or <c>IP:Port</c> string into an <see cref="IPEndPoint"/>, defaulting bare IPs to port 53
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

        if (IPAddress.TryParse(trimmed, out IPAddress? parsedIp))
        {
            endPoint = new IPEndPoint(parsedIp, 53);
            return true;
        }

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

    /// <summary>
    /// Validates a single configured upstream IP/IP:Port endpoint string and verifies it does not self-loop onto this server's listening port.
    /// </summary>
    private static void ValidateUpstreamEndpointEntry(
        string settingPath,
        string entry,
        IPAddress? bindIp,
        int tcpPort,
        List<string> failures)
    {
        if (!TryParseUpstreamIpEndPoint(entry, out IPEndPoint? ep) || ep is null)
        {
            failures.Add($"{settingPath} entry '{entry}' must be a valid IP address or IP:Port with port 1..65535 (hostnames are disallowed because system DNS is disabled).");
            return;
        }

        if (bindIp is not null && ep.Port == tcpPort)
        {
            IPAddress epIp = ep.Address.IsIPv4MappedToIPv6 ? ep.Address.MapToIPv4() : ep.Address;
            if (epIp.Equals(bindIp) ||
                ((bindIp.Equals(IPAddress.Any) || bindIp.Equals(IPAddress.IPv6Any)) && IPAddress.IsLoopback(epIp)))
            {
                failures.Add($"{settingPath} entry '{entry}' points to this DNS server's own listening port.");
            }
        }
    }
}
