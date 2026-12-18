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
    private static readonly TimeSpan MaxSupportedTimerDuration = TimeSpan.FromDays(30);

    /// <summary>
    /// Validates every configuration section on <paramref name="options"/> and returns aggregated failures if any check fails.
    /// </summary>
    /// <param name="name">Named options instance (unused; validates default instance).</param>
    /// <param name="options">Bound <see cref="DnsServerOptions"/> instance to validate.</param>
    /// <returns><see cref="ValidateOptionsResult.Success"/> or <see cref="ValidateOptionsResult.Fail(IEnumerable{string})"/>.</returns>
    public ValidateOptionsResult Validate(string? name, DnsServerOptions options)
    {
        if (options is null)
        {
            return ValidateOptionsResult.Fail("DnsServer configuration section cannot be null.");
        }

        var failures = new List<string>();

        DnsListenerOptions listener = options.Listener ?? new DnsListenerOptions();
        DnsResolutionOptions resolution = options.Resolution ?? new DnsResolutionOptions();
        DnsUpstreamOptions upstream = options.Upstream ?? new DnsUpstreamOptions();
        DnssecOptions dnssec = options.Dnssec ?? new DnssecOptions();
        DnsCacheOptions cache = options.Cache ?? new DnsCacheOptions();
        DnsRoutingOptions routing = options.Routing ?? new DnsRoutingOptions();
        DnsTrafficProtectionOptions trafficProtection = options.TrafficProtection ?? new DnsTrafficProtectionOptions();
        DnsLoggingOptions logging = options.Logging ?? new DnsLoggingOptions();

        if (options.Listener is null) failures.Add("DnsServer.Listener section cannot be null.");
        if (options.Resolution is null) failures.Add("DnsServer.Resolution section cannot be null.");
        if (options.Upstream is null) failures.Add("DnsServer.Upstream section cannot be null.");
        if (options.Dnssec is null) failures.Add("DnsServer.Dnssec section cannot be null.");
        if (options.Cache is null) failures.Add("DnsServer.Cache section cannot be null.");
        if (options.Routing is null) failures.Add("DnsServer.Routing section cannot be null.");
        if (options.TrafficProtection is null) failures.Add("DnsServer.TrafficProtection section cannot be null.");
        if (options.Logging is null) failures.Add("DnsServer.Logging section cannot be null.");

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
                int activeProtocolEndpoints = 0;
                foreach (string entry in resolution.PredefinedUpstreamServers)
                {
                    if (ValidateUpstreamEndpointEntry(
                        "Resolution.PredefinedUpstreamServers",
                        entry,
                        bindIp,
                        listener.UdpPort,
                        listener.TcpPort,
                        options.EnableIPv6,
                        failures))
                    {
                        activeProtocolEndpoints++;
                    }
                }

                if (!options.EnableIPv6 && activeProtocolEndpoints == 0)
                {
                    failures.Add("Resolution.PredefinedUpstreamServers must include at least one IPv4 endpoint when EnableIPv6 is false.");
                }
            }
        }

        if (resolution.PerClientQueryBudget <= TimeSpan.Zero || resolution.PerClientQueryBudget > MaxSupportedTimerDuration)
            failures.Add("Resolution.PerClientQueryBudget must be positive and <= 30 days.");

        if (resolution.MaxCnameDepth is < 1 or > 128)
            failures.Add("Resolution.MaxCnameDepth must be between 1 and 128.");

        if (resolution.MaxDelegationHops is < 1 or > 128)
            failures.Add("Resolution.MaxDelegationHops must be between 1 and 128.");

        if (resolution.MaxNsResolutionDepth is < 1 or > 32)
            failures.Add("Resolution.MaxNsResolutionDepth must be between 1 and 32.");

        if (resolution.UnreachableZoneCacheTtl < TimeSpan.Zero || resolution.UnreachableZoneCacheTtl > MaxSupportedTimerDuration)
            failures.Add("Resolution.UnreachableZoneCacheTtl must be between 0 and 30 days.");

        if (resolution.MaxUnreachableZoneCacheEntries < 100)
            failures.Add("Resolution.MaxUnreachableZoneCacheEntries must be >= 100.");

        // Validate upstream transport, retry/backoff, TCP rejection, and keep-alive settings.
        if (upstream.UdpFallbackDelay < TimeSpan.Zero || upstream.UdpFallbackDelay > MaxSupportedTimerDuration)
            failures.Add("Upstream.UdpFallbackDelay must be between 0 and 30 days.");

        if (upstream.ConnectTimeout <= TimeSpan.Zero || upstream.ConnectTimeout > MaxSupportedTimerDuration)
            failures.Add("Upstream.ConnectTimeout must be positive and <= 30 days.");

        if (upstream.QueryTimeout <= TimeSpan.Zero || upstream.QueryTimeout > MaxSupportedTimerDuration)
            failures.Add("Upstream.QueryTimeout must be positive and <= 30 days.");

        DnsUpstreamRetryOptions retry = upstream.Retry ?? new DnsUpstreamRetryOptions();
        if (upstream.Retry is null) failures.Add("DnsServer.Upstream.Retry section cannot be null.");

        if (retry.MaxRetries < 0 || retry.MaxRetries > 20)
            failures.Add("Upstream.Retry.MaxRetries must be between 0 and 20.");

        if (retry.RetryBaseDelay < TimeSpan.Zero || retry.RetryBaseDelay > MaxSupportedTimerDuration)
            failures.Add("Upstream.Retry.RetryBaseDelay must be between 0 and 30 days.");

        if (retry.RetryMaxDelay < retry.RetryBaseDelay || retry.RetryMaxDelay > MaxSupportedTimerDuration)
            failures.Add("Upstream.Retry.RetryMaxDelay must be >= RetryBaseDelay and <= 30 days.");

        if (retry.BaseBackoffDuration < TimeSpan.Zero || retry.BaseBackoffDuration > MaxSupportedTimerDuration)
            failures.Add("Upstream.Retry.BaseBackoffDuration must be between 0 and 30 days.");

        if (retry.MaxBackoffDuration < retry.BaseBackoffDuration || retry.MaxBackoffDuration > MaxSupportedTimerDuration)
            failures.Add("Upstream.Retry.MaxBackoffDuration must be >= BaseBackoffDuration and <= 30 days.");

        if (retry.TcpRejectionThreshold < 1)
            failures.Add("Upstream.Retry.TcpRejectionThreshold must be >= 1.");

        if (retry.TcpRejectionCooldown < TimeSpan.Zero || retry.TcpRejectionCooldown > MaxSupportedTimerDuration)
            failures.Add("Upstream.Retry.TcpRejectionCooldown must be between 0 and 30 days.");

        if (retry.TcpEstablishmentFailureThreshold < 1)
            failures.Add("Upstream.Retry.TcpEstablishmentFailureThreshold must be >= 1.");

        if (retry.TcpEstablishmentBanDuration < TimeSpan.Zero || retry.TcpEstablishmentBanDuration > MaxSupportedTimerDuration)
            failures.Add("Upstream.Retry.TcpEstablishmentBanDuration must be between 0 and 30 days.");

        if (retry.TcpEstablishmentPermanentDisableCycles < 0)
            failures.Add("Upstream.Retry.TcpEstablishmentPermanentDisableCycles cannot be negative.");

        DnsUpstreamThrottleOptions throttle = upstream.Throttle ?? new DnsUpstreamThrottleOptions();
        if (upstream.Throttle is null) failures.Add("DnsServer.Upstream.Throttle section cannot be null.");

        if (throttle.MaxRequestsPerUpstreamPerMinute < 0)
            failures.Add("Upstream.Throttle.MaxRequestsPerUpstreamPerMinute cannot be negative.");

        if (throttle.MaxBackgroundRequestsPerUpstreamPerMinute < 0)
            failures.Add("Upstream.Throttle.MaxBackgroundRequestsPerUpstreamPerMinute cannot be negative.");

        if (throttle.MaxConcurrentRequestsPerUpstream < 0)
            failures.Add("Upstream.Throttle.MaxConcurrentRequestsPerUpstream cannot be negative.");

        if (throttle.LiveClientReservedConcurrency < 0)
            failures.Add("Upstream.Throttle.LiveClientReservedConcurrency cannot be negative.");
        else if (throttle.MaxConcurrentRequestsPerUpstream > 0 &&
                 throttle.LiveClientReservedConcurrency >= throttle.MaxConcurrentRequestsPerUpstream)
            failures.Add("Upstream.Throttle.LiveClientReservedConcurrency must be < MaxConcurrentRequestsPerUpstream when MaxConcurrentRequestsPerUpstream is positive.");

        if (throttle.AdaptiveThrottleMinMultiplier is < 0.05 or > 1.0)
            failures.Add("Upstream.Throttle.AdaptiveThrottleMinMultiplier must be between 0.05 and 1.0.");

        if (throttle.AdaptiveThrottleDecayFactor is < 0.2 or > 0.95)
            failures.Add("Upstream.Throttle.AdaptiveThrottleDecayFactor must be between 0.2 and 0.95.");

        if (throttle.AdaptiveThrottleRecoveryStep is < 0.005 or > 0.5)
            failures.Add("Upstream.Throttle.AdaptiveThrottleRecoveryStep must be between 0.005 and 0.5.");

        if (throttle.AdaptiveHighLatencyThresholdMs < 1)
            failures.Add("Upstream.Throttle.AdaptiveHighLatencyThresholdMs must be >= 1.");

        if (throttle.ClientTrafficQuietWindow < TimeSpan.Zero || throttle.ClientTrafficQuietWindow > MaxSupportedTimerDuration)
            failures.Add("Upstream.Throttle.ClientTrafficQuietWindow must be between 0 and 30 days.");

        if (throttle.StatisticalEpochDuration < TimeSpan.FromSeconds(1) || throttle.StatisticalEpochDuration > TimeSpan.FromHours(1))
            failures.Add("Upstream.Throttle.StatisticalEpochDuration must be between 1 second and 1 hour.");

        if (throttle.StatisticalMinSamplesPerEpoch < 1 || throttle.StatisticalMinSamplesPerEpoch > 1000)
            failures.Add("Upstream.Throttle.StatisticalMinSamplesPerEpoch must be between 1 and 1000.");

        if (throttle.StatisticalMinAdaptiveRpm < 1)
            failures.Add("Upstream.Throttle.StatisticalMinAdaptiveRpm must be >= 1.");

        if (double.IsNaN(throttle.StatisticalFailurePenaltyExponent) ||
            double.IsInfinity(throttle.StatisticalFailurePenaltyExponent) ||
            throttle.StatisticalFailurePenaltyExponent is < 0.5 or > 5.0)
            failures.Add("Upstream.Throttle.StatisticalFailurePenaltyExponent must be between 0.5 and 5.0.");

        DnsUpstreamKeepAliveOptions keepAlive = upstream.KeepAlive ?? new DnsUpstreamKeepAliveOptions();
        if (upstream.KeepAlive is null) failures.Add("DnsServer.Upstream.KeepAlive section cannot be null.");

        if (keepAlive.IdleTimeout <= TimeSpan.Zero || keepAlive.IdleTimeout > MaxSupportedTimerDuration)
            failures.Add("Upstream.KeepAlive.IdleTimeout must be positive and <= 30 days.");

        if (keepAlive.MinAdaptiveIdleTimeout <= TimeSpan.Zero || keepAlive.MinAdaptiveIdleTimeout > keepAlive.IdleTimeout)
            failures.Add("Upstream.KeepAlive.MinAdaptiveIdleTimeout must be > 0 and <= IdleTimeout.");

        if (keepAlive.Interval <= TimeSpan.Zero || keepAlive.Interval > MaxSupportedTimerDuration)
            failures.Add("Upstream.KeepAlive.Interval must be positive and <= 30 days.");

        if (keepAlive.MinAdaptiveInterval <= TimeSpan.Zero || keepAlive.MinAdaptiveInterval > keepAlive.Interval)
            failures.Add("Upstream.KeepAlive.MinAdaptiveInterval must be > 0 and <= Interval.");

        if (keepAlive.AdaptiveShrinkFactor is < 0.2 or > 0.95)
            failures.Add("Upstream.KeepAlive.AdaptiveShrinkFactor must be between 0.2 and 0.95.");

        if (keepAlive.DsoUnsupportedCacheTtl < TimeSpan.Zero || keepAlive.DsoUnsupportedCacheTtl > MaxSupportedTimerDuration)
            failures.Add("Upstream.KeepAlive.DsoUnsupportedCacheTtl must be between 0 and 30 days.");

        // Validate DNSSEC parameters.
        if (dnssec.ClockSkewSeconds is < 0 or > 86400)
            failures.Add("Dnssec.ClockSkewSeconds must be between 0 and 86400.");

        if (dnssec.MaxNsec3Iterations is < 0 or > 65535)
            failures.Add("Dnssec.MaxNsec3Iterations must be between 0 and 65535.");

        if (dnssec.MaxZoneTrustCacheEntries < 100)
            failures.Add("Dnssec.MaxZoneTrustCacheEntries must be >= 100.");

        if (dnssec.ChainFetchTimeout <= TimeSpan.Zero || dnssec.ChainFetchTimeout > MaxSupportedTimerDuration)
            failures.Add("Dnssec.ChainFetchTimeout must be positive and <= 30 days.");

        // Validate cache sizing, priority thresholds, 75%/10m prefetch rules, scrape rate limits, and scrape type lists.
        if (cache.MaxRecordCacheEntries < 5000)
            failures.Add("Cache.MaxRecordCacheEntries must be >= 5000.");

        if (cache.MaxDelegationCacheEntries < 100)
            failures.Add("Cache.MaxDelegationCacheEntries must be >= 100.");

        if (cache.ScrapeTimeout <= TimeSpan.Zero || cache.ScrapeTimeout > MaxSupportedTimerDuration)
            failures.Add("Cache.ScrapeTimeout must be positive and <= 30 days.");

        if (cache.MaxScrapeRequestsPerUpstreamPerMinute < 0)
            failures.Add("Cache.MaxScrapeRequestsPerUpstreamPerMinute cannot be negative.");

        if (cache.MaxConsecutiveScrapeFailures < 1)
            failures.Add("Cache.MaxConsecutiveScrapeFailures must be >= 1.");

        if (cache.ScrapeFailureDeferralDuration < TimeSpan.Zero || cache.ScrapeFailureDeferralDuration > MaxSupportedTimerDuration)
            failures.Add("Cache.ScrapeFailureDeferralDuration must be between 0 and 30 days.");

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

        if (cache.PriorityRefetchMaxLeadTimeSeconds is < 1 or > 2_592_000)
            failures.Add("Cache.PriorityRefetchMaxLeadTimeSeconds must be between 1 and 2592000 (30 days).");

        if (cache.ScrubberIntervalSeconds is < 1 or > 2_592_000)
            failures.Add("Cache.ScrubberIntervalSeconds must be between 1 and 2592000 (30 days).");

        if (cache.StatsIntervalSeconds is < 1 or > 2_592_000)
            failures.Add("Cache.StatsIntervalSeconds must be between 1 and 2592000 (30 days).");

        if (cache.MinRecordTtlSeconds > 2_592_000)
            failures.Add("Cache.MinRecordTtlSeconds must be <= 2592000 (30 days).");

        if (cache.ScrapeQueueCapacity < 0)
            failures.Add("Cache.ScrapeQueueCapacity cannot be negative.");

        if (cache.StartupScrapeInitialDelay < TimeSpan.Zero || cache.StartupScrapeInitialDelay > MaxSupportedTimerDuration)
            failures.Add("Cache.StartupScrapeInitialDelay must be between 0 and 30 days.");

        if (cache.MaxScrapeDomainsPerMinute < 0)
            failures.Add("Cache.MaxScrapeDomainsPerMinute cannot be negative.");

        if (cache.MaxConcurrentDomainScrapes is < 1 or > 256)
            failures.Add("Cache.MaxConcurrentDomainScrapes must be between 1 and 256.");

        if (cache.MaxScrapeTypeWorkersPerDomain is < 1 or > 64)
            failures.Add("Cache.MaxScrapeTypeWorkersPerDomain must be between 1 and 64.");

        if (cache.MaxPrimaryScrapeTypeFailures < 1)
            failures.Add("Cache.MaxPrimaryScrapeTypeFailures must be >= 1.");

        if (cache.MaxSecondaryScrapeTypeFailures < 1)
            failures.Add("Cache.MaxSecondaryScrapeTypeFailures must be >= 1.");

        if (cache.ScrapeDedupWindow < TimeSpan.Zero || cache.ScrapeDedupWindow > MaxSupportedTimerDuration)
            failures.Add("Cache.ScrapeDedupWindow must be between 0 and 30 days.");

        if (cache.MaxConcurrentPriorityRefreshes is < 1 or > 256)
            failures.Add("Cache.MaxConcurrentPriorityRefreshes must be between 1 and 256.");

        if (cache.MaxPriorityRefreshesPerMinute < 0)
            failures.Add("Cache.MaxPriorityRefreshesPerMinute cannot be negative.");

        if (cache.MaxPriorityRefreshTargetsPerCycle < 0)
            failures.Add("Cache.MaxPriorityRefreshTargetsPerCycle cannot be negative.");

        if (cache.PriorityRefreshJitterMaxPercent is < 0 or > 25)
            failures.Add("Cache.PriorityRefreshJitterMaxPercent must be between 0 and 25.");

        if (cache.PriorityRefreshMissingCooldown < TimeSpan.Zero || cache.PriorityRefreshMissingCooldown > MaxSupportedTimerDuration)
            failures.Add("Cache.PriorityRefreshMissingCooldown must be between 0 and 30 days.");

        if (cache.PriorityRefreshHistoryRetention < TimeSpan.Zero || cache.PriorityRefreshHistoryRetention > MaxSupportedTimerDuration)
            failures.Add("Cache.PriorityRefreshHistoryRetention must be between 0 and 30 days.");

        if (cache.PriorityDomainsPersistInterval <= TimeSpan.Zero || cache.PriorityDomainsPersistInterval > MaxSupportedTimerDuration)
            failures.Add("Cache.PriorityDomainsPersistInterval must be positive and <= 30 days.");

        if (string.IsNullOrWhiteSpace(cache.PriorityDomainsFilePath))
            failures.Add("Cache.PriorityDomainsFilePath cannot be empty.");

        if (cache.MaxObservedQueryTypesPerDomain < 1)
            failures.Add("Cache.MaxObservedQueryTypesPerDomain must be >= 1.");

        if (cache.MaxObservedQueryTypesForPriorityDomain < cache.MaxObservedQueryTypesPerDomain)
            failures.Add("Cache.MaxObservedQueryTypesForPriorityDomain must be >= MaxObservedQueryTypesPerDomain.");

        if (cache.LruEvictionBatchSize < 1)
            failures.Add("Cache.LruEvictionBatchSize must be >= 1.");

        if (cache.DomainTrackerPruneBatchSize < 1)
            failures.Add("Cache.DomainTrackerPruneBatchSize must be >= 1.");

        if (cache.MinTrackedDomainsCapacity < 1000)
            failures.Add("Cache.MinTrackedDomainsCapacity must be >= 1000.");

        if (cache.ObservedQueryPruneThreshold < 100)
            failures.Add("Cache.ObservedQueryPruneThreshold must be >= 100.");

        if (cache.ObservedQueryStaleDuration < TimeSpan.Zero || cache.ObservedQueryStaleDuration > MaxSupportedTimerDuration)
            failures.Add("Cache.ObservedQueryStaleDuration must be between 0 and 30 days.");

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
                    int usableProtocolCount = 0;
                    foreach (string nsEntry in rule.Nameservers)
                    {
                        if (ValidateUpstreamEndpointEntry(
                            $"Routing.Rules[{i}].Nameservers",
                            nsEntry,
                            bindIp,
                            listener.UdpPort,
                            listener.TcpPort,
                            options.EnableIPv6,
                            failures))
                        {
                            usableProtocolCount++;
                        }
                    }

                    if (!options.EnableIPv6 && usableProtocolCount == 0)
                    {
                        failures.Add($"Routing.Rules[{i}].Nameservers must contain at least one IPv4 endpoint when EnableIPv6 is false.");
                    }
                }
            }
        }

        // Validate statistical traffic protection and anomaly modeling thresholds.
        if (trafficProtection.EwmaWindowSeconds is < 1.0 or > 86400.0)
            failures.Add("TrafficProtection.EwmaWindowSeconds must be between 1 and 86400.");

        if (trafficProtection.ClientBurstQpsThreshold is < 1.0 or > 1_000_000.0)
            failures.Add("TrafficProtection.ClientBurstQpsThreshold must be between 1 and 1000000.");

        if (trafficProtection.ClientErrorRatioThreshold is < 0.05 or > 1.0)
            failures.Add("TrafficProtection.ClientErrorRatioThreshold must be between 0.05 and 1.0.");

        if (trafficProtection.MaxMalformedPacketsPerClientWindow < 1)
            failures.Add("TrafficProtection.MaxMalformedPacketsPerClientWindow must be >= 1.");

        if (trafficProtection.MalformedClientMuteDuration < TimeSpan.Zero || trafficProtection.MalformedClientMuteDuration > MaxSupportedTimerDuration)
            failures.Add("TrafficProtection.MalformedClientMuteDuration must be between 0 and 30 days.");

        if (trafficProtection.WaterTortureSubdomainRateThreshold is < 1.0 or > 1_000_000.0)
            failures.Add("TrafficProtection.WaterTortureSubdomainRateThreshold must be between 1 and 1000000.");

        if (trafficProtection.WaterTortureFailureRatioThreshold is < 0.05 or > 1.0)
            failures.Add("TrafficProtection.WaterTortureFailureRatioThreshold must be between 0.05 and 1.0.");

        if (trafficProtection.WaterTortureDampenDuration < TimeSpan.Zero || trafficProtection.WaterTortureDampenDuration > MaxSupportedTimerDuration)
            failures.Add("TrafficProtection.WaterTortureDampenDuration must be between 0 and 30 days.");

        if (trafficProtection.DomainFailureStreakThreshold < 1)
            failures.Add("TrafficProtection.DomainFailureStreakThreshold must be >= 1.");

        if (trafficProtection.DomainFailureBaseCooldown < TimeSpan.Zero || trafficProtection.DomainFailureBaseCooldown > MaxSupportedTimerDuration)
            failures.Add("TrafficProtection.DomainFailureBaseCooldown must be between 0 and 30 days.");

        if (trafficProtection.DomainFailureMaxCooldown < trafficProtection.DomainFailureBaseCooldown || trafficProtection.DomainFailureMaxCooldown > MaxSupportedTimerDuration)
            failures.Add("TrafficProtection.DomainFailureMaxCooldown must be >= DomainFailureBaseCooldown and <= 30 days.");

        if (trafficProtection.MaxTrackedClients < 128)
            failures.Add("TrafficProtection.MaxTrackedClients must be >= 128.");

        if (trafficProtection.MaxTrackedZonesAndDomains < 256)
            failures.Add("TrafficProtection.MaxTrackedZonesAndDomains must be >= 256.");

        // Validate logging and telemetry cadence.
        if (logging.TelemetryIntervalSeconds is < 0 or > 2_592_000)
            failures.Add("Logging.TelemetryIntervalSeconds must be between 0 and 2592000 (30 days).");

        if (logging.UpstreamStatsIntervalSeconds is < 0 or > 2_592_000)
            failures.Add("Logging.UpstreamStatsIntervalSeconds must be between 0 and 2592000 (30 days).");

        if (logging.TopUpstreamServersLimit is < 1 or > 1000)
            failures.Add("Logging.TopUpstreamServersLimit must be between 1 and 1000.");

        if (logging.LogChannelCapacity < 100)
            failures.Add("Logging.LogChannelCapacity must be >= 100.");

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
    /// Validates a single configured upstream IP/IP:Port endpoint string and verifies it does not self-loop onto this server's listening ports.
    /// </summary>
    private static bool ValidateUpstreamEndpointEntry(
        string settingPath,
        string entry,
        IPAddress? bindIp,
        int udpPort,
        int tcpPort,
        bool enableIPv6,
        List<string> failures)
    {
        if (!TryParseUpstreamIpEndPoint(entry, out IPEndPoint? ep) || ep is null)
        {
            failures.Add($"{settingPath} entry '{entry}' must be a valid IP address or IP:Port with port 1..65535 (hostnames are disallowed because system DNS is disabled).");
            return false;
        }

        IPAddress epIp = ep.Address.IsIPv4MappedToIPv6 ? ep.Address.MapToIPv4() : ep.Address;
        if (bindIp is not null && (ep.Port == tcpPort || ep.Port == udpPort))
        {
            if (epIp.Equals(bindIp) ||
                ((bindIp.Equals(IPAddress.Any) || bindIp.Equals(IPAddress.IPv6Any)) && IPAddress.IsLoopback(epIp)))
            {
                failures.Add($"{settingPath} entry '{entry}' points to this DNS server's own listening port.");
                return false;
            }
        }

        return enableIPv6 || epIp.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6;
    }
}
