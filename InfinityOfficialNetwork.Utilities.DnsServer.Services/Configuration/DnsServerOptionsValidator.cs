#nullable enable

using System.Globalization;
using System.Net;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

/// <summary>
/// Startup options validator enforcing listener bindings, resolution forwarders, upstream transport/retry/throttle/keep-alive bounds,
/// DNSSEC settings, cache/priority/scraping invariants, traffic protection limits, and conditional routing rules.
/// </summary>
internal sealed class DnsServerOptionsValidator : IValidateOptions<DnsServerOptions>
{
    private static readonly TimeSpan MaxSupportedTimerDuration = TimeSpan.FromDays(30);

    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, DnsServerOptions options)
    {
        if (options is null)
        {
            return ValidateOptionsResult.Fail("DnsServer configuration section is missing.");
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
        if (options.Security is null) failures.Add("DnsServer.Security section cannot be null.");
        if (options.TrafficProtection is null) failures.Add("DnsServer.TrafficProtection section cannot be null.");
        if (options.Logging is null) failures.Add("DnsServer.Logging section cannot be null.");

        // Listener
        IPAddress? bindIp = null;
        if (string.IsNullOrWhiteSpace(listener.BindHost) || !IPAddress.TryParse(listener.BindHost, out bindIp))
        {
            failures.Add($"Listener.BindHost '{listener.BindHost}' must be a valid IPv4 or IPv6 address literal.");
        }
        else if (!options.EnableIPv6 &&
                 bindIp.AddressFamily == AddressFamily.InterNetworkV6 &&
                 !bindIp.IsIPv4MappedToIPv6 &&
                 !bindIp.Equals(IPAddress.IPv6Any))
        {
            failures.Add($"Listener.BindHost '{listener.BindHost}' cannot be an IPv6 address when EnableIPv6 is false.");
        }

        if (listener.UdpPort is < 1 or > 65535)
            failures.Add($"Listener.UdpPort ({listener.UdpPort}) must be between 1 and 65535.");
        if (listener.TcpPort is < 1 or > 65535)
            failures.Add($"Listener.TcpPort ({listener.TcpPort}) must be between 1 and 65535.");
        if (listener.MaxConcurrentClientHandlers < 1)
            failures.Add("Listener.MaxConcurrentClientHandlers must be >= 1.");
        if (listener.MaxConcurrentTcpConnections < 1)
            failures.Add("Listener.MaxConcurrentTcpConnections must be >= 1.");
        if (listener.MaxInFlightQueriesPerTcpConnection < 1)
            failures.Add("Listener.MaxInFlightQueriesPerTcpConnection must be >= 1.");
        if (listener.ClientTcpIdleTimeoutSeconds is < 5 or > 6553)
            failures.Add("Listener.ClientTcpIdleTimeoutSeconds must be between 5 and 6553 (RFC 7828 range).");
        if (listener.MaxUdpResponseSize is < 512 or > 4096)
            failures.Add("Listener.MaxUdpResponseSize must be between 512 and 4096.");

        // Resolution
        if (!Enum.IsDefined(resolution.Mode))
            failures.Add($"Resolution.Mode '{resolution.Mode}' is not a valid DnsResolutionMode value.");

        if (resolution.Mode == DnsResolutionMode.PredefinedUpstream)
        {
            if (resolution.UpstreamForwarders is null || resolution.UpstreamForwarders.Count == 0)
            {
                failures.Add("Resolution.UpstreamForwarders must contain at least one IP or IP:Port endpoint when Resolution.Mode is PredefinedUpstream.");
            }
            else
            {
                bool hasIPv4 = false;
                foreach (string entry in resolution.UpstreamForwarders)
                {
                    ValidateEndpointEntry("Resolution.UpstreamForwarders", entry, options.EnableIPv6, bindIp, listener.UdpPort, listener.TcpPort, failures, ref hasIPv4);
                }

                if (!options.EnableIPv6 && !hasIPv4)
                    failures.Add("Resolution.UpstreamForwarders must include at least one IPv4 endpoint when EnableIPv6 is false.");
            }
        }

        if (resolution.QueryBudget <= TimeSpan.Zero || resolution.QueryBudget > MaxSupportedTimerDuration)
            failures.Add("Resolution.QueryBudget must be positive and <= 30 days.");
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

        // Upstream
        if (upstream.TcpConnectTimeout <= TimeSpan.Zero || upstream.TcpConnectTimeout > MaxSupportedTimerDuration)
            failures.Add("Upstream.TcpConnectTimeout must be positive and <= 30 days.");
        if (upstream.QueryTimeout <= TimeSpan.Zero || upstream.QueryTimeout > MaxSupportedTimerDuration)
            failures.Add("Upstream.QueryTimeout must be positive and <= 30 days.");

        DnsUpstreamRetryOptions retry = upstream.Retry ?? new DnsUpstreamRetryOptions();
        if (upstream.Retry is null) failures.Add("DnsServer.Upstream.Retry section cannot be null.");
        if (retry.MaxRetries is < 0 or > 20)
            failures.Add("Upstream.Retry.MaxRetries must be between 0 and 20.");
        if (retry.BaseDelay < TimeSpan.Zero || retry.BaseDelay > MaxSupportedTimerDuration)
            failures.Add("Upstream.Retry.BaseDelay must be between 0 and 30 days.");
        if (retry.MaxDelay < retry.BaseDelay || retry.MaxDelay > MaxSupportedTimerDuration)
            failures.Add("Upstream.Retry.MaxDelay must be >= BaseDelay and <= 30 days.");
        if (retry.BackoffBaseDuration < TimeSpan.Zero || retry.BackoffBaseDuration > MaxSupportedTimerDuration)
            failures.Add("Upstream.Retry.BackoffBaseDuration must be between 0 and 30 days.");
        if (retry.BackoffMaxDuration < retry.BackoffBaseDuration || retry.BackoffMaxDuration > MaxSupportedTimerDuration)
            failures.Add("Upstream.Retry.BackoffMaxDuration must be >= BackoffBaseDuration and <= 30 days.");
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
        if (throttle.MaxGlobalRpm < 0)
            failures.Add("Upstream.Throttle.MaxGlobalRpm cannot be negative.");
        if (throttle.MaxBackgroundRpm < 0)
            failures.Add("Upstream.Throttle.MaxBackgroundRpm cannot be negative.");
        if (throttle.MaxConcurrentRequests < 0)
            failures.Add("Upstream.Throttle.MaxConcurrentRequests cannot be negative.");
        if (throttle.ReservedLiveConcurrency < 0)
            failures.Add("Upstream.Throttle.ReservedLiveConcurrency cannot be negative.");
        else if (throttle.MaxConcurrentRequests > 0 && throttle.ReservedLiveConcurrency >= throttle.MaxConcurrentRequests)
            failures.Add("Upstream.Throttle.ReservedLiveConcurrency must be < MaxConcurrentRequests when MaxConcurrentRequests is positive.");
        if (throttle.AdaptiveMinMultiplier is < 0.05 or > 1.0)
            failures.Add("Upstream.Throttle.AdaptiveMinMultiplier must be between 0.05 and 1.0.");
        if (throttle.AdaptiveDecayFactor is < 0.2 or > 0.95)
            failures.Add("Upstream.Throttle.AdaptiveDecayFactor must be between 0.2 and 0.95.");
        if (throttle.AdaptiveRecoveryStep is < 0.005 or > 0.5)
            failures.Add("Upstream.Throttle.AdaptiveRecoveryStep must be between 0.005 and 0.5.");
        if (throttle.HighLatencyThresholdMs < 1)
            failures.Add("Upstream.Throttle.HighLatencyThresholdMs must be >= 1.");
        if (throttle.ClientQuietWindow < TimeSpan.Zero || throttle.ClientQuietWindow > MaxSupportedTimerDuration)
            failures.Add("Upstream.Throttle.ClientQuietWindow must be between 0 and 30 days.");
        if (throttle.StatisticalEpochDuration < TimeSpan.FromSeconds(1) || throttle.StatisticalEpochDuration > TimeSpan.FromHours(1))
            failures.Add("Upstream.Throttle.StatisticalEpochDuration must be between 1 second and 1 hour.");
        if (throttle.StatisticalMinSamplesPerEpoch is < 1 or > 1000)
            failures.Add("Upstream.Throttle.StatisticalMinSamplesPerEpoch must be between 1 and 1000.");
        if (throttle.StatisticalMinAdaptiveRpm < 1)
            failures.Add("Upstream.Throttle.StatisticalMinAdaptiveRpm must be >= 1.");
        if (!double.IsFinite(throttle.StatisticalFailurePenaltyExponent) || throttle.StatisticalFailurePenaltyExponent is < 0.5 or > 5.0)
            failures.Add("Upstream.Throttle.StatisticalFailurePenaltyExponent must be between 0.5 and 5.0.");

        DnsUpstreamKeepAliveOptions keepAlive = upstream.KeepAlive ?? new DnsUpstreamKeepAliveOptions();
        if (upstream.KeepAlive is null) failures.Add("DnsServer.Upstream.KeepAlive section cannot be null.");
        if (keepAlive.IdleTimeout <= TimeSpan.Zero || keepAlive.IdleTimeout > MaxSupportedTimerDuration)
            failures.Add("Upstream.KeepAlive.IdleTimeout must be positive and <= 30 days.");
        if (keepAlive.MinAdaptiveIdleTimeout <= TimeSpan.Zero || keepAlive.MinAdaptiveIdleTimeout > keepAlive.IdleTimeout)
            failures.Add("Upstream.KeepAlive.MinAdaptiveIdleTimeout must be positive and <= IdleTimeout.");
        if (keepAlive.ProbeInterval <= TimeSpan.Zero || keepAlive.ProbeInterval > MaxSupportedTimerDuration)
            failures.Add("Upstream.KeepAlive.ProbeInterval must be positive and <= 30 days.");
        if (keepAlive.MinAdaptiveProbeInterval <= TimeSpan.Zero || keepAlive.MinAdaptiveProbeInterval > keepAlive.ProbeInterval)
            failures.Add("Upstream.KeepAlive.MinAdaptiveProbeInterval must be positive and <= ProbeInterval.");
        if (keepAlive.AdaptiveShrinkFactor is < 0.2 or > 0.95)
            failures.Add("Upstream.KeepAlive.AdaptiveShrinkFactor must be between 0.2 and 0.95.");
        if (keepAlive.SocketKeepAliveTime <= TimeSpan.Zero || keepAlive.SocketKeepAliveTime > TimeSpan.FromHours(24))
            failures.Add("Upstream.KeepAlive.SocketKeepAliveTime must be positive and <= 24 hours.");
        if (keepAlive.SocketKeepAliveInterval <= TimeSpan.Zero || keepAlive.SocketKeepAliveInterval > TimeSpan.FromHours(1))
            failures.Add("Upstream.KeepAlive.SocketKeepAliveInterval must be positive and <= 1 hour.");
        if (keepAlive.SocketKeepAliveRetryCount is < 1 or > 20)
            failures.Add("Upstream.KeepAlive.SocketKeepAliveRetryCount must be between 1 and 20.");
        if (keepAlive.DsoUnsupportedCacheTtl < TimeSpan.Zero || keepAlive.DsoUnsupportedCacheTtl > MaxSupportedTimerDuration)
            failures.Add("Upstream.KeepAlive.DsoUnsupportedCacheTtl must be between 0 and 30 days.");

        // DNSSEC
        if (dnssec.ClockSkewSeconds is < 0 or > 86400)
            failures.Add("Dnssec.ClockSkewSeconds must be between 0 and 86400 seconds.");
        if (dnssec.MaxNsec3Iterations is < 0 or > 2500)
            failures.Add("Dnssec.MaxNsec3Iterations must be between 0 and 2500.");
        if (dnssec.MaxZoneTrustCacheEntries < 100)
            failures.Add("Dnssec.MaxZoneTrustCacheEntries must be >= 100.");
        if (dnssec.ChainFetchTimeout <= TimeSpan.Zero || dnssec.ChainFetchTimeout > MaxSupportedTimerDuration)
            failures.Add("Dnssec.ChainFetchTimeout must be positive and <= 30 days.");

        // Cache core
        if (cache.ScrubberIntervalSeconds < 1)
            failures.Add("Cache.ScrubberIntervalSeconds must be >= 1.");
        if (cache.StatsIntervalSeconds < 0)
            failures.Add("Cache.StatsIntervalSeconds cannot be negative.");
        if (cache.MinRecordTtlSeconds > 2_592_000)
            failures.Add("Cache.MinRecordTtlSeconds must be <= 2592000 (30 days).");
        if (cache.MaxPositiveTtlSeconds < 1)
            failures.Add("Cache.MaxPositiveTtlSeconds must be >= 1.");
        if (cache.MaxNegativeTtlSeconds < 1)
            failures.Add("Cache.MaxNegativeTtlSeconds must be >= 1.");
        if (cache.FallbackNegativeTtlSeconds > cache.MaxNegativeTtlSeconds)
            failures.Add("Cache.FallbackNegativeTtlSeconds cannot exceed Cache.MaxNegativeTtlSeconds.");
        if (cache.MaxRecordEntries < 5000)
            failures.Add("Cache.MaxRecordEntries must be >= 5000.");
        if (cache.MaxDelegationEntries < 100)
            failures.Add("Cache.MaxDelegationEntries must be >= 100.");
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

        // Cache.Priority
        DnsCachePriorityOptions priority = cache.Priority ?? new DnsCachePriorityOptions();
        if (cache.Priority is null) failures.Add("DnsServer.Cache.Priority section cannot be null.");
        if (priority.RequestThreshold < 1)
            failures.Add("Cache.Priority.RequestThreshold must be >= 1.");
        if (priority.RefetchTtlPercentElapsed is < 1 or > 99)
            failures.Add("Cache.Priority.RefetchTtlPercentElapsed must be between 1 and 99.");
        if (priority.RefetchMaxLeadTimeSeconds < 1)
            failures.Add("Cache.Priority.RefetchMaxLeadTimeSeconds must be >= 1.");
        if (priority.MaxConcurrentRefreshes < 1)
            failures.Add("Cache.Priority.MaxConcurrentRefreshes must be >= 1.");
        if (priority.MaxRefreshesPerMinute < 0)
            failures.Add("Cache.Priority.MaxRefreshesPerMinute cannot be negative.");
        if (priority.MaxRefreshTargetsPerCycle < 0)
            failures.Add("Cache.Priority.MaxRefreshTargetsPerCycle cannot be negative.");
        if (priority.RefreshJitterMaxPercent is < 0 or > 25)
            failures.Add("Cache.Priority.RefreshJitterMaxPercent must be between 0 and 25.");
        if (priority.RefreshMissingCooldown < TimeSpan.Zero || priority.RefreshMissingCooldown > MaxSupportedTimerDuration)
            failures.Add("Cache.Priority.RefreshMissingCooldown must be between 0 and 30 days.");
        if (priority.RefreshHistoryRetention < TimeSpan.Zero || priority.RefreshHistoryRetention > MaxSupportedTimerDuration)
            failures.Add("Cache.Priority.RefreshHistoryRetention must be between 0 and 30 days.");
        if (priority.PersistInterval < TimeSpan.Zero || priority.PersistInterval > MaxSupportedTimerDuration)
            failures.Add("Cache.Priority.PersistInterval must be between 0 and 30 days.");
        if (string.IsNullOrWhiteSpace(priority.FilePath))
            failures.Add("Cache.Priority.FilePath cannot be empty.");
        if (priority.MaxObservedQueryTypesPerDomain < 1)
            failures.Add("Cache.Priority.MaxObservedQueryTypesPerDomain must be >= 1.");
        if (priority.MaxObservedQueryTypesForPriorityDomain < priority.MaxObservedQueryTypesPerDomain)
            failures.Add("Cache.Priority.MaxObservedQueryTypesForPriorityDomain must be >= MaxObservedQueryTypesPerDomain.");

        // Cache.Scraping
        DnsCacheScrapeOptions scraping = cache.Scraping ?? new DnsCacheScrapeOptions();
        if (cache.Scraping is null) failures.Add("DnsServer.Cache.Scraping section cannot be null.");
        if (scraping.Timeout <= TimeSpan.Zero || scraping.Timeout > MaxSupportedTimerDuration)
            failures.Add("Cache.Scraping.Timeout must be positive and <= 30 days.");
        if (scraping.MaxRequestsPerUpstreamPerMinute < 0)
            failures.Add("Cache.Scraping.MaxRequestsPerUpstreamPerMinute cannot be negative.");
        if (scraping.MaxConsecutiveFailures < 1)
            failures.Add("Cache.Scraping.MaxConsecutiveFailures must be >= 1.");
        if (scraping.FailureDeferralDuration < TimeSpan.Zero || scraping.FailureDeferralDuration > MaxSupportedTimerDuration)
            failures.Add("Cache.Scraping.FailureDeferralDuration must be between 0 and 30 days.");
        if (scraping.QueueCapacity < 0)
            failures.Add("Cache.Scraping.QueueCapacity cannot be negative.");
        if (scraping.StartupInitialDelay < TimeSpan.Zero || scraping.StartupInitialDelay > MaxSupportedTimerDuration)
            failures.Add("Cache.Scraping.StartupInitialDelay must be between 0 and 30 days.");
        if (scraping.MaxDomainsPerMinute < 0)
            failures.Add("Cache.Scraping.MaxDomainsPerMinute cannot be negative.");
        if (scraping.MaxConcurrentDomains < 1)
            failures.Add("Cache.Scraping.MaxConcurrentDomains must be >= 1.");
        if (scraping.MaxTypeWorkersPerDomain < 1)
            failures.Add("Cache.Scraping.MaxTypeWorkersPerDomain must be >= 1.");
        if (scraping.MaxPrimaryTypeFailures < 1)
            failures.Add("Cache.Scraping.MaxPrimaryTypeFailures must be >= 1.");
        if (scraping.MaxSecondaryTypeFailures < 1)
            failures.Add("Cache.Scraping.MaxSecondaryTypeFailures must be >= 1.");
        if (scraping.DedupWindow < TimeSpan.Zero || scraping.DedupWindow > MaxSupportedTimerDuration)
            failures.Add("Cache.Scraping.DedupWindow must be between 0 and 30 days.");

        if (scraping.Types is null || scraping.Types.Count == 0)
        {
            failures.Add("Cache.Scraping.Types must contain at least one queryable DNS record type.");
        }
        else
        {
            foreach (string rawType in scraping.Types)
            {
                if (!DnsTypes.TryParseRecordType(rawType, out ushort rrType) || rrType is 0 or 41 or 251 or 252 or 255)
                {
                    failures.Add($"Cache.Scraping.Types contains invalid or non-scrapeable RR type '{rawType}'.");
                }
            }
        }

        // Traffic protection
        if (trafficProtection.EwmaWindowSeconds is < 1.0 or > 3600.0 || !double.IsFinite(trafficProtection.EwmaWindowSeconds))
            failures.Add("TrafficProtection.EwmaWindowSeconds must be between 1 and 3600 seconds.");
        if (trafficProtection.ClientBurstQpsThreshold <= 0.0 || !double.IsFinite(trafficProtection.ClientBurstQpsThreshold))
            failures.Add("TrafficProtection.ClientBurstQpsThreshold must be positive.");
        if (trafficProtection.ClientErrorRatioThreshold is < 0.05 or > 1.0 || !double.IsFinite(trafficProtection.ClientErrorRatioThreshold))
            failures.Add("TrafficProtection.ClientErrorRatioThreshold must be between 0.05 and 1.0.");
        if (trafficProtection.MaxMalformedPacketsPerClientWindow < 1)
            failures.Add("TrafficProtection.MaxMalformedPacketsPerClientWindow must be >= 1.");
        if (trafficProtection.MalformedClientMuteDuration < TimeSpan.Zero || trafficProtection.MalformedClientMuteDuration > MaxSupportedTimerDuration)
            failures.Add("TrafficProtection.MalformedClientMuteDuration must be between 0 and 30 days.");
        if (trafficProtection.WaterTortureSubdomainRateThreshold <= 0.0 || !double.IsFinite(trafficProtection.WaterTortureSubdomainRateThreshold))
            failures.Add("TrafficProtection.WaterTortureSubdomainRateThreshold must be positive.");
        if (trafficProtection.WaterTortureFailureRatioThreshold is < 0.05 or > 1.0 || !double.IsFinite(trafficProtection.WaterTortureFailureRatioThreshold))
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
        if (trafficProtection.MaxTrackedZonesAndDomains < 128)
            failures.Add("TrafficProtection.MaxTrackedZonesAndDomains must be >= 128.");

        // Logging
        if (logging.TelemetryIntervalSeconds < 0)
            failures.Add("Logging.TelemetryIntervalSeconds cannot be negative.");
        if (logging.UpstreamStatsIntervalSeconds < 0)
            failures.Add("Logging.UpstreamStatsIntervalSeconds cannot be negative.");
        if (logging.TopUpstreamServersLimit < 1)
            failures.Add("Logging.TopUpstreamServersLimit must be >= 1.");
        if (logging.LogChannelCapacity < 100)
            failures.Add("Logging.LogChannelCapacity must be >= 100.");

        // Routing rules
        if (routing.Rules is not null)
        {
            for (int i = 0; i < routing.Rules.Count; i++)
            {
                DnsRoutingRuleOptions rule = routing.Rules[i];
                if (rule is null)
                {
                    failures.Add($"Routing.Rules[{i}] cannot be null.");
                    continue;
                }

                if (string.IsNullOrWhiteSpace(rule.Zone))
                {
                    failures.Add($"Routing.Rules[{i}].Zone cannot be empty.");
                }
                else
                {
                    string z = rule.Zone.Trim();
                    if (z.Contains('/'))
                    {
                        if (!DnsRoutingMatcher.TryParseIpCidr(z, out _, out _, out _, out _))
                            failures.Add($"Routing.Rules[{i}].Zone '{rule.Zone}' is not a valid IP CIDR prefix.");
                    }
                    else if (!IPAddress.TryParse(z, out _))
                    {
                        string normalized = DnsNameUtil.NormalizeFqdn(z);
                        if (!DnsWireProtocol.TryEncodeDomainName(normalized).IsSuccess)
                            failures.Add($"Routing.Rules[{i}].Zone '{rule.Zone}' is not a valid domain name or IP/CIDR.");
                    }
                }

                if (rule.Nameservers is null || rule.Nameservers.Count == 0)
                {
                    failures.Add($"Routing.Rules[{i}].Nameservers must contain at least one IP or IP:Port endpoint.");
                }
                else
                {
                    bool hasIPv4 = false;
                    foreach (string ns in rule.Nameservers)
                    {
                        ValidateEndpointEntry($"Routing.Rules[{i}].Nameservers", ns, options.EnableIPv6, bindIp, listener.UdpPort, listener.TcpPort, failures, ref hasIPv4);
                    }
                }
            }
        }

        return failures.Count > 0 ? ValidateOptionsResult.Fail(failures) : ValidateOptionsResult.Success;
    }

    private static void ValidateEndpointEntry(
        string field,
        string entry,
        bool enableIPv6,
        IPAddress? bindIp,
        int udpPort,
        int tcpPort,
        List<string> failures,
        ref bool hasIPv4)
    {
        if (!TryParseUpstreamIpEndPoint(entry, out IPEndPoint? ep) || ep is null)
        {
            failures.Add($"{field} entry '{entry}' must be a valid IP or IP:Port (hostnames are disallowed).");
            return;
        }

        if (ep.AddressFamily == AddressFamily.InterNetwork)
        {
            hasIPv4 = true;
        }
        else if (!enableIPv6)
        {
            return;
        }

        if (ep.Address.Equals(IPAddress.Any) || ep.Address.Equals(IPAddress.IPv6Any) ||
            ep.Address.Equals(IPAddress.None) || ep.Address.Equals(IPAddress.IPv6None))
        {
            failures.Add($"{field} entry '{entry}' cannot target an unspecified/broadcast address.");
        }

        if (bindIp is not null && (ep.Port == udpPort || ep.Port == tcpPort))
        {
            bool sameIp = ep.Address.Equals(bindIp) ||
                          (IPAddress.IsLoopback(ep.Address) && IPAddress.IsLoopback(bindIp)) ||
                          (bindIp.Equals(IPAddress.Any) && ep.AddressFamily == AddressFamily.InterNetwork) ||
                          (bindIp.Equals(IPAddress.IPv6Any) && ep.AddressFamily == AddressFamily.InterNetworkV6);
            if (sameIp)
            {
                failures.Add($"{field} entry '{entry}' cannot point to this server's own listening endpoint.");
            }
        }
    }

    /// <summary>
    /// Parses a literal IPv4/IPv6 endpoint string (<c>IP</c>, <c>IPv4:Port</c>, or <c>[IPv6]:Port</c>) without DNS lookups.
    /// </summary>
    /// <param name="raw">Raw endpoint string.</param>
    /// <param name="endPoint">Parsed <see cref="IPEndPoint"/> on success.</param>
    /// <returns><see langword="true"/> when <paramref name="raw"/> represents a valid IP endpoint literal.</returns>
    public static bool TryParseUpstreamIpEndPoint(string raw, out IPEndPoint? endPoint)
    {
        endPoint = null;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        string trimmed = raw.Trim();
        if (trimmed.StartsWith('['))
        {
            int closeBracket = trimmed.IndexOf(']');
            if (closeBracket <= 1) return false;
            string addrPart = trimmed[1..closeBracket];
            if (!IPAddress.TryParse(addrPart, out IPAddress? ip6) || ip6.AddressFamily != AddressFamily.InterNetworkV6)
                return false;

            int port = 53;
            if (closeBracket + 1 < trimmed.Length)
            {
                if (trimmed[closeBracket + 1] != ':') return false;
                string portPart = trimmed[(closeBracket + 2)..];
                if (!int.TryParse(portPart, NumberStyles.None, CultureInfo.InvariantCulture, out port) || port is < 1 or > 65535)
                    return false;
            }

            endPoint = new IPEndPoint(ip6, port);
            return true;
        }

        if (IPAddress.TryParse(trimmed, out IPAddress? bareIp))
        {
            endPoint = new IPEndPoint(bareIp.IsIPv4MappedToIPv6 ? bareIp.MapToIPv4() : bareIp, 53);
            return true;
        }

        int colonIdx = trimmed.LastIndexOf(':');
        if (colonIdx <= 0 || trimmed.IndexOf(':') != colonIdx)
        {
            return false;
        }

        string hostPart = trimmed[..colonIdx];
        string portStr = trimmed[(colonIdx + 1)..];
        if (!IPAddress.TryParse(hostPart, out IPAddress? ipv4) ||
            ipv4.AddressFamily != AddressFamily.InterNetwork ||
            !int.TryParse(portStr, NumberStyles.None, CultureInfo.InvariantCulture, out int parsedPort) ||
            parsedPort is < 1 or > 65535)
        {
            return false;
        }

        endPoint = new IPEndPoint(ipv4, parsedPort);
        return true;
    }
}
