#nullable enable

using InfinityOfficialNetwork.Utilities.DnsServer.Caching;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Hosting;
using InfinityOfficialNetwork.Utilities.DnsServer.Networking;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer;

/// <summary>
/// Dependency injection registration extensions wiring all DNS server singletons, mockable networking factories,
/// validation services, and hosted background services inside <c>InfinityOfficialNetwork.Utilities.DnsServer.Services</c>.
/// </summary>
internal static class DnsServerServiceCollectionExtensions
{
    /// <summary>
    /// Registers all core DNS server services, networking factory, resolver singletons, and hosted services.
    /// </summary>
    /// <param name="services">Target service collection.</param>
    /// <param name="runtimeControl">Runtime control parameters parsed by the host.</param>
    /// <param name="configureOptions">Optional host/CLI override callback applied after configuration binding.</param>
    /// <returns>The updated <see cref="IServiceCollection"/> for chaining.</returns>
    public static IServiceCollection AddDnsServerServices(
        this IServiceCollection services,
        DnsServerRuntimeControl runtimeControl,
        Action<DnsServerOptions>? configureOptions = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(runtimeControl);

        OptionsBuilder<DnsServerOptions> optionsBuilder = services
            .AddOptions<DnsServerOptions>()
            .BindConfiguration("DnsServer");
        if (configureOptions is not null)
        {
            optionsBuilder.Configure(configureOptions);
        }

        services.AddSingleton(runtimeControl);
        services.AddSingleton<IValidateOptions<DnsServerOptions>, DnsServerOptionsValidator>();
        services.AddSingleton<INetworkTransportFactory, SocketNetworkTransportFactory>();
        services.AddSingleton<DnsRoutingMatcher>();
        services.AddSingleton<IDnsRecordCache, DnsRecordCache>();
        services.AddSingleton<DnssecValidationOptions>(sp =>
        {
            DnsServerOptions opts = sp.GetRequiredService<IOptions<DnsServerOptions>>().Value;
            return opts.Dnssec.ToValidationOptions(
                opts.Cache.MinRecordTtlSeconds,
                opts.Cache.MaxPositiveTtlSeconds,
                opts.Cache.MaxNegativeTtlSeconds);
        });
        services.AddSingleton<IDnssecValidator, DnssecValidator>();
        services.AddSingleton<UpstreamServerHealthManager>();
        services.AddSingleton<DnsTrafficAnomalyModeler>();
        services.AddSingleton<IDnsTcpConnectionPool, DnsTcpConnectionPool>();
        services.AddSingleton<UpstreamTransportExecutor>();
        services.AddSingleton<IDnsRecursiveResolver, DnsRecursiveResolver>();

        services.AddHostedService<DnsServerHost>();
        services.AddHostedService<DnsServerTelemetryService>();
        services.AddHostedService<DnsCacheScrubberService>();

        return services;
    }
}
