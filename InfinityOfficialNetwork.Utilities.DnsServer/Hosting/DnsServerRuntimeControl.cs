#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Hosting;

/// <summary>
/// Immutable startup runtime control settings describing automated <c>--test</c> execution mode,
/// configured shutdown timeout, log-file capture path, and per-request log filtering state.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Decouples test-harness lifecycle controls (<c>--test</c>, <c>--timeout=X</c>, <c>0.0.0.0</c> sentinel,
/// log teeing under <c>./public/assets/aistudio/</c>, and per-request log suppression) from <see cref="Configuration.DnsServerOptions"/>
/// validation so pre-validation startup failures can still be logged consistently.
/// </para>
/// <para>
/// <b>Contract:</b> Thread-safe immutable singleton registered cleanly in the DI container before host construction.
/// </para>
/// </remarks>
/// <param name="IsTestMode"><see langword="true"/> when launched with <c>--test</c> (activates timeout shutdown and <c>0.0.0.0</c> sentinel stop).</param>
/// <param name="TestTimeout">Optional shutdown deadline applied automatically while <see cref="IsTestMode"/> is active.</param>
/// <param name="LogFilePath">Optional file path receiving an identical copy of all non-filtered log records (defaulted in <c>--test</c> mode).</param>
/// <param name="EnableRequestLogging"><see langword="false"/> to suppress all <c>ScopeType=Request</c> logs while retaining all <c>ScopeType=Internal</c> logs.</param>
internal sealed record DnsServerRuntimeControl(
    bool IsTestMode,
    TimeSpan? TestTimeout,
    string? LogFilePath,
    bool EnableRequestLogging);
