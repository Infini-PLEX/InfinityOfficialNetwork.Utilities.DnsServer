#nullable enable

using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Hosting;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Logging;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Unit;

[TestClass]
public sealed class TransportAndLoggingTests
{
    [TestMethod]
    public async Task TcpStreamFraming_ReadsExactCleanEofAndTruncatedEof()
    {
        // Exact multi-chunk read.
        (InMemoryDuplexStream reader, InMemoryDuplexStream writer) = InMemoryDuplexStream.CreatePair();
        using (reader)
        using (writer)
        {
            writer.EnqueueInboundBytes([]);
            await writer.WriteAsync(new byte[] { 0x01, 0x02 });
            await writer.WriteAsync(new byte[] { 0x03, 0x04 });

            byte[] buf = new byte[4];
            TcpFrameReadResult ok = await TcpStreamFraming.ReadExactOrCleanEofAsync(reader, buf, CancellationToken.None);
            Assert.AreEqual(TcpFrameReadStatus.Success, ok.Status);
            CollectionAssert.AreEqual(new byte[] { 0x01, 0x02, 0x03, 0x04 }, buf);

            // Clean EOF at byte 0.
            writer.CompleteOutbound();
            TcpFrameReadResult eof = await TcpStreamFraming.ReadExactOrCleanEofAsync(reader, buf, CancellationToken.None);
            Assert.AreEqual(TcpFrameReadStatus.CleanEof, eof.Status);
        }

        // Truncated mid-frame EOF.
        (InMemoryDuplexStream reader2, InMemoryDuplexStream writer2) = InMemoryDuplexStream.CreatePair();
        using (reader2)
        using (writer2)
        {
            await writer2.WriteAsync(new byte[] { 0xAA });
            writer2.CompleteOutbound();

            byte[] buf = new byte[2];
            TcpFrameReadResult trunc = await TcpStreamFraming.ReadExactOrCleanEofAsync(reader2, buf, CancellationToken.None);
            Assert.AreEqual(TcpFrameReadStatus.UnexpectedEof, trunc.Status);
        }

        // Faulted stream returns IoError.
        (InMemoryDuplexStream reader3, InMemoryDuplexStream _) = InMemoryDuplexStream.CreatePair();
        using (reader3)
        {
            reader3.FaultInbound(new IOException("reset", new SocketException((int)SocketError.ConnectionReset)));
            TcpFrameReadResult ioErr = await TcpStreamFraming.ReadExactAsync(reader3, new byte[4], CancellationToken.None);
            Assert.AreEqual(TcpFrameReadStatus.IoError, ioErr.Status);
            Assert.AreEqual(SocketError.ConnectionReset, ioErr.SocketErrorCode);
        }
    }

    [TestMethod]
    public async Task DnsServerLoggerProvider_WritesToLogFileAndRespectsRequestToggle()
    {
        string tempLog = Path.Combine(Path.GetTempPath(), $"dns-test-{Guid.NewGuid():N}.log");
        try
        {
            var control = new DnsServerRuntimeControl(IsTestMode: true, TestTimeout: null, LogFilePath: tempLog, EnableRequestLogging: false);
            await using (var provider = new DnsServerLoggerProvider(control, channelCapacity: 256))
            {
                var scopeProvider = new LoggerExternalScopeProvider();
                provider.SetScopeProvider(scopeProvider);

                ILogger reqLogger = provider.CreateLogger("InfinityOfficialNetwork.Utilities.DnsServer.Hosting.DnsServerHost");
                using (DnsRequestContextAccessor.Push(reqLogger, ("ScopeType", "Request"), ("RequestId", 7L)))
                {
                    reqLogger.LogInformation("suppressed-request-msg");
                }

                ILogger sysLogger = provider.CreateLogger("InfinityOfficialNetwork.Utilities.DnsServer.Program");
                using (sysLogger.BeginScope(new DnsLogScope(("ScopeType", "Internal"), ("Component", "UnitTest"))))
                {
                    sysLogger.LogInformation("emitted-internal-msg");
                }
            }

            string content = await File.ReadAllTextAsync(tempLog);
            StringAssert.Contains(content, "emitted-internal-msg");
            Assert.IsFalse(content.Contains("suppressed-request-msg", StringComparison.Ordinal));
        }
        finally
        {
            if (File.Exists(tempLog))
            {
                File.Delete(tempLog);
            }
        }
    }
}
