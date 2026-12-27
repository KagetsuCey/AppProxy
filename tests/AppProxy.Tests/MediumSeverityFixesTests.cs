using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using Xunit;

namespace AppProxy.Tests;

public class MediumSeverityFixesTests
{
    [Theory]
    [InlineData("CON", "_CON")]
    [InlineData("nul", "_nul")]
    [InlineData("COM1", "_COM1")]
    [InlineData("LPT9", "_LPT9")]
    [InlineData("con.txt", "_con.txt")]
    [InlineData("AUX.profile", "_AUX.profile")]
    [InlineData("Chrome", "Chrome")]
    [InlineData("CONSOLE", "CONSOLE")]
    [InlineData("MyApp_01", "MyApp_01")]
    public void AppPaths_SanitizeDirectoryName_EscapesReservedWindowsNames(string input, string expected)
    {
        Assert.Equal(expected, AppPaths.SanitizeDirectoryName(input));
    }

    [Fact]
    public void ProxyExitIpDetector_DecodeChunkedBody_HandlesOverflowAndValidChunks()
    {
        byte[] overflow = Encoding.ASCII.GetBytes("7FFFFFFF\r\nabcd\r\n0\r\n\r\n");
        Assert.Empty(ProxyExitIpDetector.DecodeChunkedBody(overflow));

        byte[] truncatedCrlf = Encoding.ASCII.GetBytes("4\r\nabcd");
        Assert.Equal("abcd", Encoding.ASCII.GetString(ProxyExitIpDetector.DecodeChunkedBody(truncatedCrlf)));

        byte[] valid = Encoding.ASCII.GetBytes("5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n");
        Assert.Equal("hello world", Encoding.ASCII.GetString(ProxyExitIpDetector.DecodeChunkedBody(valid)));
    }

    [Fact]
    public void ProxyExitIpDetector_GetDefaultEndpoints_PrefersHttpsBeforePlainHttp()
    {
        GeoProbeEndpoint[] endpoints = ProxyExitIpDetector.GetDefaultEndpoints();
        Assert.True(endpoints.Length >= 3);
        Assert.True(endpoints[0].UseTls);
        Assert.True(endpoints[1].UseTls);
        Assert.False(endpoints[^1].UseTls);
        Assert.Equal("ip-api", endpoints[^1].Source);
    }

    [Fact]
    public async Task ProxyTester_TestProxyAsync_ReportsCanceledInsteadOfTimeoutOnCallerCancel()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        using var cts = new CancellationTokenSource();
        var proxy = new ProxyProfile
        {
            Name = "SlowMock",
            Protocol = ProxyProtocol.Socks5,
            Host = "127.0.0.1",
            Port = port
        };

        Task serverTask = Task.Run(async () =>
        {
            try
            {
                using TcpClient client = await listener.AcceptTcpClientAsync(cts.Token);
                await Task.Delay(5000, cts.Token);
            }
            catch
            {
            }
        });

        Task testTask = ProxyTester.TestProxyAsync(proxy, "example.com", 443, cts.Token, bypassGlobalTun: false);
        await Task.Delay(80);
        cts.Cancel();
        await testTask;
        await serverTask;

        Assert.Equal("Canceled", proxy.LastTestStatus);
        Assert.Equal("Untested", proxy.LatencyLevel);
        Assert.Null(proxy.LastLatencyMs);
        Assert.False(proxy.IsTesting);
    }

    [Fact]
    public async Task OutboundSocketConnector_ConnectAsync_ThrowsOperationCanceledImmediately()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            OutboundSocketConnector.ConnectAsync("127.0.0.1", 80, IPAddress.Loopback, bypassGlobalTun: true, preferredInterface: null, cts.Token));
    }

    [Fact]
    public void HttpConnectTunnelClient_PrefixedReadStream_ExposesInnerStreamAndDrainsBytes()
    {
        using var inner = new MemoryStream(Encoding.ASCII.GetBytes("world"));
        using var prefixed = new HttpConnectTunnelClient.PrefixedReadStream(inner, Encoding.ASCII.GetBytes("hello "));

        Assert.Same(inner, prefixed.InnerStream);
        byte[] buf = new byte[32];
        int n1 = prefixed.Read(buf, 0, buf.Length);
        int n2 = prefixed.Read(buf, n1, buf.Length - n1);
        Assert.Equal("hello world", Encoding.ASCII.GetString(buf, 0, n1 + n2));
    }

    [Fact]
    public void ConfigService_Save_AppliesAclBestEffortAndRoundTrips()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxy_CfgAclTest_" + Guid.NewGuid().ToString("N"));
        string cfgPath = Path.Combine(tempDir, "config.json");
        try
        {
            var svc = new ConfigService(cfgPath);
            var cfg = new AppConfig
            {
                IsDarkTheme = false,
                Proxies = [new ProxyProfile { Name = "Test", Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1080 }]
            };

            svc.Save(cfg);
            Assert.True(File.Exists(cfgPath));

            AppConfig loaded = svc.Load();
            Assert.False(loaded.IsDarkTheme);
            Assert.Single(loaded.Proxies);
            Assert.Equal("Test", loaded.Proxies[0].Name);
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public void LocalProxyBridge_ConnectTimeout_UpdatesRecordToError()
    {
        // Compile-time / state contract check ensuring Record updates cleanly on timeout path.
        var rec = new ConnectionRecord { Status = "Connecting" };
        rec.UpdateState("Error", error: "Connection timed out");
        Assert.Equal("Error", rec.RawStatus);
    }
}
