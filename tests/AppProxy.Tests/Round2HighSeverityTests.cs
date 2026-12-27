using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using AppProxy.Core.Services;
using Xunit;

namespace AppProxy.Tests;

public class Round2HighSeverityTests
{
    [Theory]
    [InlineData("0.0.0.0", true)]
    [InlineData("0.1.2.3", true)]
    [InlineData("224.0.0.1", true)]
    [InlineData("239.255.255.250", true)]
    [InlineData("ff02::1", true)]
    [InlineData("::127.0.0.1", true)]
    [InlineData("::ffff:10.0.0.1", true)]
    [InlineData("1.1.1.1", false)]
    [InlineData("8.8.8.8", false)]
    [InlineData("2606:4700:4700::1111", false)]
    public void ProxySubscriptionService_IsPrivateOrLoopbackAddress_BlocksExtendedRanges(string ipStr, bool expected)
    {
        Assert.True(IPAddress.TryParse(ipStr, out IPAddress? ip));
        Assert.Equal(expected, ProxySubscriptionService.IsPrivateOrLoopbackAddress(ip!));
        Assert.Equal(expected, ProxySubscriptionService.IsLoopbackOrPrivateHost(ipStr));
    }

    [Fact]
    public async Task ProxySubscriptionService_FetchAsync_RejectsCrossHostPrivateRedirectFromLoopback()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        Task serverTask = Task.Run(async () =>
        {
            using TcpClient client = await listener.AcceptTcpClientAsync(cts.Token);
            using NetworkStream stream = client.GetStream();
            byte[] reqBuf = new byte[4096];
            _ = await stream.ReadAsync(reqBuf, cts.Token);
            string resp =
                "HTTP/1.1 302 Found\r\n" +
                "Location: http://169.254.169.254/latest/meta-data/\r\n" +
                "Content-Length: 0\r\n" +
                "Connection: close\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(resp), cts.Token);
        }, cts.Token);

        var ex = await Assert.ThrowsAsync<InvalidDataException>(() =>
            ProxySubscriptionService.FetchAsync(
                $"http://127.0.0.1:{port}/sub",
                allowXrayProtocols: true,
                bypassGlobalTun: false,
                ct: cts.Token));

        await serverTask;
        Assert.Contains("169.254.169.254", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task XrayCoreManager_DownloadFromReleaseApiAsync_RejectsRedirectToUntrustedHostBeforeFollowing()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxy_XrayRedirTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        string assetName = "Xray-windows-64.zip";
        string releaseJson =
            $$"""
            {
              "tag_name": "v25.0.0",
              "assets": [
                { "name": "{{assetName}}", "browser_download_url": "http://127.0.0.1:{{port}}/redirect" }
              ]
            }
            """;

        Task serverTask = Task.Run(async () =>
        {
            for (int i = 0; i < 2; i++)
            {
                using TcpClient client = await listener.AcceptTcpClientAsync(cts.Token);
                using NetworkStream stream = client.GetStream();
                byte[] buf = new byte[4096];
                int n = await stream.ReadAsync(buf, cts.Token);
                string req = Encoding.ASCII.GetString(buf, 0, n);
                string firstLine = req.Split("\r\n")[0];
                string resp;
                if (firstLine.Contains("/release", StringComparison.Ordinal))
                {
                    byte[] body = Encoding.UTF8.GetBytes(releaseJson);
                    resp = $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n";
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(resp), cts.Token);
                    await stream.WriteAsync(body, cts.Token);
                }
                else
                {
                    resp = "HTTP/1.1 302 Found\r\nLocation: https://evil.example.com/xray.zip\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(resp), cts.Token);
                }
            }
        }, cts.Token);

        try
        {
            var ex = await Assert.ThrowsAsync<InvalidDataException>(() =>
                XrayCoreManager.DownloadFromReleaseApiAsync(
                    $"http://127.0.0.1:{port}/release",
                    baseDir: tempDir,
                    bypassGlobalTun: false,
                    ct: cts.Token,
                    versionDetector: (_, _) => Task.FromResult<string?>("Xray 25.0.0")));

            await serverTask;
            Assert.Contains("evil.example.com", ex.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task XrayCoreManager_DownloadFromReleaseApiAsync_RejectsOversizedReleaseJson()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxy_XrayBigJson_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        Task serverTask = Task.Run(async () =>
        {
            using TcpClient client = await listener.AcceptTcpClientAsync(cts.Token);
            using NetworkStream stream = client.GetStream();
            byte[] buf = new byte[4096];
            _ = await stream.ReadAsync(buf, cts.Token);
            string resp =
                "HTTP/1.1 200 OK\r\n" +
                "Content-Type: application/json\r\n" +
                "Content-Length: 5242880\r\n" +
                "Connection: close\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(resp), cts.Token);
        }, cts.Token);

        try
        {
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                XrayCoreManager.DownloadFromReleaseApiAsync(
                    $"http://127.0.0.1:{port}/release",
                    baseDir: tempDir,
                    bypassGlobalTun: false,
                    ct: cts.Token,
                    versionDetector: (_, _) => Task.FromResult<string?>("Xray 25.0.0")));

            await serverTask;
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public void LocalUdpProxyRelay_HasBoundedFlowLimit()
    {
        Assert.InRange(LocalUdpProxyRelay.MaxActiveFlows, 64, 4096);
    }
}
