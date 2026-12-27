using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using Xunit;

namespace AppProxy.Tests;

public class HighSeverityFixesTests
{
    [Theory]
    [InlineData(@"..\..\evil.exe")]
    [InlineData(@"..\app-1.0\evil.exe")]
    [InlineData(@"sub\evil.exe")]
    [InlineData(@"sub/evil.exe")]
    [InlineData(@"C:\Windows\System32\cmd.exe")]
    public void ShortcutResolver_TryResolveSquirrelTarget_RejectsTraversalAndRootedExeNames(string maliciousExeName)
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), "AppProxy_SquirrelTest_" + Guid.NewGuid().ToString("N"));
        string appDir = Path.Combine(tempRoot, "app-1.0.0");
        try
        {
            Directory.CreateDirectory(appDir);
            string updateExe = Path.Combine(tempRoot, "Update.exe");
            File.WriteAllText(updateExe, string.Empty);

            // Create a real file that a traversal path could reach.
            string decoyOutside = Path.Combine(Path.GetDirectoryName(tempRoot)!, "evil.exe");
            string subExe = Path.Combine(appDir, "sub", "evil.exe");
            Directory.CreateDirectory(Path.GetDirectoryName(subExe)!);
            File.WriteAllText(subExe, string.Empty);
            string goodExe = Path.Combine(appDir, "valid.exe");
            File.WriteAllText(goodExe, string.Empty);

            MethodInfo? method = typeof(ShortcutResolver).GetMethod(
                "TryResolveSquirrelTarget",
                BindingFlags.NonPublic | BindingFlags.Static);
            Assert.NotNull(method);

            object[] args = [updateExe, $"--processStart \"{maliciousExeName}\"", tempRoot];
            method!.Invoke(null, args);

            // Must NOT rewrite targetExe when exeName is malicious.
            Assert.Equal(updateExe, (string)args[0]);
            Assert.Contains(maliciousExeName, (string)args[1]);

            // Positive control: a plain filename inside app-1.0.0 still resolves.
            object[] okArgs = [updateExe, "--processStart \"valid.exe\" --process-start-args \"--flag\"", tempRoot];
            method.Invoke(null, okArgs);
            Assert.Equal(goodExe, (string)okArgs[0]);
            Assert.Equal("--flag", (string)okArgs[1]);

            _ = decoyOutside;
        }
        finally
        {
            try { if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, true); } catch { }
        }
    }

    [Fact]
    public void BridgeLaunchRequest_EscapeArgForQuotes_And_BuildEffectiveArguments_SanitizeInput()
    {
        Assert.Equal(@"C:\dir\\", BridgeLaunchRequest.EscapeArgForQuotes(@"C:\dir\"));
        Assert.Equal(@"C:\a b\profile", BridgeLaunchRequest.EscapeArgForQuotes("C:\\a\" b\\profile\r\n\0"));

        var chromeReq = new BridgeLaunchRequest
        {
            AppName = "Chrome",
            ExePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            Arguments = "--no-first-run",
            ProfileDirOverride = "C:\\profiles\\bad\"dir\r\n\\"
        };

        string effectiveChromeArgs = chromeReq.BuildEffectiveArguments(Path.GetTempPath());
        Assert.Equal("--no-first-run --user-data-dir=\"C:\\profiles\\baddir\\\\\"", effectiveChromeArgs);

        var firefoxReq = new BridgeLaunchRequest
        {
            AppName = "Firefox",
            ExePath = @"C:\Program Files\Mozilla Firefox\firefox.exe",
            ProfileDirOverride = @"C:\profiles\ff\"
        };

        string effectiveFfArgs = firefoxReq.BuildEffectiveArguments(Path.GetTempPath());
        Assert.Equal("-profile \"C:\\profiles\\ff\\\\\" -no-remote", effectiveFfArgs);
    }

    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("::1", true)]
    [InlineData("localhost", true)]
    [InlineData("sub.localhost", true)]
    [InlineData("10.0.0.1", true)]
    [InlineData("172.16.0.5", true)]
    [InlineData("192.168.1.1", true)]
    [InlineData("169.254.169.254", true)]
    [InlineData("100.64.0.1", true)]
    [InlineData("fc00::1", true)]
    [InlineData("fe80::1", true)]
    [InlineData("8.8.8.8", false)]
    [InlineData("sub.example.com", false)]
    public void ProxySubscriptionService_IsLoopbackOrPrivateHost_ClassifiesCorrectly(string host, bool expected)
    {
        Assert.Equal(expected, ProxySubscriptionService.IsLoopbackOrPrivateHost(host));
    }

    [Fact]
    public async Task ProxySubscriptionService_FetchAsync_StripsAllowInsecureByDefault()
    {
        string vmessB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(
            """{"v":"2","ps":"VM","add":"vm.example","port":443,"id":"11111111-2222-3333-4444-555555555555","net":"tcp","tls":"tls","allowInsecure":1}"""));
        string feed = string.Join('\n',
            "vless://11111111-2222-3333-4444-555555555555@vl.example:443?encryption=none&type=tcp&security=tls&sni=vl.example&allowInsecure=1#VL",
            "trojan://trpw@tr.example:443?sni=tr.example&allowInsecure=1#TR",
            $"vmess://{vmessB64}");
        string body = Convert.ToBase64String(Encoding.UTF8.GetBytes(feed));

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        Task serverTask = ServeSingleHttpResponseAsync(listener, "200 OK", body, extraHeaders: null, cts.Token);

        SubscriptionFetchResult result = await ProxySubscriptionService.FetchAsync(
            $"http://127.0.0.1:{port}/sub",
            allowXrayProtocols: true,
            bypassGlobalTun: false,
            ct: cts.Token);

        await serverTask;

        Assert.Equal(3, result.Proxies.Count);
        Assert.All(result.Proxies, p =>
        {
            if (p.Vless is not null) Assert.False(p.Vless.AllowInsecure);
            if (p.Trojan is not null) Assert.False(p.Trojan.AllowInsecure);
            if (p.Vmess is not null) Assert.False(p.Vmess.AllowInsecure);
        });
    }

    [Fact]
    public async Task ProxySubscriptionService_FetchAsync_RejectsRedirectToUnsupportedScheme()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        Task serverTask = ServeSingleHttpResponseAsync(
            listener,
            "302 Found",
            string.Empty,
            "Location: file:///C:/Windows/win.ini\r\n",
            cts.Token);

        var ex = await Assert.ThrowsAsync<InvalidDataException>(() =>
            ProxySubscriptionService.FetchAsync(
                $"http://127.0.0.1:{port}/redirect",
                allowXrayProtocols: true,
                bypassGlobalTun: false,
                ct: cts.Token));

        await serverTask;
        Assert.Contains("file", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task XrayCoreManager_DownloadFromReleaseApiAsync_FailsClosedOnMalformedDgst()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "AppProxy_XrayDgstTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        string assetName = "Xray-windows-64.zip";
        byte[] dummyZip = Encoding.ASCII.GetBytes("PK\x05\x06" + new string('\0', 18));
        string releaseJson =
            $$"""
            {
              "tag_name": "v25.0.0",
              "assets": [
                { "name": "{{assetName}}", "browser_download_url": "http://127.0.0.1:{{port}}/{{assetName}}" },
                { "name": "{{assetName}}.dgst", "browser_download_url": "http://127.0.0.1:{{port}}/{{assetName}}.dgst" }
              ]
            }
            """;

        Task serverTask = Task.Run(async () =>
        {
            for (int i = 0; i < 3; i++)
            {
                using TcpClient client = await listener.AcceptTcpClientAsync(cts.Token);
                using NetworkStream stream = client.GetStream();
                byte[] buf = new byte[4096];
                int n = await stream.ReadAsync(buf, cts.Token);
                string req = Encoding.ASCII.GetString(buf, 0, n);
                string firstLine = req.Split("\r\n")[0];

                byte[] payload;
                string contentType;
                if (firstLine.Contains("/release", StringComparison.Ordinal))
                {
                    payload = Encoding.UTF8.GetBytes(releaseJson);
                    contentType = "application/json";
                }
                else if (firstLine.Contains(".dgst", StringComparison.Ordinal))
                {
                    payload = Encoding.UTF8.GetBytes("MD5= 0123456789abcdef\nno sha256 here\n");
                    contentType = "text/plain";
                }
                else
                {
                    payload = dummyZip;
                    contentType = "application/zip";
                }

                string header =
                    $"HTTP/1.1 200 OK\r\nContent-Type: {contentType}\r\nContent-Length: {payload.Length}\r\nConnection: close\r\n\r\n";
                await stream.WriteAsync(Encoding.ASCII.GetBytes(header), cts.Token);
                await stream.WriteAsync(payload, cts.Token);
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
            Assert.Contains("SHA-256", ex.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch { }
        }
    }

    private static Task ServeSingleHttpResponseAsync(
        TcpListener listener,
        string statusLine,
        string body,
        string? extraHeaders,
        CancellationToken ct)
    {
        return Task.Run(async () =>
        {
            using TcpClient client = await listener.AcceptTcpClientAsync(ct);
            using NetworkStream stream = client.GetStream();
            byte[] reqBuf = new byte[4096];
            _ = await stream.ReadAsync(reqBuf, ct);
            byte[] bodyBytes = Encoding.UTF8.GetBytes(body);
            string header =
                $"HTTP/1.1 {statusLine}\r\n" +
                $"Content-Type: text/plain; charset=utf-8\r\n" +
                $"Content-Length: {bodyBytes.Length}\r\n" +
                (extraHeaders ?? string.Empty) +
                "Connection: close\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(header), ct);
            if (bodyBytes.Length > 0)
            {
                await stream.WriteAsync(bodyBytes, ct);
            }
        }, ct);
    }
}
