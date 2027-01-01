using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AppProxy.Core.Interop;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using Xunit;

namespace AppProxy.Tests;

public class SecurityHardeningTests
{
    [Theory]
    [InlineData("example.com\r\nX-Injected: 1", 443)]
    [InlineData("example.com\nX-Injected: 1", 443)]
    [InlineData("example.com evil.com", 443)]
    [InlineData("user@example.com", 443)]
    [InlineData("example.com/path", 443)]
    [InlineData("", 443)]
    public async Task HttpConnectTunnelClient_RejectsHeaderInjectionHosts(string targetHost, int targetPort)
    {
        using var stream = new MemoryStream();
        var proxy = new ProxyProfile { Protocol = ProxyProtocol.Http, Host = "127.0.0.1", Port = 8080 };
        await Assert.ThrowsAsync<ArgumentException>(() =>
            HttpConnectTunnelClient.ConnectAsync(stream, proxy, targetHost, targetPort, CancellationToken.None));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(65536)]
    public async Task HttpConnectTunnelClient_RejectsInvalidPorts(int targetPort)
    {
        using var stream = new MemoryStream();
        var proxy = new ProxyProfile { Protocol = ProxyProtocol.Http, Host = "127.0.0.1", Port = 8080 };
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            HttpConnectTunnelClient.ConnectAsync(stream, proxy, "example.com", targetPort, CancellationToken.None));
    }

    [Fact]
    public async Task ConfigService_BacksUpCorruptJsonAndSupportsConcurrentSaves()
    {
        DirectoryInfo dir = Directory.CreateTempSubdirectory("AppProxyCfgHardening_");
        try
        {
            string configPath = Path.Combine(dir.FullName, "config.json");
            File.WriteAllText(configPath, "{ invalid json !!!");

            var service = new ConfigService(configPath);
            AppConfig fallback = service.Load();
            Assert.NotNull(fallback);
            Assert.True(File.Exists(configPath + ".corrupt"));

            // Concurrent saves across multiple tasks should never collide or corrupt JSON.
            Task[] saves = Enumerable.Range(0, 8)
                .Select(i => Task.Run(() =>
                {
                    var svc = new ConfigService(configPath);
                    svc.Save(new AppConfig
                    {
                        TestProbeHost = $"probe-{i}.example",
                        TestProbePort = 8000 + i
                    });
                }))
                .ToArray();
            await Task.WhenAll(saves);

            AppConfig reloaded = service.Load();
            Assert.StartsWith("probe-", reloaded.TestProbeHost);
            Assert.Empty(Directory.GetFiles(dir.FullName, "*.tmp"));
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task XrayCoreManager_VerifiesDgstAndPreservesExistingBinaryOnFailure()
    {
        DirectoryInfo dir = Directory.CreateTempSubdirectory("AppProxyXrayHardening_");
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var origin = new TcpListener(IPAddress.Loopback, 0);
        origin.Start();
        try
        {
            string coresDir = AppPaths.GetCoresDirectory(dir.FullName);
            Directory.CreateDirectory(coresDir);
            string existingExe = AppPaths.GetDefaultXrayExePath(dir.FullName);
            byte[] originalBytes = "original-working-xray"u8.ToArray();
            await File.WriteAllBytesAsync(existingExe, originalBytes, cts.Token);

            string assetName = Environment.Is64BitOperatingSystem ? "Xray-windows-64.zip" : "Xray-windows-32.zip";
            byte[] newExeBytes = "new-xray-binary"u8.ToArray();
            byte[] archive = CreateZipWithXray(newExeBytes);
            string goodSha = Convert.ToHexString(SHA256.HashData(archive)).ToLowerInvariant();
            string badSha = new string('0', 64);

            string originUrl = $"http://127.0.0.1:{((IPEndPoint)origin.LocalEndpoint).Port}";
            byte[] releaseJson = JsonSerializer.SerializeToUtf8Bytes(new
            {
                tag_name = "v2.0.0",
                assets = new[]
                {
                    new { name = assetName, browser_download_url = $"{originUrl}/asset.zip" },
                    new { name = assetName + ".dgst", browser_download_url = $"{originUrl}/asset.zip.dgst" }
                }
            });

            // 1. Mismatched SHA-256 fails and preserves original xray.exe
            Task serveBad = ServeAsync(origin, releaseJson, archive, $"SHA256={badSha}\n", cts.Token);
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                XrayCoreManager.DownloadFromReleaseApiAsync(
                    $"{originUrl}/release",
                    baseDir: dir.FullName,
                    ct: cts.Token,
                    bypassGlobalTun: false,
                    versionDetector: (_, _) => Task.FromResult<string?>("Xray 2.0.0")));
            await serveBad;
            Assert.Equal(originalBytes, await File.ReadAllBytesAsync(existingExe, cts.Token));

            // 2. Matching SHA-256 but failed version check preserves original xray.exe
            Task serveGoodForBadVer = ServeAsync(origin, releaseJson, archive, $"SHA256={goodSha}\n", cts.Token);
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                XrayCoreManager.DownloadFromReleaseApiAsync(
                    $"{originUrl}/release",
                    baseDir: dir.FullName,
                    ct: cts.Token,
                    bypassGlobalTun: false,
                    versionDetector: (_, _) => Task.FromResult<string?>(null)));
            await serveGoodForBadVer;
            Assert.Equal(originalBytes, await File.ReadAllBytesAsync(existingExe, cts.Token));

            // 3. Matching OpenSSL 3.x SHA2-256= digest and passing version check atomically replaces xray.exe
            string openSsl3Dgst = $"MD5= 0123456789abcdef0123456789abcdef\nSHA2-256= {goodSha}\n";
            Task serveGood = ServeAsync(origin, releaseJson, archive, openSsl3Dgst, cts.Token);
            XrayDownloadResult result = await XrayCoreManager.DownloadFromReleaseApiAsync(
                $"{originUrl}/release",
                baseDir: dir.FullName,
                ct: cts.Token,
                bypassGlobalTun: false,
                versionDetector: (_, _) => Task.FromResult<string?>("Xray 2.0.0"));
            await serveGood;
            Assert.Equal("Xray 2.0.0", result.DetectedVersion);
            Assert.Equal(newExeBytes, await File.ReadAllBytesAsync(existingExe, cts.Token));
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task XrayCoreManager_DownloadFromReleaseApiAsync_HotSwapsRunningInUseBinaryAndCleansUpAfterExit()
    {
        DirectoryInfo dir = Directory.CreateTempSubdirectory("AppProxyXrayHotSwap_");
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var origin = new TcpListener(IPAddress.Loopback, 0);
        origin.Start();
        Process? holder = null;
        try
        {
            string coresDir = AppPaths.GetCoresDirectory(dir.FullName);
            Directory.CreateDirectory(coresDir);
            string targetExe = AppPaths.GetDefaultXrayExePath(dir.FullName);

            // Copy cmd.exe so Windows holds an active SEC_IMAGE lock on data\cores\xray.exe.
            string cmdSource = Path.Combine(Environment.SystemDirectory, "cmd.exe");
            File.Copy(cmdSource, targetExe, overwrite: true);

            holder = Process.Start(new ProcessStartInfo
            {
                FileName = targetExe,
                Arguments = "/c more",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            Assert.NotNull(holder);
            Assert.False(holder!.HasExited);

            string assetName = Environment.Is64BitOperatingSystem ? "Xray-windows-64.zip" : "Xray-windows-32.zip";
            byte[] newExeBytes = "new-hot-swapped-xray-binary"u8.ToArray();
            byte[] archive = CreateZipWithXray(newExeBytes);
            string goodSha = Convert.ToHexString(SHA256.HashData(archive)).ToLowerInvariant();
            string originUrl = $"http://127.0.0.1:{((IPEndPoint)origin.LocalEndpoint).Port}";
            byte[] releaseJson = JsonSerializer.SerializeToUtf8Bytes(new
            {
                tag_name = "v2.1.0",
                assets = new[]
                {
                    new { name = assetName, browser_download_url = $"{originUrl}/asset.zip" },
                    new { name = assetName + ".dgst", browser_download_url = $"{originUrl}/asset.zip.dgst" }
                }
            });

            Task serve = ServeAsync(origin, releaseJson, archive, $"SHA2-256= {goodSha}\n", cts.Token);
            XrayDownloadResult result = await XrayCoreManager.DownloadFromReleaseApiAsync(
                $"{originUrl}/release",
                baseDir: dir.FullName,
                ct: cts.Token,
                bypassGlobalTun: false,
                versionDetector: (_, _) => Task.FromResult<string?>("Xray 2.1.0"));
            await serve;

            Assert.True(result.ReplacedWhileInUse);
            Assert.Equal("Xray 2.1.0", result.DetectedVersion);
            Assert.Equal(newExeBytes, await File.ReadAllBytesAsync(targetExe, cts.Token));
            Assert.NotEmpty(Directory.GetFiles(coresDir, "*" + AppUpdateService.OldFileSuffix));

            holder.Kill(entireProcessTree: true);
            await holder.WaitForExitAsync(cts.Token);
            holder.Dispose();
            holder = null;

            AppUpdateService.CleanupStaleUpdateArtifacts(dir.FullName);
            Assert.Empty(Directory.GetFiles(coresDir, "*" + AppUpdateService.OldFileSuffix));
        }
        finally
        {
            if (holder is not null)
            {
                try { if (!holder.HasExited) holder.Kill(entireProcessTree: true); } catch { }
                try { holder.WaitForExit(3000); } catch { }
                holder.Dispose();
            }
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public void XrayCoreManager_ReplaceBinarySafely_RollsBackOriginalFileOnMoveFailure()
    {
        DirectoryInfo dir = Directory.CreateTempSubdirectory("AppProxyXrayRollback_");
        try
        {
            string targetExe = Path.Combine(dir.FullName, "xray.exe");
            string sourceExe = Path.Combine(dir.FullName, "xray-new.exe");
            File.WriteAllText(targetExe, "orig-xray");
            File.WriteAllText(sourceExe, "new-xray");

            Assert.Throws<IOException>(() =>
                XrayCoreManager.ReplaceBinarySafely(
                    sourceExe,
                    targetExe,
                    finalMove: (_, _) => throw new IOException("simulated move failure")));

            Assert.True(File.Exists(targetExe));
            Assert.Equal("orig-xray", File.ReadAllText(targetExe));
            Assert.Empty(Directory.GetFiles(dir.FullName, "*" + AppUpdateService.OldFileSuffix));
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task XrayCoreManager_ImportLocalAsync_CopiesExeAndZipValidatesAndHotSwapsInUseBinary()
    {
        DirectoryInfo dir = Directory.CreateTempSubdirectory("AppProxyXrayImport_");
        DirectoryInfo srcDir = Directory.CreateTempSubdirectory("AppProxyXrayImportSrc_");
        Process? holder = null;
        try
        {
            string coresDir = AppPaths.GetCoresDirectory(dir.FullName);
            string targetExe = AppPaths.GetDefaultXrayExePath(dir.FullName);

            // 1. Standalone .exe import copies to data\cores\xray.exe and keeps source intact.
            string externalExe = Path.Combine(srcDir.FullName, "xray.exe");
            byte[] exeBytes = "imported-xray-exe-v1"u8.ToArray();
            await File.WriteAllBytesAsync(externalExe, exeBytes);
            XrayDownloadResult exeRes = await XrayCoreManager.ImportLocalAsync(
                externalExe,
                dir.FullName,
                versionDetector: (_, _) => Task.FromResult<string?>("Xray 25.1.0"));
            Assert.False(exeRes.ReplacedWhileInUse);
            Assert.Equal(Path.GetFullPath(targetExe), exeRes.ExePath);
            Assert.Equal("Xray 25.1.0", exeRes.DetectedVersion);
            Assert.Equal(exeBytes, await File.ReadAllBytesAsync(targetExe));
            Assert.True(File.Exists(externalExe));

            // 2. Invalid binary fails version check and preserves existing data\cores\xray.exe.
            string invalidExe = Path.Combine(srcDir.FullName, "bad.exe");
            await File.WriteAllBytesAsync(invalidExe, "not-an-xray"u8.ToArray());
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                XrayCoreManager.ImportLocalAsync(
                    invalidExe,
                    dir.FullName,
                    versionDetector: (_, _) => Task.FromResult<string?>(null)));
            Assert.Equal(exeBytes, await File.ReadAllBytesAsync(targetExe));

            // 3. Zip archive import extracts xray.exe into data\cores\xray.exe.
            string zipPath = Path.Combine(srcDir.FullName, "Xray-windows-64.zip");
            byte[] zipExeBytes = "imported-xray-zip-v2"u8.ToArray();
            await File.WriteAllBytesAsync(zipPath, CreateZipWithXray(zipExeBytes));
            XrayDownloadResult zipRes = await XrayCoreManager.ImportLocalAsync(
                zipPath,
                dir.FullName,
                versionDetector: (_, _) => Task.FromResult<string?>("Xray 25.2.0"));
            Assert.False(zipRes.ReplacedWhileInUse);
            Assert.Equal(zipExeBytes, await File.ReadAllBytesAsync(targetExe));

            // 4. Selecting data\cores\xray.exe itself validates in-place without rewriting.
            XrayDownloadResult sameRes = await XrayCoreManager.ImportLocalAsync(
                targetExe,
                dir.FullName,
                versionDetector: (_, _) => Task.FromResult<string?>("Xray 25.2.0"));
            Assert.False(sameRes.ReplacedWhileInUse);
            Assert.Equal(zipExeBytes, await File.ReadAllBytesAsync(targetExe));

            // 5. Importing over a running in-use data\cores\xray.exe performs safe hot-swap and cleans up after exit.
            File.Copy(Path.Combine(Environment.SystemDirectory, "cmd.exe"), targetExe, overwrite: true);
            holder = Process.Start(new ProcessStartInfo
            {
                FileName = targetExe,
                Arguments = "/c more",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            Assert.NotNull(holder);
            Assert.False(holder!.HasExited);

            byte[] hotSwapBytes = "imported-xray-hotswap-v3"u8.ToArray();
            string hotExe = Path.Combine(srcDir.FullName, "xray-v3.exe");
            await File.WriteAllBytesAsync(hotExe, hotSwapBytes);
            XrayDownloadResult hotRes = await XrayCoreManager.ImportLocalAsync(
                hotExe,
                dir.FullName,
                versionDetector: (_, _) => Task.FromResult<string?>("Xray 25.3.0"));
            Assert.True(hotRes.ReplacedWhileInUse);
            Assert.Equal(hotSwapBytes, await File.ReadAllBytesAsync(targetExe));
            Assert.NotEmpty(Directory.GetFiles(coresDir, "*" + AppUpdateService.OldFileSuffix));

            holder.Kill(entireProcessTree: true);
            await holder.WaitForExitAsync();
            holder.Dispose();
            holder = null;

            AppUpdateService.CleanupStaleUpdateArtifacts(dir.FullName);
            Assert.Empty(Directory.GetFiles(coresDir, "*" + AppUpdateService.OldFileSuffix));
        }
        finally
        {
            if (holder is not null)
            {
                try { if (!holder.HasExited) holder.Kill(entireProcessTree: true); } catch { }
                try { holder.WaitForExit(3000); } catch { }
                holder.Dispose();
            }
            dir.Delete(recursive: true);
            srcDir.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task XrayCoreManager_ImportLocalAsync_RejectsNonPeAndAdsWithoutExecuting()
    {
        DirectoryInfo dir = Directory.CreateTempSubdirectory("AppProxyXrayPeCheck_");
        try
        {
            string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
            Assert.True(PeArchitectureDetector.IsValidPeExecutable(cmdPath));
            Assert.False(PeArchitectureDetector.IsValidPeExecutable(typeof(XrayCoreManager).Assembly.Location));

            string fakeExe = Path.Combine(dir.FullName, "xray.exe");
            await File.WriteAllTextAsync(fakeExe, "this is not a PE executable");
            Assert.False(PeArchitectureDetector.IsValidPeExecutable(fakeExe));

            // Default detector path rejects non-PE files before spawning a process.
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                XrayCoreManager.ImportLocalAsync(fakeExe, dir.FullName));

            // Alternate data stream paths must be rejected immediately.
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                XrayCoreManager.ImportLocalAsync(fakeExe + ":stream", dir.FullName));
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task XrayCoreManager_DownloadFromReleaseApiAsync_FallsBackToGitHubAssetDigest()
    {
        DirectoryInfo dir = Directory.CreateTempSubdirectory("AppProxyXrayAssetDigest_");
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var origin = new TcpListener(IPAddress.Loopback, 0);
        origin.Start();
        try
        {
            string assetName = Environment.Is64BitOperatingSystem ? "Xray-windows-64.zip" : "Xray-windows-32.zip";
            byte[] exeBytes = "asset-digest-xray"u8.ToArray();
            byte[] archive = CreateZipWithXray(exeBytes);
            string goodSha = Convert.ToHexString(SHA256.HashData(archive)).ToLowerInvariant();
            string badSha = new string('a', 64);
            string originUrl = $"http://127.0.0.1:{((IPEndPoint)origin.LocalEndpoint).Port}";

            byte[] badJson = JsonSerializer.SerializeToUtf8Bytes(new
            {
                tag_name = "v2.2.0",
                assets = new[]
                {
                    new { name = assetName, browser_download_url = $"{originUrl}/asset.zip", digest = $"sha256:{badSha}" }
                }
            });
            Task serveBad = ServeTwoAsync(origin, badJson, archive, cts.Token);
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                XrayCoreManager.DownloadFromReleaseApiAsync(
                    $"{originUrl}/release",
                    baseDir: dir.FullName,
                    ct: cts.Token,
                    bypassGlobalTun: false,
                    versionDetector: (_, _) => Task.FromResult<string?>("Xray 2.2.0")));
            await serveBad;

            byte[] goodJson = JsonSerializer.SerializeToUtf8Bytes(new
            {
                tag_name = "v2.2.0",
                assets = new[]
                {
                    new { name = assetName, browser_download_url = $"{originUrl}/asset.zip", digest = $"sha256:{goodSha}" }
                }
            });
            Task serveGood = ServeTwoAsync(origin, goodJson, archive, cts.Token);
            XrayDownloadResult res = await XrayCoreManager.DownloadFromReleaseApiAsync(
                $"{originUrl}/release",
                baseDir: dir.FullName,
                ct: cts.Token,
                bypassGlobalTun: false,
                versionDetector: (_, _) => Task.FromResult<string?>("Xray 2.2.0"));
            await serveGood;
            Assert.Equal("Xray 2.2.0", res.DetectedVersion);
            Assert.Equal(exeBytes, await File.ReadAllBytesAsync(AppPaths.GetDefaultXrayExePath(dir.FullName), cts.Token));
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    private static async Task ServeTwoAsync(TcpListener listener, byte[] releaseJson, byte[] archive, CancellationToken ct)
    {
        for (int i = 0; i < 2; i++)
        {
            using TcpClient client = await listener.AcceptTcpClientAsync(ct);
            await using NetworkStream stream = client.GetStream();
            byte[] buf = new byte[4096];
            int n = await stream.ReadAsync(buf, ct);
            string requestLine = Encoding.ASCII.GetString(buf, 0, n).Split("\r\n", 2)[0];
            string path = requestLine.Split(' ').ElementAtOrDefault(1) ?? "/";
            (string contentType, byte[] body) = path == "/release"
                ? ("application/json", releaseJson)
                : ("application/zip", archive);
            string header = $"HTTP/1.1 200 OK\r\nContent-Type: {contentType}\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(header), ct);
            await stream.WriteAsync(body, ct);
        }
    }

    [Fact]
    public void LocalProxyBridge_IsLanOrLoopback_ReturnsTrueForIpv6None()
    {
        Assert.True(LocalProxyBridge.IsLanOrLoopback(IPAddress.IPv6None));
    }

    [Fact]
    public void ProcessInspectionHelper_TryGetParentPid_HandlesValidAndInvalidPids()
    {
        Assert.False(ProcessInspectionHelper.TryGetParentPid(0, out _));
        Assert.False(ProcessInspectionHelper.TryGetParentPid(4, out _));
        Assert.True(ProcessInspectionHelper.TryGetParentPid((uint)Environment.ProcessId, out uint parentPid));
        Assert.True(parentPid > 0);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(65536)]
    public async Task Socks5TunnelClient_RejectsInvalidPorts(int targetPort)
    {
        using var stream = new MemoryStream();
        var proxy = new ProxyProfile { Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = 1080 };
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            Socks5TunnelClient.ConnectAsync(stream, proxy, "example.com", targetPort, null, CancellationToken.None));
    }

    [Fact]
    public async Task Socks5TunnelClient_MapsIpv4MappedIpv6ToIpv4Atyp()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        Task<byte[]> serverTask = Task.Run(async () =>
        {
            using TcpClient serverClient = await listener.AcceptTcpClientAsync(cts.Token);
            using NetworkStream ns = serverClient.GetStream();

            byte[] greeting = new byte[3];
            await ns.ReadExactlyAsync(greeting, cts.Token);
            await ns.WriteAsync(new byte[] { 0x05, 0x00 }, cts.Token);

            byte[] req = new byte[10];
            await ns.ReadExactlyAsync(req, cts.Token);
            await ns.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, cts.Token);
            return req;
        }, cts.Token);

        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port, cts.Token);
        using NetworkStream clientStream = client.GetStream();
        var proxy = new ProxyProfile { Protocol = ProxyProtocol.Socks5, Host = "127.0.0.1", Port = port };
        IPAddress mapped = IPAddress.Parse("1.2.3.4").MapToIPv6();

        await Socks5TunnelClient.ConnectAsync(clientStream, proxy, "::ffff:1.2.3.4", 443, mapped, cts.Token);

        byte[] receivedReq = await serverTask;
        Assert.Equal(0x05, receivedReq[0]);
        Assert.Equal(0x01, receivedReq[1]);
        Assert.Equal(0x01, receivedReq[3]); // ATYP IPv4 (not IPv6)
        Assert.Equal(new byte[] { 1, 2, 3, 4 }, receivedReq[4..8]);
        Assert.Equal(new byte[] { 0x01, 0xBB }, receivedReq[8..10]); // 443
    }

    [Fact]
    public async Task NativeLogPipeReceiver_ReadBoundedLineAsync_ThrowsOnOversizedLine()
    {
        string repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        string tfm = Path.GetFileName(AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        string bridgeDll = Path.Combine(repoRoot, "src", "AppProxy.Bridge", "bin", "Release", tfm, "AppProxy.Bridge.dll");
        if (!File.Exists(bridgeDll))
        {
            bridgeDll = Path.Combine(repoRoot, "src", "AppProxy.Bridge", "bin", "Debug", tfm, "AppProxy.Bridge.dll");
        }
        Assert.True(File.Exists(bridgeDll), $"Bridge assembly not found at {bridgeDll}");

        Assembly bridgeAsm = Assembly.LoadFrom(bridgeDll);
        Type receiverType = bridgeAsm.GetType("AppProxy.Bridge.NativeLogPipeReceiver", throwOnError: true)!;
        int maxBytes = (int)receiverType.GetField("MaxLogLineBytes", BindingFlags.NonPublic | BindingFlags.Static)!.GetRawConstantValue()!;
        MethodInfo readMethod = receiverType.GetMethod("ReadBoundedLineAsync", BindingFlags.NonPublic | BindingFlags.Static)!;

        byte[] oversized = new byte[maxBytes + 1];
        Array.Fill(oversized, (byte)'A');
        using var input = new MemoryStream(oversized);
        using var lineBuffer = new MemoryStream();
        byte[] chunk = new byte[4096];

        var task = (Task)readMethod.Invoke(null, [input, lineBuffer, chunk, 0, 0, maxBytes, CancellationToken.None])!;
        await Assert.ThrowsAsync<InvalidDataException>(async () => await task);
    }

    [Fact]
    public async Task HttpConnectTunnelClient_PreservesTrailingPayloadAfterResponseHeaders()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        Task serverTask = Task.Run(async () =>
        {
            using TcpClient serverClient = await listener.AcceptTcpClientAsync(cts.Token);
            using NetworkStream ns = serverClient.GetStream();

            byte[] reqBuf = new byte[1024];
            _ = await ns.ReadAsync(reqBuf, cts.Token);

            byte[] combined = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\nhello-tunnel");
            await ns.WriteAsync(combined, cts.Token);
            await ns.FlushAsync(cts.Token);

            // Echo subsequent bytes back to client
            byte[] echoBuf = new byte[64];
            int n = await ns.ReadAsync(echoBuf, cts.Token);
            if (n > 0)
            {
                await ns.WriteAsync(echoBuf.AsMemory(0, n), cts.Token);
            }
        }, cts.Token);

        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port, cts.Token);
        var proxy = new ProxyProfile { Protocol = ProxyProtocol.Http, Host = "127.0.0.1", Port = port };

        using Stream tunnel = await HttpConnectTunnelClient.ConnectAsync(client.GetStream(), proxy, "example.com", 443, cts.Token);

        // Read part via Memory<byte> overload and remainder via byte[] overload
        byte[] first = new byte[6];
        int r1 = await tunnel.ReadAsync(first.AsMemory(), cts.Token);
        Assert.Equal("hello-", Encoding.ASCII.GetString(first, 0, r1));

        byte[] second = new byte[6];
        int r2 = await tunnel.ReadAsync(second, 0, second.Length, cts.Token);
        Assert.Equal("tunnel", Encoding.ASCII.GetString(second, 0, r2));

        byte[] ping = "ping"u8.ToArray();
        await tunnel.WriteAsync(ping, cts.Token);
        byte[] pong = new byte[4];
        await tunnel.ReadExactlyAsync(pong, cts.Token);
        Assert.Equal(ping, pong);

        await serverTask;
    }

    [Fact]
    public void PhysicalDnsResolver_RejectsQrQueryBit_TruncatedPacket_OversizedName_AndChunkedOverflow()
    {
        byte[] qrZeroPacket =
        [
            0x12, 0x34, 0x01, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        ];
        Assert.Empty(PhysicalDnsResolver.ParseDnsResponsePacket(qrZeroPacket, 0x1234).Addresses);

        byte[] truncatedPacket =
        [
            0x12, 0x34, 0x83, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        ];
        Assert.Empty(PhysicalDnsResolver.ParseDnsResponsePacket(truncatedPacket, 0x1234).Addresses);

        // 5 labels of 55 chars each -> > 255 bytes wire format
        string oversizedDomain = string.Join('.', Enumerable.Repeat(new string('a', 55), 5));
        Assert.Throws<ArgumentException>(() => PhysicalDnsResolver.BuildDnsQueryPacket(oversizedDomain, qtype: 1, txId: 1));

        MethodInfo extractHttpBody = typeof(PhysicalDnsResolver).GetMethod("ExtractHttpBody", BindingFlags.NonPublic | BindingFlags.Static)!;
        byte[] overflowResp = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7FFFFFFF\r\nabcd\r\n0\r\n\r\n");
        var decoded = (byte[])extractHttpBody.Invoke(null, [overflowResp])!;
        Assert.Empty(decoded);
    }

    [Fact]
    public void SharedMemoryService_LookupNatWithStackalloc_ResolvesFakeIpAndIpv4AndIpv6()
    {
        uint bridgeId = (uint)Random.Shared.Next(300000, 899999);
        using var shm = new SharedMemoryService(bridgeId);

        // Fake-IP v4
        uint fakeIpHost = shm.WriteFakeIpForTest("stackalloc.example");
        byte[] fakeAddr =
        [
            (byte)(fakeIpHost >> 24),
            (byte)(fakeIpHost >> 16),
            (byte)(fakeIpHost >> 8),
            (byte)fakeIpHost
        ];
        shm.WriteNatEntryForTest(40001, 4, NativeTargetAddrType.FakeIp, 1, 100, fakeAddr, 443, NativeNatProtocol.Tcp);
        NatLookupResult? fakeRes = shm.LookupNatAndResolveTarget(40001, 4, NativeNatProtocol.Tcp);
        Assert.NotNull(fakeRes);
        Assert.Equal("stackalloc.example", fakeRes!.TargetHost);
        Assert.Equal(443, fakeRes.TargetPort);

        // Literal IPv4
        shm.WriteNatEntryForTest(40002, 4, NativeTargetAddrType.Ipv4, 1, 100, [1, 1, 1, 1], 53, NativeNatProtocol.Udp);
        NatLookupResult? v4Res = shm.LookupNatAndResolveTarget(40002, 4, NativeNatProtocol.Udp);
        Assert.NotNull(v4Res);
        Assert.Equal("1.1.1.1", v4Res!.TargetHost);
        Assert.Equal(IPAddress.Parse("1.1.1.1"), v4Res.TargetIp);

        // Literal IPv6
        IPAddress v6 = IPAddress.Parse("2001:4860:4860::8888");
        shm.WriteNatEntryForTest(40003, 6, NativeTargetAddrType.Ipv6, 1, 100, v6.GetAddressBytes(), 53, NativeNatProtocol.Udp);
        NatLookupResult? v6Res = shm.LookupNatAndResolveTarget(40003, 6, NativeNatProtocol.Udp);
        Assert.NotNull(v6Res);
        Assert.Equal(v6, v6Res!.TargetIp);
    }

    private static byte[] CreateZipWithXray(byte[] content)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        using (Stream entry = zip.CreateEntry("xray.exe").Open())
        {
            entry.Write(content);
        }
        return ms.ToArray();
    }

    private static async Task ServeAsync(TcpListener listener, byte[] releaseJson, byte[] archive, string dgst, CancellationToken ct)
    {
        string[] paths = ["/release", "/asset.zip", "/asset.zip.dgst"];
        foreach (string expected in paths)
        {
            using TcpClient client = await listener.AcceptTcpClientAsync(ct);
            using NetworkStream stream = client.GetStream();
            byte[] buf = new byte[4096];
            int n = await stream.ReadAsync(buf, ct);
            string req = Encoding.ASCII.GetString(buf, 0, n);
            Assert.StartsWith($"GET {expected} HTTP/1.1\r\n", req);

            (string contentType, byte[] body) = expected switch
            {
                "/release" => ("application/json", releaseJson),
                "/asset.zip" => ("application/zip", archive),
                "/asset.zip.dgst" => ("text/plain", Encoding.ASCII.GetBytes(dgst)),
                _ => throw new InvalidOperationException(expected)
            };

            byte[] header = Encoding.ASCII.GetBytes(
                $"HTTP/1.1 200 OK\r\nContent-Type: {contentType}\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
            await stream.WriteAsync(header, ct);
            await stream.WriteAsync(body, ct);
        }
    }
}
