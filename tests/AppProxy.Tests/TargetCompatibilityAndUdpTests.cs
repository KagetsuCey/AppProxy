using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using Xunit;

namespace AppProxy.Tests;

[Collection("NativeHostBridge")]
public class TargetCompatibilityAndUdpTests
{
    private const string Csc64Path = @"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe";

    private static string ResolveRepoRoot() =>
        Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));

    [Theory]
    [InlineData(@"C:\Program Files\WindowsApps\ExampleApp_1.0.0_x64__abc\Example.exe")]
    [InlineData(@"C:\Users\Alice\AppData\Local\Microsoft\WindowsApps\wt.exe")]
    public void TargetCompatibilityInspector_FlagsWindowsStoreAppsAsBlocked(string exePath)
    {
        TargetCompatibilityResult res = TargetCompatibilityInspector.Inspect(exePath, isCurrentProcessElevatedOverride: false);
        Assert.Equal(TargetCompatibilitySeverity.Blocked, res.Severity);
        Assert.Equal(TargetCompatibilityKind.StoreAppContainer, res.Kind);
        Assert.Contains("AppContainer", res.Summary, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\lsass.exe")]
    [InlineData(@"C:\ProgramData\Microsoft\Windows Defender\Platform\1.0\MsMpEng.exe")]
    public void TargetCompatibilityInspector_FlagsKnownPplBinariesAsBlocked(string exePath)
    {
        TargetCompatibilityResult res = TargetCompatibilityInspector.Inspect(exePath, isCurrentProcessElevatedOverride: false);
        Assert.Equal(TargetCompatibilitySeverity.Blocked, res.Severity);
        Assert.Equal(TargetCompatibilityKind.ProtectedSystemBinary, res.Kind);
        Assert.Contains("PPL", res.Summary, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TargetCompatibilityInspector_DetectsElevationManifest_BasedOnCurrentElevation()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"appproxy-compat-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string fakeExe = Path.Combine(tempDir, "AdminTool.exe");
            File.WriteAllBytes(fakeExe, [0x4D, 0x5A, 0x90, 0x00]);
            File.WriteAllText(
                fakeExe + ".manifest",
                "<assembly><trustInfo><security><requestedPrivileges><requestedExecutionLevel level=\"requireAdministrator\" uiAccess=\"false\"/></requestedPrivileges></security></trustInfo></assembly>",
                Encoding.UTF8);

            TargetCompatibilityResult nonElevated = TargetCompatibilityInspector.Inspect(fakeExe, isCurrentProcessElevatedOverride: false);
            Assert.Equal(TargetCompatibilitySeverity.Warning, nonElevated.Severity);
            Assert.Equal(TargetCompatibilityKind.RequiresElevation, nonElevated.Kind);

            TargetCompatibilityResult elevated = TargetCompatibilityInspector.Inspect(fakeExe, isCurrentProcessElevatedOverride: true);
            Assert.Equal(TargetCompatibilitySeverity.Ok, elevated.Severity);
            Assert.Equal(TargetCompatibilityKind.Compatible, elevated.Kind);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Theory]
    [InlineData("ELEVATION_REQUIRED", 740U, "740")]
    [InlineData("PPL_PROTECTED", 5U, "PPL")]
    [InlineData("ACCESS_DENIED", 5U, "Win32 error 5")]
    public void TargetCompatibilityInspector_FormatsStructuredInjectorErrors(
        string errorCode,
        uint win32Error,
        string expectedToken)
    {
        string formatted = TargetCompatibilityInspector.FormatInjectorFailure(
            errorCode,
            win32Error,
            "raw detail",
            @"C:\Tools\Sample.exe");

        Assert.Contains("Sample.exe", formatted, StringComparison.Ordinal);
        Assert.Contains(expectedToken, formatted, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("raw detail", formatted, StringComparison.Ordinal);
    }

    [Fact]
    public void AppProfile_BlockPublicUdp_RoundTripsCloneAndBridgeLaunchRequest()
    {
        var proxy = new ProxyProfile
        {
            Id = Guid.NewGuid(),
            Name = "SocksNode",
            Protocol = ProxyProtocol.Socks5,
            Host = "127.0.0.1",
            Port = 1080
        };
        var app = new AppProfile
        {
            Name = "PrivacyApp",
            ExePath = @"C:\Tools\PrivacyApp.exe",
            ProxyProfileId = proxy.Id,
            BlockPublicUdp = true
        };

        AppProfile cloned = app.Clone();
        Assert.True(cloned.BlockPublicUdp);

        BridgeLaunchRequest req = BridgeLaunchRequest.FromAppProfile(
            cloned,
            account: null,
            proxy: proxy,
            bypassGlobalTun: true,
            preferredOutboundInterface: null,
            xrayCorePath: null);
        Assert.True(req.BlockPublicUdp);
    }

    [Fact]
    public async Task NativeHook_BlocksUdpToFakeIpAndPublicIpWhenConfigured_AndEmitsUdpBlockedEvent()
    {
        if (!File.Exists(Csc64Path)) return;

        string repoRoot = ResolveRepoRoot();
        string injectorExe = Path.Combine(repoRoot, "artifacts", "bin", "x64", "Release", "AppProxy.Injector.x64.exe");
        string nativeDir = Path.GetDirectoryName(injectorExe)!;
        Assert.True(File.Exists(injectorExe), $"Injector missing: {injectorExe}");

        string tempDir = Path.Combine(Path.GetTempPath(), $"appproxy-udp-probe-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string probeCs = Path.Combine(tempDir, "UdpProbe.cs");
        string probeExe = Path.Combine(tempDir, "UdpProbe.exe");
        string outFile = Path.Combine(tempDir, "result.txt");

        var savedEnv = new Dictionary<string, string?>
        {
            ["APPPROXY_BRIDGE_PID"] = Environment.GetEnvironmentVariable("APPPROXY_BRIDGE_PID"),
            ["APPPROXY_SESSION_ID"] = Environment.GetEnvironmentVariable("APPPROXY_SESSION_ID"),
            ["APPPROXY_FLAGS"] = Environment.GetEnvironmentVariable("APPPROXY_FLAGS"),
            ["APPPROXY_SELF_DIR"] = Environment.GetEnvironmentVariable("APPPROXY_SELF_DIR")
        };

        try
        {
            File.WriteAllText(probeCs, """
                using System;
                using System.IO;
                using System.Net;
                using System.Runtime.InteropServices;

                internal static class Program
                {
                    private const int AF_INET = 2;
                    private const int SOCK_DGRAM = 2;
                    private const int IPPROTO_UDP = 17;

                    [StructLayout(LayoutKind.Sequential)]
                    private struct WSADATA
                    {
                        public ushort wVersion;
                        public ushort wHighVersion;
                        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 257)]
                        public byte[] szDescription;
                        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 129)]
                        public byte[] szSystemStatus;
                        public ushort iMaxSockets;
                        public ushort iMaxUdpDg;
                        public IntPtr lpVendorInfo;
                    }

                    [StructLayout(LayoutKind.Sequential)]
                    private struct sockaddr_in
                    {
                        public short sin_family;
                        public ushort sin_port;
                        public uint sin_addr;
                        public ulong sin_zero;
                    }

                    [DllImport("ws2_32.dll")]
                    private static extern int WSAStartup(ushort wVersionRequested, out WSADATA lpWSAData);

                    [DllImport("ws2_32.dll")]
                    private static extern IntPtr socket(int af, int type, int protocol);

                    [DllImport("ws2_32.dll")]
                    private static extern int sendto(IntPtr s, byte[] buf, int len, int flags, ref sockaddr_in to, int tolen);

                    [DllImport("ws2_32.dll")]
                    private static extern int closesocket(IntPtr s);

                    [DllImport("ws2_32.dll")]
                    private static extern int WSAGetLastError();

                    private static void SendUdp(IntPtr s, string ip, ushort port, out int ret, out int err)
                    {
                        var addr = new sockaddr_in
                        {
                            sin_family = AF_INET,
                            sin_port = (ushort)IPAddress.HostToNetworkOrder((short)port),
                            sin_addr = BitConverter.ToUInt32(IPAddress.Parse(ip).GetAddressBytes(), 0)
                        };
                        byte[] payload = new byte[] { 0x01, 0x02, 0x03 };
                        ret = sendto(s, payload, payload.Length, 0, ref addr, Marshal.SizeOf(typeof(sockaddr_in)));
                        err = ret < 0 ? WSAGetLastError() : 0;
                    }

                    public static int Main(string[] args)
                    {
                        if (args.Length < 1) return 2;
                        WSADATA wsa;
                        WSAStartup(0x0202, out wsa);
                        IntPtr sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
                        try
                        {
                            int r1, e1, r2, e2, r3, e3;
                            SendUdp(sock, "198.18.0.10", 443, out r1, out e1);
                            SendUdp(sock, "1.1.1.1", 443, out r2, out e2);
                            SendUdp(sock, "127.0.0.1", 49999, out r3, out e3);
                            File.WriteAllText(args[0], string.Format("{0}:{1}|{2}:{3}|{4}:{5}", r1, e1, r2, e2, r3, e3));
                        }
                        finally
                        {
                            closesocket(sock);
                        }
                        return 0;
                    }
                }
                """, Encoding.UTF8);

            var cscPsi = new ProcessStartInfo
            {
                FileName = Csc64Path,
                Arguments = $"/nologo /target:winexe /platform:x64 /optimize+ /out:\"{probeExe}\" \"{probeCs}\"",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            using (Process csc = Process.Start(cscPsi)!)
            {
                string stderr = csc.StandardError.ReadToEnd();
                csc.WaitForExit(15000);
                Assert.True(csc.ExitCode == 0, $"csc failed: {stderr}");
            }

            uint bridgeId = (uint)Environment.ProcessId;
            using var shm = new SharedMemoryService(bridgeId);
            NativeSessionFlags flags =
                NativeSessionFlags.RemoteDns |
                NativeSessionFlags.BypassLan |
                NativeSessionFlags.BlockPublicUdp;
            shm.RegisterSession(1, flags);

            var capturedLogs = new List<string>();
            using var logCts = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            string pipeName = $"{SharedLayoutConstants.NativeLogPipePrefix}{bridgeId}";
            Task logListenerTask = Task.Run(async () =>
            {
                while (!logCts.IsCancellationRequested)
                {
                    try
                    {
                        using var pipe = new NamedPipeServerStream(
                            pipeName,
                            PipeDirection.In,
                            NamedPipeServerStream.MaxAllowedServerInstances,
                            PipeTransmissionMode.Byte,
                            PipeOptions.Asynchronous);
                        await pipe.WaitForConnectionAsync(logCts.Token);
                        using var reader = new StreamReader(pipe, Encoding.UTF8);
                        while (!logCts.IsCancellationRequested && pipe.IsConnected)
                        {
                            string? line = await reader.ReadLineAsync(logCts.Token);
                            if (line is null) break;
                            lock (capturedLogs)
                            {
                                capturedLogs.Add(line);
                            }
                        }
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                    catch
                    {
                    }
                }
            });

            Environment.SetEnvironmentVariable("APPPROXY_BRIDGE_PID", bridgeId.ToString());
            Environment.SetEnvironmentVariable("APPPROXY_SESSION_ID", "1");
            Environment.SetEnvironmentVariable("APPPROXY_FLAGS", ((uint)flags).ToString());
            Environment.SetEnvironmentVariable("APPPROXY_SELF_DIR", nativeDir);

            var injPsi = new ProcessStartInfo
            {
                FileName = injectorExe,
                Arguments = $"--launch --exe \"{probeExe}\" --args \"\\\"{outFile}\\\"\"",
                WorkingDirectory = nativeDir,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            using Process injProc = Process.Start(injPsi)!;
            string injOut = injProc.StandardOutput.ReadToEnd();
            Assert.True(injProc.WaitForExit(10000));
            Assert.Equal(0, injProc.ExitCode);

            using JsonDocument injDoc = JsonDocument.Parse(injOut.Trim());
            Assert.True(injDoc.RootElement.GetProperty("ok").GetBoolean());

            DateTime deadline = DateTime.UtcNow.AddSeconds(10);
            while (DateTime.UtcNow < deadline && !File.Exists(outFile))
            {
                await Task.Delay(30);
            }
            Assert.True(File.Exists(outFile), "UDP probe output was not written");

            string probeText = string.Empty;
            for (int attempt = 0; attempt < 20; attempt++)
            {
                try
                {
                    probeText = File.ReadAllText(outFile).Trim();
                    break;
                }
                catch (IOException) when (attempt < 19)
                {
                    await Task.Delay(30);
                }
            }
            string[] parts = probeText.Split('|');
            Assert.Equal(3, parts.Length);
            Assert.Equal("-1:10061", parts[0]); // Fake-IP blocked with WSAECONNREFUSED
            Assert.Equal("-1:10061", parts[1]); // Public IP blocked with WSAECONNREFUSED
            Assert.Equal("3:0", parts[2]);      // Loopback allowed

            DateTime logDeadline = DateTime.UtcNow.AddSeconds(3);
            bool sawFakeBlocked = false;
            bool sawPublicBlocked = false;
            while (DateTime.UtcNow < logDeadline)
            {
                lock (capturedLogs)
                {
                    sawFakeBlocked = capturedLogs.Any(l =>
                        l.Contains("\"event\":\"UdpBlocked\"", StringComparison.Ordinal) &&
                        l.Contains("198.18.0.10:443", StringComparison.Ordinal));
                    sawPublicBlocked = capturedLogs.Any(l =>
                        l.Contains("\"event\":\"UdpBlocked\"", StringComparison.Ordinal) &&
                        l.Contains("1.1.1.1:443", StringComparison.Ordinal));
                }
                if (sawFakeBlocked && sawPublicBlocked) break;
                await Task.Delay(50);
            }

            logCts.Cancel();
            await logListenerTask;

            Assert.True(sawFakeBlocked, $"Expected UdpBlocked for 198.18.0.10:443. Logs:\n{string.Join('\n', capturedLogs)}");
            Assert.True(sawPublicBlocked, $"Expected UdpBlocked for 1.1.1.1:443. Logs:\n{string.Join('\n', capturedLogs)}");
        }
        finally
        {
            foreach (var kv in savedEnv)
            {
                Environment.SetEnvironmentVariable(kv.Key, kv.Value);
            }
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }
}
