using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using AppProxy.Core.Services;
using Xunit;

namespace AppProxy.Tests;

[Collection("NativeHostBridge")]
public class SharedLayoutAbiTests
{
    private const string Csc64Path = TestProcessHelper.Csc64Path;

    private static string ResolveRepoRoot() => TestProcessHelper.ResolveRepoRoot();

    private static string ResolveInjectorPath(string repoRoot, string archFolder, string exeName)
    {
        string release = Path.Combine(repoRoot, "artifacts", "bin", archFolder, "Release", exeName);
        if (File.Exists(release)) return release;

        string debug = Path.Combine(repoRoot, "artifacts", "bin", archFolder, "Debug", exeName);
        if (File.Exists(debug)) return debug;

        throw new FileNotFoundException($"Native injector not built: {release}");
    }

    [Fact]
    public void SharedLayout_GeneratedFiles_MatchSchema()
    {
        string repoRoot = ResolveRepoRoot();
        string scriptPath = Path.Combine(repoRoot, "scripts", "generate_shared_layout.ps1");
        Assert.True(File.Exists(scriptPath));

        var psi = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            Arguments = $"-NoProfile -ExecutionPolicy Bypass -File \"{scriptPath}\" -Check",
            WorkingDirectory = repoRoot,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start powershell.exe");
        string stdout = proc.StandardOutput.ReadToEnd();
        string stderr = proc.StandardError.ReadToEnd();
        Assert.True(proc.WaitForExit(15000), "generate_shared_layout.ps1 -Check timed out");
        Assert.True(proc.ExitCode == 0, $"Schema drift detected ({proc.ExitCode}): {stdout}\n{stderr}");
    }

    [Fact]
    public void SharedLayout_ManagedStructs_MatchGeneratedConstantsAndOffsets()
    {
        Assert.Equal(40, SharedLayoutConstants.HeaderSize);
        Assert.Equal(40, SharedLayoutConstants.NatEntrySize);
        Assert.Equal(SharedLayoutConstants.HeaderSize, Marshal.SizeOf<NativeSharedHeader>());
        Assert.Equal(SharedLayoutConstants.SessionEntrySize, Marshal.SizeOf<NativeSessionEntry>());
        Assert.Equal(SharedLayoutConstants.FakeIpEntrySize, Marshal.SizeOf<NativeFakeIpEntry>());
        Assert.Equal(SharedLayoutConstants.NatEntrySize, Marshal.SizeOf<NativeNatEntry>());

        int computedTotal =
            SharedLayoutConstants.HeaderSize +
            (SharedLayoutConstants.MaxSessions * SharedLayoutConstants.SessionEntrySize) +
            (SharedLayoutConstants.MaxFakeIps * SharedLayoutConstants.FakeIpEntrySize) +
            (SharedLayoutConstants.MaxNatSlots * SharedLayoutConstants.NatEntrySize);
        Assert.Equal(SharedLayoutConstants.TotalSharedBytes, computedTotal);

        Assert.Equal(0, (int)Marshal.OffsetOf<NativeSharedHeader>(nameof(NativeSharedHeader.Magic)));
        Assert.Equal(4, (int)Marshal.OffsetOf<NativeSharedHeader>(nameof(NativeSharedHeader.Version)));
        Assert.Equal(8, (int)Marshal.OffsetOf<NativeSharedHeader>(nameof(NativeSharedHeader.LayoutHash)));
        Assert.Equal(16, (int)Marshal.OffsetOf<NativeSharedHeader>(nameof(NativeSharedHeader.TotalSharedBytes)));
        Assert.Equal(20, (int)Marshal.OffsetOf<NativeSharedHeader>(nameof(NativeSharedHeader.BridgePid)));
        Assert.Equal(24, (int)Marshal.OffsetOf<NativeSharedHeader>(nameof(NativeSharedHeader.BridgePortV4)));
        Assert.Equal(26, (int)Marshal.OffsetOf<NativeSharedHeader>(nameof(NativeSharedHeader.BridgePortV6)));
        Assert.Equal(28, (int)Marshal.OffsetOf<NativeSharedHeader>(nameof(NativeSharedHeader.BridgeUdpPortV4)));
        Assert.Equal(30, (int)Marshal.OffsetOf<NativeSharedHeader>(nameof(NativeSharedHeader.BridgeUdpPortV6)));
        Assert.Equal(32, (int)Marshal.OffsetOf<NativeSharedHeader>(nameof(NativeSharedHeader.NextFakeIpOffset)));
        Assert.Equal(36, (int)Marshal.OffsetOf<NativeSharedHeader>(nameof(NativeSharedHeader.NextNatSlot)));

        Assert.Equal(0, (int)Marshal.OffsetOf<NativeSessionEntry>(nameof(NativeSessionEntry.SessionId)));
        Assert.Equal(4, (int)Marshal.OffsetOf<NativeSessionEntry>(nameof(NativeSessionEntry.Flags)));
        Assert.Equal(8, (int)Marshal.OffsetOf<NativeSessionEntry>(nameof(NativeSessionEntry.Active)));
        Assert.Equal(9, (int)Marshal.OffsetOf<NativeSessionEntry>(nameof(NativeSessionEntry.Reserved)));

        Assert.Equal(0, (int)Marshal.OffsetOf<NativeFakeIpEntry>(nameof(NativeFakeIpEntry.FakeIpHostOrder)));
        Assert.Equal(4, (int)Marshal.OffsetOf<NativeFakeIpEntry>(nameof(NativeFakeIpEntry.LastUsedTick)));
        Assert.Equal(8, (int)Marshal.OffsetOf<NativeFakeIpEntry>(nameof(NativeFakeIpEntry.Domain)));

        Assert.Equal(0, (int)Marshal.OffsetOf<NativeNatEntry>(nameof(NativeNatEntry.LocalPortHostOrder)));
        Assert.Equal(2, (int)Marshal.OffsetOf<NativeNatEntry>(nameof(NativeNatEntry.IpFamily)));
        Assert.Equal(3, (int)Marshal.OffsetOf<NativeNatEntry>(nameof(NativeNatEntry.TargetType)));
        Assert.Equal(4, (int)Marshal.OffsetOf<NativeNatEntry>(nameof(NativeNatEntry.SessionId)));
        Assert.Equal(8, (int)Marshal.OffsetOf<NativeNatEntry>(nameof(NativeNatEntry.Pid)));
        Assert.Equal(12, (int)Marshal.OffsetOf<NativeNatEntry>(nameof(NativeNatEntry.TargetPortHostOrder)));
        Assert.Equal(14, (int)Marshal.OffsetOf<NativeNatEntry>(nameof(NativeNatEntry.Protocol)));
        Assert.Equal(15, (int)Marshal.OffsetOf<NativeNatEntry>(nameof(NativeNatEntry.Reserved)));
        Assert.Equal(16, (int)Marshal.OffsetOf<NativeNatEntry>(nameof(NativeNatEntry.TargetAddr)));
        Assert.Equal(32, (int)Marshal.OffsetOf<NativeNatEntry>(nameof(NativeNatEntry.TimestampMs)));
    }

    [Theory]
    [InlineData("x64", "AppProxy.Injector.x64.exe", "x64")]
    [InlineData("Win32", "AppProxy.Injector.x86.exe", "x86")]
    public void SharedLayout_NativeBinary_MatchesManagedAbiExactly(
        string archFolder,
        string injectorExeName,
        string expectedArch)
    {
        string repoRoot = ResolveRepoRoot();
        string injectorPath = ResolveInjectorPath(repoRoot, archFolder, injectorExeName);

        var psi = new ProcessStartInfo
        {
            FileName = injectorPath,
            Arguments = "--dump-abi",
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        using Process proc = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to start {injectorPath}");
        string stdout = proc.StandardOutput.ReadToEnd();
        string stderr = proc.StandardError.ReadToEnd();
        Assert.True(proc.WaitForExit(10000), $"{injectorExeName} --dump-abi timed out");
        Assert.True(proc.ExitCode == 0, $"{injectorExeName} --dump-abi failed ({proc.ExitCode}): {stderr}");

        using JsonDocument doc = JsonDocument.Parse(stdout.Trim());
        JsonElement root = doc.RootElement;

        Assert.Equal(expectedArch, root.GetProperty("arch").GetString());

        JsonElement constants = root.GetProperty("constants");
        Assert.Equal(SharedLayoutConstants.SharedMagic, constants.GetProperty("sharedMagic").GetUInt32());
        Assert.Equal(SharedLayoutConstants.SharedVersion, constants.GetProperty("sharedVersion").GetUInt32());
        Assert.Equal(
            $"0x{SharedLayoutConstants.SharedLayoutHash:X16}",
            constants.GetProperty("sharedLayoutHash").GetString());
        Assert.Equal(SharedLayoutConstants.MaxSessions, constants.GetProperty("maxSessions").GetInt32());
        Assert.Equal(SharedLayoutConstants.MaxFakeIps, constants.GetProperty("maxFakeIps").GetInt32());
        Assert.Equal(SharedLayoutConstants.MaxNatSlots, constants.GetProperty("maxNatSlots").GetInt32());
        Assert.Equal(SharedLayoutConstants.FakeIpBase, constants.GetProperty("fakeIpBase").GetUInt32());
        Assert.Equal(SharedLayoutConstants.FakeIpMaskPrefix, constants.GetProperty("fakeIpMaskPrefix").GetUInt32());
        Assert.Equal(SharedLayoutConstants.FakeIpMask, constants.GetProperty("fakeIpMask").GetUInt32());
        Assert.Equal(SharedLayoutConstants.FakeIpDomainMaxBytes, constants.GetProperty("fakeIpDomainMaxBytes").GetInt32());
        Assert.Equal(SharedLayoutConstants.NatTargetAddrBytes, constants.GetProperty("natTargetAddrBytes").GetInt32());
        Assert.Equal(SharedLayoutConstants.TotalSharedBytes, constants.GetProperty("totalSharedBytes").GetInt32());

        JsonElement ipcNames = root.GetProperty("ipcNames");
        Assert.Equal(SharedLayoutConstants.SharedMemoryPrefix, ipcNames.GetProperty("sharedMemoryPrefix").GetString());
        Assert.Equal(SharedLayoutConstants.MutexPrefix, ipcNames.GetProperty("mutexPrefix").GetString());
        Assert.Equal(SharedLayoutConstants.NativeLogPipePrefix, ipcNames.GetProperty("nativeLogPipePrefix").GetString());

        JsonElement sizes = root.GetProperty("sizes");
        Assert.Equal(Marshal.SizeOf<NativeSharedHeader>(), sizes.GetProperty("SharedHeader").GetInt32());
        Assert.Equal(Marshal.SizeOf<NativeSessionEntry>(), sizes.GetProperty("SessionEntry").GetInt32());
        Assert.Equal(Marshal.SizeOf<NativeFakeIpEntry>(), sizes.GetProperty("FakeIpEntry").GetInt32());
        Assert.Equal(Marshal.SizeOf<NativeNatEntry>(), sizes.GetProperty("NatEntry").GetInt32());
        Assert.Equal(SharedLayoutConstants.TotalSharedBytes, sizes.GetProperty("SharedState").GetInt32());

        JsonElement offsets = root.GetProperty("offsets");
        JsonElement hdr = offsets.GetProperty("SharedHeader");
        Assert.Equal((int)Marshal.OffsetOf<NativeSharedHeader>(nameof(NativeSharedHeader.Magic)), hdr.GetProperty("magic").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeSharedHeader>(nameof(NativeSharedHeader.Version)), hdr.GetProperty("version").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeSharedHeader>(nameof(NativeSharedHeader.LayoutHash)), hdr.GetProperty("layoutHash").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeSharedHeader>(nameof(NativeSharedHeader.TotalSharedBytes)), hdr.GetProperty("totalSharedBytes").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeSharedHeader>(nameof(NativeSharedHeader.BridgePid)), hdr.GetProperty("bridgePid").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeSharedHeader>(nameof(NativeSharedHeader.BridgePortV4)), hdr.GetProperty("bridgePortV4").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeSharedHeader>(nameof(NativeSharedHeader.BridgePortV6)), hdr.GetProperty("bridgePortV6").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeSharedHeader>(nameof(NativeSharedHeader.BridgeUdpPortV4)), hdr.GetProperty("bridgeUdpPortV4").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeSharedHeader>(nameof(NativeSharedHeader.BridgeUdpPortV6)), hdr.GetProperty("bridgeUdpPortV6").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeSharedHeader>(nameof(NativeSharedHeader.NextFakeIpOffset)), hdr.GetProperty("nextFakeIpOffset").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeSharedHeader>(nameof(NativeSharedHeader.NextNatSlot)), hdr.GetProperty("nextNatSlot").GetInt32());

        JsonElement sess = offsets.GetProperty("SessionEntry");
        Assert.Equal((int)Marshal.OffsetOf<NativeSessionEntry>(nameof(NativeSessionEntry.SessionId)), sess.GetProperty("sessionId").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeSessionEntry>(nameof(NativeSessionEntry.Flags)), sess.GetProperty("flags").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeSessionEntry>(nameof(NativeSessionEntry.Active)), sess.GetProperty("active").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeSessionEntry>(nameof(NativeSessionEntry.Reserved)), sess.GetProperty("reserved").GetInt32());

        JsonElement fake = offsets.GetProperty("FakeIpEntry");
        Assert.Equal((int)Marshal.OffsetOf<NativeFakeIpEntry>(nameof(NativeFakeIpEntry.FakeIpHostOrder)), fake.GetProperty("fakeIpHostOrder").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeFakeIpEntry>(nameof(NativeFakeIpEntry.LastUsedTick)), fake.GetProperty("lastUsedTick").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeFakeIpEntry>(nameof(NativeFakeIpEntry.Domain)), fake.GetProperty("domain").GetInt32());

        JsonElement nat = offsets.GetProperty("NatEntry");
        Assert.Equal((int)Marshal.OffsetOf<NativeNatEntry>(nameof(NativeNatEntry.LocalPortHostOrder)), nat.GetProperty("localPortHostOrder").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeNatEntry>(nameof(NativeNatEntry.IpFamily)), nat.GetProperty("ipFamily").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeNatEntry>(nameof(NativeNatEntry.TargetType)), nat.GetProperty("targetType").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeNatEntry>(nameof(NativeNatEntry.SessionId)), nat.GetProperty("sessionId").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeNatEntry>(nameof(NativeNatEntry.Pid)), nat.GetProperty("pid").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeNatEntry>(nameof(NativeNatEntry.TargetPortHostOrder)), nat.GetProperty("targetPortHostOrder").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeNatEntry>(nameof(NativeNatEntry.Protocol)), nat.GetProperty("protocol").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeNatEntry>(nameof(NativeNatEntry.Reserved)), nat.GetProperty("reserved").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeNatEntry>(nameof(NativeNatEntry.TargetAddr)), nat.GetProperty("targetAddr").GetInt32());
        Assert.Equal((int)Marshal.OffsetOf<NativeNatEntry>(nameof(NativeNatEntry.TimestampMs)), nat.GetProperty("timestampMs").GetInt32());

        JsonElement state = offsets.GetProperty("SharedState");
        Assert.Equal(SharedLayoutConstants.SessionsOffset, state.GetProperty("sessions").GetInt32());
        Assert.Equal(SharedLayoutConstants.FakeIpsOffset, state.GetProperty("fakeIps").GetInt32());
        Assert.Equal(SharedLayoutConstants.NatTableOffset, state.GetProperty("natTable").GetInt32());
    }

    [Fact]
    public void SharedMemoryService_TypedStructs_RoundTripHeaderSessionFakeIpAndNat()
    {
        uint bridgeId = (uint)Random.Shared.Next(200000, 899999);
        using var shm = new SharedMemoryService(bridgeId);

        shm.SetBridgePorts(41234, 41236);
        shm.SetBridgeUdpPorts(41235, 41237);
        NativeSharedHeader header = shm.ReadHeaderForTest();
        Assert.Equal(SharedLayoutConstants.SharedMagic, header.Magic);
        Assert.Equal(SharedLayoutConstants.SharedVersion, header.Version);
        Assert.Equal(SharedLayoutConstants.SharedLayoutHash, header.LayoutHash);
        Assert.Equal((uint)SharedLayoutConstants.TotalSharedBytes, header.TotalSharedBytes);
        Assert.Equal(bridgeId, header.BridgePid);
        Assert.Equal((ushort)41234, header.BridgePortV4);
        Assert.Equal((ushort)41236, header.BridgePortV6);
        Assert.Equal((ushort)41235, header.BridgeUdpPortV4);
        Assert.Equal((ushort)41237, header.BridgeUdpPortV6);

        shm.RegisterSession(1, NativeSessionFlags.RemoteDns | NativeSessionFlags.BypassLan | NativeSessionFlags.IgnoreSystemProxy);
        shm.UnregisterSession(1);

        uint fakeIp = shm.WriteFakeIpForTest("ABI.Example.COM.");
        Assert.Equal("abi.example.com", shm.LookupFakeDomainForTest(fakeIp));

        byte[] fakeIpBytes =
        [
            (byte)((fakeIp >> 24) & 0xFF),
            (byte)((fakeIp >> 16) & 0xFF),
            (byte)((fakeIp >> 8) & 0xFF),
            (byte)(fakeIp & 0xFF)
        ];
        shm.WriteNatEntryForTest(55001, 4, NativeTargetAddrType.FakeIp, 1, 4321, fakeIpBytes, 443);

        NatLookupResult? fakeV4Result = shm.LookupNatAndResolveTarget(55001, 4);
        Assert.NotNull(fakeV4Result);
        Assert.Equal("abi.example.com", fakeV4Result!.TargetHost);
        Assert.Equal((ushort)443, fakeV4Result.TargetPort);
        Assert.Equal(NativeTargetAddrType.FakeIp, fakeV4Result.TargetType);

        IPAddress v6Target = IPAddress.Parse("2001:4860:4860::8888");
        shm.WriteNatEntryForTest(55002, 6, NativeTargetAddrType.Ipv6, 1, 4321, v6Target.GetAddressBytes(), 8443);
        NatLookupResult? v6Result = shm.LookupNatAndResolveTarget(55002, 6);
        Assert.NotNull(v6Result);
        Assert.Equal(v6Target.ToString(), v6Result!.TargetHost);
        Assert.Equal((ushort)8443, v6Result.TargetPort);
        Assert.Equal(NativeTargetAddrType.Ipv6, v6Result.TargetType);
    }

    [Fact]
    public async Task NativeHook_DetectsSharedMemoryAbiMismatch_AndReportsErrorWithoutCrashing()
    {
        if (!File.Exists(Csc64Path)) return;

        string repoRoot = ResolveRepoRoot();
        string injectorExe = ResolveInjectorPath(repoRoot, "x64", "AppProxy.Injector.x64.exe");
        string nativeDir = Path.GetDirectoryName(injectorExe)!;

        string tempDir = Path.Combine(Path.GetTempPath(), $"appproxy-abi-mismatch-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string probeCs = Path.Combine(tempDir, "AbiProbe.cs");
        string probeExe = Path.Combine(tempDir, "AbiProbe.exe");
        string doneFile = Path.Combine(tempDir, "done.txt");

        try
        {
            File.WriteAllText(probeCs, """
                using System;
                using System.IO;
                using System.Net;

                internal static class Program
                {
                    public static int Main(string[] args)
                    {
                        try
                        {
                            Dns.GetHostAddresses("abi-mismatch.example.invalid");
                        }
                        catch
                        {
                        }
                        if (args.Length > 0)
                        {
                            File.WriteAllText(args[0], "ok");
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
                csc.WaitForExit(15000);
                Assert.Equal(0, csc.ExitCode);
            }

            uint bridgeId = (uint)Environment.ProcessId;
            using var shm = new SharedMemoryService(bridgeId);
            shm.RegisterSession(1, NativeSessionFlags.RemoteDns | NativeSessionFlags.BypassLan);
            shm.CorruptLayoutHashForTest(SharedLayoutConstants.SharedLayoutHash ^ 0x1122334455667788UL);

            var capturedLogs = new List<string>();
            var pipeReady = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var readerTasks = new List<Task>();
            using var logCts = new CancellationTokenSource(TimeSpan.FromSeconds(25));
            string pipeName = $"{SharedLayoutConstants.NativeLogPipePrefix}{bridgeId}";
            Task logListenerTask = Task.Run(async () =>
            {
                while (!logCts.IsCancellationRequested)
                {
                    NamedPipeServerStream? pipe = null;
                    try
                    {
                        pipe = new NamedPipeServerStream(
                            pipeName,
                            PipeDirection.In,
                            NamedPipeServerStream.MaxAllowedServerInstances,
                            PipeTransmissionMode.Byte,
                            PipeOptions.Asynchronous);
                        pipeReady.TrySetResult();
                        await pipe.WaitForConnectionAsync(logCts.Token);
                        NamedPipeServerStream accepted = pipe;
                        pipe = null;
                        Task readerTask = Task.Run(async () =>
                        {
                            try
                            {
                                using (accepted)
                                using (var reader = new StreamReader(accepted, Encoding.UTF8))
                                {
                                    while (!logCts.IsCancellationRequested && accepted.IsConnected)
                                    {
                                        string? line = await reader.ReadLineAsync(logCts.Token);
                                        if (line is null) break;
                                        lock (capturedLogs)
                                        {
                                            capturedLogs.Add(line);
                                        }
                                    }
                                }
                            }
                            catch (OperationCanceledException)
                            {
                            }
                            catch
                            {
                            }
                        });
                        lock (readerTasks)
                        {
                            readerTasks.Add(readerTask);
                        }
                    }
                    catch (OperationCanceledException)
                    {
                        pipe?.Dispose();
                        break;
                    }
                    catch
                    {
                        pipe?.Dispose();
                    }
                }
            });

            await pipeReady.Task;

            var injPsi = new ProcessStartInfo
            {
                FileName = injectorExe,
                Arguments = $"--launch --exe \"{probeExe}\" --args \"\\\"{doneFile}\\\"\"",
                WorkingDirectory = nativeDir,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            injPsi.Environment["APPPROXY_BRIDGE_PID"] = bridgeId.ToString();
            injPsi.Environment["APPPROXY_SESSION_ID"] = "1";
            injPsi.Environment["APPPROXY_FLAGS"] = ((uint)(NativeSessionFlags.RemoteDns | NativeSessionFlags.BypassLan)).ToString();
            injPsi.Environment["APPPROXY_SELF_DIR"] = nativeDir;
            using Process injProc = Process.Start(injPsi)!;
            string injOut = injProc.StandardOutput.ReadToEnd();
            Assert.True(injProc.WaitForExit(10000));
            Assert.Equal(0, injProc.ExitCode);

            using JsonDocument injDoc = JsonDocument.Parse(injOut.Trim());
            Assert.True(injDoc.RootElement.GetProperty("ok").GetBoolean());

            DateTime doneDeadline = DateTime.UtcNow.AddSeconds(10);
            while (DateTime.UtcNow < doneDeadline && !File.Exists(doneFile))
            {
                await Task.Delay(30);
            }
            Assert.True(File.Exists(doneFile), "Injected probe did not complete cleanly");
            string doneText = string.Empty;
            for (int attempt = 0; attempt < 20; attempt++)
            {
                try
                {
                    doneText = File.ReadAllText(doneFile).Trim();
                    break;
                }
                catch (IOException) when (attempt < 19)
                {
                    await Task.Delay(30);
                }
            }
            Assert.Equal("ok", doneText);

            DateTime waitDeadline = DateTime.UtcNow.AddSeconds(3);
            bool sawAbiError = false;
            while (DateTime.UtcNow < waitDeadline)
            {
                lock (capturedLogs)
                {
                    sawAbiError = capturedLogs.Any(l =>
                        l.Contains("\"event\":\"Error\"", StringComparison.Ordinal) &&
                        l.Contains("ABI mismatch", StringComparison.OrdinalIgnoreCase));
                }
                if (sawAbiError) break;
                await Task.Delay(50);
            }

            logCts.Cancel();
            await logListenerTask;
            Task[] pendingReaders;
            lock (readerTasks)
            {
                pendingReaders = [.. readerTasks];
            }
            await Task.WhenAll(pendingReaders);

            Assert.True(sawAbiError, $"Expected ABI mismatch Error event in native logs. Captured:\n{string.Join('\n', capturedLogs)}");
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }
}
