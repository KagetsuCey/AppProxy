using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

/// <summary>
/// Manages a headless xray.exe child process configured via stdin JSON ("run -c stdin:"),
/// bound to a Kill-on-Close Windows Job Object and optionally chained into PhysicalDirectSocksProxy.
/// </summary>
public sealed class XraySidecarSession : IDisposable
{
    private const int JobObjectExtendedLimitInformation = 9;
    private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetInformationJobObject(
        IntPtr hJob,
        int jobObjectInformationClass,
        ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION lpJobObjectInformation,
        int cbJobObjectInformationLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    private readonly Process _process;
    private readonly PhysicalDirectSocksProxy? _physicalDialer;
    private IntPtr _jobHandle;
    private readonly Dictionary<Guid, ProxyProfile> _localProfilesByProxyId;
    private readonly ConcurrentQueue<string> _stderrLines = new();

    public int ProcessId => _process.Id;
    public ProxyProfile PrimaryLocalSocksProfile { get; }
    public bool IsAlive
    {
        get
        {
            try { return !_process.HasExited; }
            catch { return false; }
        }
    }

    private XraySidecarSession(
        Process process,
        PhysicalDirectSocksProxy? physicalDialer,
        IntPtr jobHandle,
        Dictionary<Guid, ProxyProfile> localProfilesByProxyId,
        ProxyProfile primaryProfile)
    {
        _process = process;
        _physicalDialer = physicalDialer;
        _jobHandle = jobHandle;
        _localProfilesByProxyId = localProfilesByProxyId;
        PrimaryLocalSocksProfile = primaryProfile;
    }

    public ProxyProfile? GetLocalSocksProfile(Guid proxyId) =>
        _localProfilesByProxyId.TryGetValue(proxyId, out ProxyProfile? profile) ? profile : null;

    public static Task<XraySidecarSession> StartSingleAsync(
        string xrayExePath,
        ProxyProfile proxy,
        bool bypassGlobalTun,
        string? preferredOutboundInterface,
        CancellationToken ct,
        bool enableUdp = false,
        IReadOnlyList<ProxyProfile>? upstreamHops = null) =>
        StartBatchAsync(
            xrayExePath,
            [proxy],
            bypassGlobalTun,
            preferredOutboundInterface,
            ct,
            enableUdp: enableUdp,
            upstreamChainsByProxyId: upstreamHops is { Count: > 0 }
                ? new Dictionary<Guid, IReadOnlyList<ProxyProfile>> { [proxy.Id] = upstreamHops }
                : null);

    public static async Task<XraySidecarSession> StartBatchAsync(
        string xrayExePath,
        IReadOnlyList<ProxyProfile> proxies,
        bool bypassGlobalTun,
        string? preferredOutboundInterface,
        CancellationToken ct,
        bool enableUdp = false,
        IReadOnlyDictionary<Guid, IReadOnlyList<ProxyProfile>>? upstreamChainsByProxyId = null)
    {
        if (string.IsNullOrWhiteSpace(xrayExePath) || !File.Exists(xrayExePath))
        {
            throw new FileNotFoundException(AppLocalization.T("未找到 Xray-core 可执行文件 (xray.exe)。", "Xray-core executable (xray.exe) not found."), xrayExePath);
        }

        ArgumentNullException.ThrowIfNull(proxies);
        IReadOnlyList<ProxyProfile> uniqueProxies = proxies.DistinctBy(p => p.Id).ToList();
        if (uniqueProxies.Count == 0)
        {
            throw new ArgumentException("At least one proxy is required.", nameof(proxies));
        }

        string? detectedVersion = await XrayCoreManager.DetectVersionCachedAsync(xrayExePath, ct);
        XrayConfigSchemaMode schemaMode = XrayCoreManager.ResolveSchemaMode(detectedVersion);

        try
        {
            return await StartBatchAttemptAsync(xrayExePath, uniqueProxies, bypassGlobalTun, preferredOutboundInterface, ct, enableUdp, upstreamChainsByProxyId, schemaMode);
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException && !ct.IsCancellationRequested)
        {
            XrayConfigSchemaMode retrySchemaMode = ResolveFallbackSchemaMode(ex.Message, schemaMode);
            if (retrySchemaMode == schemaMode && IsPermanentConfigError(ex.Message))
            {
                throw;
            }
            // Retry once with freshly allocated ephemeral loopback ports (or fallback schema for unrecognized Xray builds).
            return await StartBatchAttemptAsync(xrayExePath, uniqueProxies, bypassGlobalTun, preferredOutboundInterface, ct, enableUdp, upstreamChainsByProxyId, retrySchemaMode);
        }
    }

    internal static XrayConfigSchemaMode ResolveFallbackSchemaMode(string? errorMessage, XrayConfigSchemaMode currentMode)
    {
        if (string.IsNullOrWhiteSpace(errorMessage))
        {
            return currentMode;
        }

        if (errorMessage.Contains("settings.vnext", StringComparison.OrdinalIgnoreCase) ||
            errorMessage.Contains("settings.servers", StringComparison.OrdinalIgnoreCase) ||
            errorMessage.Contains("migrated to flat", StringComparison.OrdinalIgnoreCase))
        {
            return XrayConfigSchemaMode.ModernFlat;
        }

        if (errorMessage.Contains("vnext\" should have", StringComparison.OrdinalIgnoreCase) ||
            errorMessage.Contains("vnext\" is empty", StringComparison.OrdinalIgnoreCase) ||
            errorMessage.Contains("no vnext", StringComparison.OrdinalIgnoreCase) ||
            errorMessage.Contains("servers\" is empty", StringComparison.OrdinalIgnoreCase) ||
            errorMessage.Contains("no server", StringComparison.OrdinalIgnoreCase) ||
            errorMessage.Contains("server address is not set", StringComparison.OrdinalIgnoreCase))
        {
            return XrayConfigSchemaMode.LegacyNested;
        }

        return currentMode;
    }

    internal static bool IsPermanentConfigError(string? errorMessage)
    {
        if (string.IsNullOrWhiteSpace(errorMessage))
        {
            return false;
        }

        return errorMessage.Contains("failed to load config", StringComparison.OrdinalIgnoreCase) ||
               errorMessage.Contains("has been removed", StringComparison.OrdinalIgnoreCase) ||
               errorMessage.Contains("failed to build outbound", StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<XraySidecarSession> StartBatchAttemptAsync(
        string xrayExePath,
        IReadOnlyList<ProxyProfile> proxies,
        bool bypassGlobalTun,
        string? preferredOutboundInterface,
        CancellationToken ct,
        bool enableUdp,
        IReadOnlyDictionary<Guid, IReadOnlyList<ProxyProfile>>? upstreamChainsByProxyId,
        XrayConfigSchemaMode schemaMode)
    {
        string socksUser = System.Security.Cryptography.RandomNumberGenerator.GetHexString(32);
        string socksPass = System.Security.Cryptography.RandomNumberGenerator.GetHexString(32);

        var allocatedPorts = new List<int>(proxies.Count);
        var usedPorts = new HashSet<int>();
        for (int i = 0; i < proxies.Count; i++)
        {
            int port = AllocateLoopbackPort(usedPorts);
            allocatedPorts.Add(port);
        }

        var mappings = new List<XrayInboundMapping>(proxies.Count);
        var localProfiles = new Dictionary<Guid, ProxyProfile>(proxies.Count);
        for (int i = 0; i < proxies.Count; i++)
        {
            ProxyProfile orig = proxies[i];
            int port = allocatedPorts[i];
            string outboundTag = orig.Protocol == ProxyProtocol.Vless ? $"vless-out-{i}" : $"xray-out-{i}";
            IReadOnlyList<ProxyProfile>? upstreamHops = null;
            if (upstreamChainsByProxyId is not null &&
                upstreamChainsByProxyId.TryGetValue(orig.Id, out IReadOnlyList<ProxyProfile>? hops) &&
                hops.Count > 0)
            {
                upstreamHops = hops;
            }
            mappings.Add(new XrayInboundMapping(port, $"socks-in-{i}", outboundTag, orig, upstreamHops));
            localProfiles[orig.Id] = new ProxyProfile
            {
                Id = orig.Id,
                Name = orig.Name,
                Protocol = ProxyProtocol.Socks5,
                Host = "127.0.0.1",
                Port = port,
                Username = socksUser,
                Password = socksPass
            };
        }

        PhysicalDirectSocksProxy? physicalDialer = bypassGlobalTun
            ? new PhysicalDirectSocksProxy(bypassGlobalTun: true, preferredOutboundInterface)
            : null;

        IntPtr jobHandle = IntPtr.Zero;
        Process? process = null;

        try
        {
            string configJson = XrayConfigBuilder.BuildMultiProxyConfigJson(
                mappings,
                socksUser,
                socksPass,
                physicalDialer?.Port,
                physicalDialer?.Username,
                physicalDialer?.Password,
                enableUdp: enableUdp,
                schemaMode: schemaMode);

            jobHandle = CreateKillOnCloseJob();

            var psi = new ProcessStartInfo
            {
                FileName = xrayExePath,
                Arguments = "run -c stdin:",
                WorkingDirectory = Path.GetDirectoryName(xrayExePath) ?? AppPaths.ResolveBaseDirectory(),
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };

            process = new Process { StartInfo = psi };
            if (!process.Start())
            {
                throw new InvalidOperationException(AppLocalization.T("无法启动 xray.exe 进程。", "Failed to start xray.exe process."));
            }

            if (jobHandle != IntPtr.Zero)
            {
                AssignProcessToJobObject(jobHandle, process.Handle);
            }

            var session = new XraySidecarSession(
                process,
                physicalDialer,
                jobHandle,
                localProfiles,
                localProfiles[proxies[0].Id]);

            _ = session.DrainReaderAsync(process.StandardOutput);
            _ = session.DrainReaderAsync(process.StandardError);

            await process.StandardInput.WriteAsync(configJson.AsMemory(), ct);
            await process.StandardInput.FlushAsync(ct);
            process.StandardInput.Close();

            using (var readyGate = new SemaphoreSlim(16, 16))
            {
                Task[] waitTasks = allocatedPorts.Select(async port =>
                {
                    await readyGate.WaitAsync(ct);
                    try
                    {
                        await session.WaitForListenerReadyAsync(port, ct);
                    }
                    finally
                    {
                        readyGate.Release();
                    }
                }).ToArray();
                await Task.WhenAll(waitTasks);
            }
            return session;
        }
        catch
        {
            try { process?.Kill(entireProcessTree: true); } catch { }
            process?.Dispose();
            if (jobHandle != IntPtr.Zero) CloseHandle(jobHandle);
            physicalDialer?.Dispose();
            throw;
        }
    }

    private async Task DrainReaderAsync(StreamReader reader)
    {
        try
        {
            while (true)
            {
                string? line = await reader.ReadLineAsync();
                if (line is null) break;
                if (string.IsNullOrWhiteSpace(line)) continue;

                _stderrLines.Enqueue(line.Trim());
                while (_stderrLines.Count > 20)
                {
                    _stderrLines.TryDequeue(out _);
                }
            }
        }
        catch
        {
        }
    }

    private async Task WaitForListenerReadyAsync(int firstPort, CancellationToken ct)
    {
        using var readyCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        readyCts.CancelAfter(TimeSpan.FromSeconds(5));

        while (!readyCts.IsCancellationRequested)
        {
            if (_process.HasExited)
            {
                string tail = string.Join(" | ", _stderrLines.ToArray());
                throw new InvalidOperationException(string.IsNullOrWhiteSpace(tail)
                    ? AppLocalization.T($"Xray-core 进程提前退出 (ExitCode={_process.ExitCode})。", $"Xray-core exited prematurely (ExitCode={_process.ExitCode}).")
                    : AppLocalization.T($"Xray-core 启动失败: {tail}", $"Xray-core failed to start: {tail}"));
            }

            try
            {
                using var probe = new TcpClient();
                await probe.ConnectAsync(IPAddress.Loopback, firstPort, readyCts.Token);
                return;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                try
                {
                    await Task.Delay(25, readyCts.Token);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    break;
                }
            }
        }

        if (_process.HasExited)
        {
            string tail = string.Join(" | ", _stderrLines.ToArray());
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(tail)
                ? AppLocalization.T($"Xray-core 进程提前退出 (ExitCode={_process.ExitCode})。", $"Xray-core exited prematurely (ExitCode={_process.ExitCode}).")
                : AppLocalization.T($"Xray-core 启动失败: {tail}", $"Xray-core failed to start: {tail}"));
        }

        throw new TimeoutException(AppLocalization.T(
            $"等待 Xray-core 本地入站端口 127.0.0.1:{firstPort} 就绪超时。",
            $"Timed out waiting for Xray-core inbound port 127.0.0.1:{firstPort}."));
    }

    private static int AllocateLoopbackPort(HashSet<int> usedPorts)
    {
        for (int i = 0; i < 16; i++)
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            if (usedPorts.Add(port))
            {
                return port;
            }
        }
        throw new InvalidOperationException(AppLocalization.T("无法分配可用的本地回环端口。", "Failed to allocate a local loopback port."));
    }

    private static IntPtr CreateKillOnCloseJob()
    {
        IntPtr job = CreateJobObjectW(IntPtr.Zero, null);
        if (job == IntPtr.Zero) return IntPtr.Zero;

        var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            BasicLimitInformation = new JOBOBJECT_BASIC_LIMIT_INFORMATION
            {
                LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            }
        };

        if (!SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                ref info,
                Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()))
        {
            CloseHandle(job);
            return IntPtr.Zero;
        }

        return job;
    }

    private int _disposedFlag;

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposedFlag, 1) != 0) return;

        try
        {
            if (!_process.HasExited)
            {
                _process.Kill(entireProcessTree: true);
                _process.WaitForExit(1500);
            }
        }
        catch
        {
        }

        try { _process.Dispose(); } catch { }
        IntPtr job = Interlocked.Exchange(ref _jobHandle, IntPtr.Zero);
        if (job != IntPtr.Zero)
        {
            CloseHandle(job);
        }
        _physicalDialer?.Dispose();
    }
}
