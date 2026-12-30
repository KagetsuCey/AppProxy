using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using AppProxy.Core.Services;
using Microsoft.Win32.SafeHandles;

namespace AppProxy.Core.Interop;

public sealed record JobTargetMonitorOptions
{
    public required string TargetExePath { get; init; }
    public uint TargetPid { get; init; }
    public TimeSpan PollInterval { get; init; } = TimeSpan.FromMilliseconds(750);
    public TimeSpan InfraOnlyGracePeriod { get; init; } = TimeSpan.FromMilliseconds(1500);
    public TimeSpan OrphanHelperGracePeriod { get; init; } = TimeSpan.FromMilliseconds(3500);
    public bool TerminateOrphansOnTargetExit { get; init; } = true;
    public Action<string>? OnJobCleanup { get; init; }
}

/// <summary>
/// Binds a launched child process tree to a Windows Job Object and signals
/// when the last active process in that tree exits (JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO),
/// or when the target application has exited leaving only trapped infrastructure/helper orphans.
/// </summary>
public sealed class JobObjectTracker : IDisposable
{
    private const int JobObjectBasicProcessIdList = 3;
    private const int JobObjectAssociateCompletionPortInformation = 7;
    private const int ERROR_MORE_DATA = 234;
    private const uint JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO = 4;
    private const uint JOB_OBJECT_MSG_NEW_PROCESS = 6;
    private const uint JOB_OBJECT_MSG_EXIT_PROCESS = 7;
    private const uint JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS = 8;

    private const uint CREATE_SUSPENDED = 0x00000004;
    private const uint CREATE_NO_WINDOW = 0x08000000;
    private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
    private const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
    private const uint STARTF_USESTDHANDLES = 0x00000100;
    private const uint HANDLE_FLAG_INHERIT = 0x00000001;
    internal static readonly IntPtr PROC_THREAD_ATTRIBUTE_HANDLE_LIST = new(0x00020002);

    private static readonly IntPtr InvalidHandleValue = new(-1);

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_ASSOCIATE_COMPLETION_PORT
    {
        public IntPtr CompletionKey;
        public IntPtr CompletionPort;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SECURITY_ATTRIBUTES
    {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)]
        public bool bInheritHandle;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct STARTUPINFOW
    {
        public int cb;
        public IntPtr lpReserved;
        public IntPtr lpDesktop;
        public IntPtr lpTitle;
        public uint dwX;
        public uint dwY;
        public uint dwXSize;
        public uint dwYSize;
        public uint dwXCountChars;
        public uint dwYCountChars;
        public uint dwFillAttribute;
        public uint dwFlags;
        public ushort wShowWindow;
        public ushort cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public uint dwProcessId;
        public uint dwThreadId;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetInformationJobObject(
        IntPtr hJob,
        int jobObjectInformationClass,
        ref JOBOBJECT_ASSOCIATE_COMPLETION_PORT lpJobObjectInformation,
        int cbJobObjectInformationLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateIoCompletionPort(
        IntPtr fileHandle,
        IntPtr existingCompletionPort,
        UIntPtr completionKey,
        uint numberOfConcurrentThreads);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetQueuedCompletionStatus(
        IntPtr completionPort,
        out uint lpNumberOfBytesTransferred,
        out UIntPtr lpCompletionKey,
        out IntPtr lpOverlapped,
        uint dwMilliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PostQueuedCompletionStatus(
        IntPtr completionPort,
        uint dwNumberOfBytesTransferred,
        UIntPtr dwCompletionKey,
        IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CreatePipe(
        out SafeFileHandle hReadPipe,
        out SafeFileHandle hWritePipe,
        ref SECURITY_ATTRIBUTES lpPipeAttributes,
        uint nSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetHandleInformation(SafeFileHandle hObject, uint dwMask, uint dwFlags);

    [StructLayout(LayoutKind.Sequential)]
    internal struct STARTUPINFOEXW
    {
        public STARTUPINFOW StartupInfo;
        public IntPtr lpAttributeList;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool InitializeProcThreadAttributeList(
        IntPtr lpAttributeList,
        int dwAttributeCount,
        int dwFlags,
        ref nuint lpSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool UpdateProcThreadAttribute(
        IntPtr lpAttributeList,
        uint dwFlags,
        IntPtr Attribute,
        IntPtr lpValue,
        nuint cbSize,
        IntPtr lpPreviousValue,
        IntPtr lpReturnSize);

    [DllImport("kernel32.dll")]
    internal static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool CancelIoEx(SafeFileHandle hFile, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessW(
        string? lpApplicationName,
        StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFOEXW lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint ResumeThread(IntPtr hThread);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryInformationJobObject(
        IntPtr hJob,
        int jobObjectInformationClass,
        IntPtr lpJobObjectInformation,
        uint cbJobObjectInformationLength,
        out uint lpReturnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool TerminateJobObject(IntPtr hJob, uint uExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetExitCodeProcess(SafeProcessHandle hProcess, out uint lpExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsProcessInJob(IntPtr processHandle, IntPtr jobHandle, [MarshalAs(UnmanagedType.Bool)] out bool result);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    private readonly object _jobSync = new();
    private IntPtr _hJob;
    private IntPtr _hIocp;
    private readonly Thread? _iocpThread;
    private readonly ConcurrentDictionary<uint, byte> _trackedPids = new();
    private readonly TaskCompletionSource _allExitedTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private CancellationTokenSource? _watchdogCts;
    private int _watchdogStarted;
    private int _assignedCount;
    private int _disposed;

    public bool IsJobSupported => Volatile.Read(ref _disposed) == 0 && _hJob != IntPtr.Zero && _hIocp != IntPtr.Zero;
    public Task AllProcessesExited => _allExitedTcs.Task;

    public JobObjectTracker()
    {
        _hJob = CreateJobObjectW(IntPtr.Zero, null);
        if (_hJob == IntPtr.Zero)
        {
            return;
        }

        _hIocp = CreateIoCompletionPort(InvalidHandleValue, IntPtr.Zero, UIntPtr.Zero, 1);
        if (_hIocp == IntPtr.Zero)
        {
            CloseHandle(_hJob);
            _hJob = IntPtr.Zero;
            return;
        }

        var assoc = new JOBOBJECT_ASSOCIATE_COMPLETION_PORT
        {
            CompletionKey = _hJob,
            CompletionPort = _hIocp
        };

        if (!SetInformationJobObject(
                _hJob,
                JobObjectAssociateCompletionPortInformation,
                ref assoc,
                Marshal.SizeOf<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>()))
        {
            CloseHandle(_hIocp);
            CloseHandle(_hJob);
            _hIocp = IntPtr.Zero;
            _hJob = IntPtr.Zero;
            return;
        }

        _iocpThread = new Thread(IocpLoop)
        {
            IsBackground = true,
            Name = "AppProxy-JobObject-IOCP"
        };
        _iocpThread.Start();
    }

    public bool ContainsProcess(uint pid)
    {
        if (pid == 0) return false;
        if (_trackedPids.ContainsKey(pid)) return true;

        IntPtr hJob = Volatile.Read(ref _hJob);
        if (hJob == IntPtr.Zero) return false;

        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, bInheritHandle: false, pid);
        if (hProc == IntPtr.Zero) return false;
        try
        {
            return IsProcessInJob(hProc, hJob, out bool inJob) && inJob;
        }
        catch
        {
            return false;
        }
        finally
        {
            CloseHandle(hProc);
        }
    }

    public void TrackPidFallback(uint pid)
    {
        if (pid == 0) return;
        if (_trackedPids.TryAdd(pid, 1))
        {
            _ = WaitPidFallbackAsync(pid);
        }
    }

    private async Task WaitPidFallbackAsync(uint pid)
    {
        try
        {
            using var proc = Process.GetProcessById((int)pid);
            await proc.WaitForExitAsync();
        }
        catch
        {
            // Already exited
        }
        finally
        {
            _trackedPids.TryRemove(pid, out _);
            if (Volatile.Read(ref _assignedCount) == 0 && _trackedPids.IsEmpty)
            {
                _allExitedTcs.TrySetResult();
            }
        }
    }

    /// <summary>
    /// Launches a child helper process suspended, assigns it to the Job Object
    /// BEFORE resuming its main thread (so any process it spawns inherits the Job
    /// atomically from birth), and reads its stdout/stderr until exit.
    /// </summary>
    public async Task<(int ExitCode, string StdOut, string StdErr)> RunInJobAndCaptureAsync(
        string exePath,
        string arguments,
        string workingDirectory,
        IReadOnlyDictionary<string, string> extraEnv,
        CancellationToken ct = default,
        IEnumerable<string>? removeEnvKeys = null)
    {
        var sa = new SECURITY_ATTRIBUTES
        {
            nLength = Marshal.SizeOf<SECURITY_ATTRIBUTES>(),
            bInheritHandle = true
        };

        if (!CreatePipe(out SafeFileHandle stdoutRead, out SafeFileHandle stdoutWrite, ref sa, 0))
            throw new Win32Exception(Marshal.GetLastWin32Error());

        if (!CreatePipe(out SafeFileHandle stderrRead, out SafeFileHandle stderrWrite, ref sa, 0))
        {
            stdoutRead.Dispose();
            stdoutWrite.Dispose();
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        using (stdoutRead)
        using (stderrRead)
        {
            SetHandleInformation(stdoutRead, HANDLE_FLAG_INHERIT, 0);
            SetHandleInformation(stderrRead, HANDLE_FLAG_INHERIT, 0);

            var si = new STARTUPINFOW
            {
                cb = Marshal.SizeOf<STARTUPINFOEXW>(),
                dwFlags = STARTF_USESTDHANDLES,
                hStdInput = IntPtr.Zero,
                hStdOutput = stdoutWrite.DangerousGetHandle(),
                hStdError = stderrWrite.DangerousGetHandle()
            };

            IntPtr[] inheritHandles = [stdoutWrite.DangerousGetHandle(), stderrWrite.DangerousGetHandle()];
            var cmdLine = new StringBuilder($"\"{exePath}\"");
            if (!string.IsNullOrWhiteSpace(arguments))
            {
                cmdLine.Append(' ').Append(arguments);
            }

            IntPtr envBlock = BuildUnicodeEnvironmentBlock(extraEnv, removeEnvKeys);
            IntPtr handleArrayPtr = IntPtr.Zero;
            IntPtr attrListPtr = IntPtr.Zero;
            bool attrListInitialized = false;
            PROCESS_INFORMATION pi;
            try
            {
                (attrListPtr, handleArrayPtr, attrListInitialized) = CreateInheritHandleList(inheritHandles);
                var siEx = new STARTUPINFOEXW
                {
                    StartupInfo = si,
                    lpAttributeList = attrListPtr
                };

                bool created = CreateProcessW(
                    exePath,
                    cmdLine,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    bInheritHandles: true,
                    CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
                    envBlock,
                    string.IsNullOrWhiteSpace(workingDirectory) ? null : workingDirectory,
                    ref siEx,
                    out pi);

                if (!created)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }
            }
            finally
            {
                if (attrListInitialized) DeleteProcThreadAttributeList(attrListPtr);
                if (attrListPtr != IntPtr.Zero) Marshal.FreeHGlobal(attrListPtr);
                if (handleArrayPtr != IntPtr.Zero) Marshal.FreeHGlobal(handleArrayPtr);
                if (envBlock != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(envBlock);
                }
                stdoutWrite.Dispose();
                stderrWrite.Dispose();
            }

            try
            {
                lock (_jobSync)
                {
                    if (IsJobSupported && AssignProcessToJobObject(_hJob, pi.hProcess))
                    {
                        Interlocked.Increment(ref _assignedCount);
                    }
                }
            }
            finally
            {
                ResumeThread(pi.hThread);
                CloseHandle(pi.hThread);
            }

            using var procHandle = new SafeProcessHandle(pi.hProcess, ownsHandle: true);
            using CancellationTokenRegistration cancelOutReg = ct.CanBeCanceled
                ? ct.Register(static h => { try { CancelIoEx((SafeFileHandle)h!, IntPtr.Zero); } catch { } }, stdoutRead)
                : default;
            using CancellationTokenRegistration cancelErrReg = ct.CanBeCanceled
                ? ct.Register(static h => { try { CancelIoEx((SafeFileHandle)h!, IntPtr.Zero); } catch { } }, stderrRead)
                : default;

            using var outStream = new FileStream(stdoutRead, FileAccess.Read, 4096, isAsync: false);
            using var errStream = new FileStream(stderrRead, FileAccess.Read, 4096, isAsync: false);
            using var outReader = new StreamReader(outStream, Encoding.UTF8);
            using var errReader = new StreamReader(errStream, Encoding.UTF8);

            Task<string> readOutTask = outReader.ReadToEndAsync(ct);
            Task<string> readErrTask = errReader.ReadToEndAsync(ct);
            try
            {
                await WaitForProcessHandleAsync(procHandle, ct);
            }
            catch
            {
                ObserveTaskFault(readOutTask);
                ObserveTaskFault(readErrTask);
                throw;
            }

            string stdout = await readOutTask;
            string stderr = await readErrTask;
            GetExitCodeProcess(procHandle, out uint exitCode);
            return (unchecked((int)exitCode), stdout, stderr);
        }
    }

    private static void ObserveTaskFault(Task task)
    {
        _ = task.ContinueWith(
            static t => _ = t.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    private sealed class ProcessWaitHandle : WaitHandle
    {
        public ProcessWaitHandle(SafeProcessHandle processHandle)
        {
            SafeWaitHandle = new SafeWaitHandle(processHandle.DangerousGetHandle(), ownsHandle: false);
        }
    }

    internal static (IntPtr AttrListPtr, IntPtr HandleArrayPtr, bool Initialized) CreateInheritHandleList(IntPtr[] handles)
    {
        nuint listSize = 0;
        InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref listSize);
        if (listSize == 0)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        IntPtr attrListPtr = Marshal.AllocHGlobal((int)listSize);
        IntPtr handleArrayPtr = IntPtr.Zero;
        bool initialized = false;
        try
        {
            if (!InitializeProcThreadAttributeList(attrListPtr, 1, 0, ref listSize))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            initialized = true;

            int arrayBytes = handles.Length * IntPtr.Size;
            handleArrayPtr = Marshal.AllocHGlobal(arrayBytes);
            Marshal.Copy(handles, 0, handleArrayPtr, handles.Length);

            if (!UpdateProcThreadAttribute(
                    attrListPtr,
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                    handleArrayPtr,
                    (nuint)arrayBytes,
                    IntPtr.Zero,
                    IntPtr.Zero))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            return (attrListPtr, handleArrayPtr, true);
        }
        catch
        {
            if (initialized) DeleteProcThreadAttributeList(attrListPtr);
            if (attrListPtr != IntPtr.Zero) Marshal.FreeHGlobal(attrListPtr);
            if (handleArrayPtr != IntPtr.Zero) Marshal.FreeHGlobal(handleArrayPtr);
            throw;
        }
    }

    private static async Task WaitForProcessHandleAsync(SafeProcessHandle handle, CancellationToken ct)
    {
        using var waitHandle = new ProcessWaitHandle(handle);
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        RegisteredWaitHandle? reg = null;
        CancellationTokenRegistration ctr = default;

        try
        {
            reg = ThreadPool.RegisterWaitForSingleObject(
                waitHandle,
                static (state, _) => ((TaskCompletionSource)state!).TrySetResult(),
                tcs,
                Timeout.Infinite,
                executeOnlyOnce: true);

            if (ct.CanBeCanceled)
            {
                ctr = ct.Register(static state => ((TaskCompletionSource)state!).TrySetCanceled(), tcs);
            }

            await tcs.Task.ConfigureAwait(false);
        }
        finally
        {
            ctr.Dispose();
            reg?.Unregister(null);
        }
    }

    public uint[] GetActiveProcessIds()
    {
        if (Volatile.Read(ref _disposed) != 0) return [];

        lock (_jobSync)
        {
            if (_disposed != 0 || _hJob == IntPtr.Zero) return [];

            int capacity = 64;
            for (int attempt = 0; attempt < 4; attempt++)
            {
                uint bufBytes = (uint)(8 + (capacity * IntPtr.Size));
                IntPtr buf = Marshal.AllocHGlobal((int)bufBytes);
                try
                {
                    bool ok = QueryInformationJobObject(_hJob, JobObjectBasicProcessIdList, buf, bufBytes, out _);
                    int err = ok ? 0 : Marshal.GetLastWin32Error();
                    uint assigned = (uint)Marshal.ReadInt32(buf, 0);
                    uint count = (uint)Marshal.ReadInt32(buf, 4);

                    if (ok && assigned <= count)
                    {
                        uint safeCount = Math.Min(count, (uint)capacity);
                        if (safeCount == 0) return [];

                        var pids = new uint[safeCount];
                        for (int i = 0; i < safeCount; i++)
                        {
                            pids[i] = (uint)Marshal.ReadIntPtr(buf, 8 + (i * IntPtr.Size)).ToInt64();
                        }
                        return pids;
                    }

                    if (err == ERROR_MORE_DATA || assigned > count)
                    {
                        capacity = Math.Max(capacity * 2, (int)assigned + 16);
                        continue;
                    }

                    return [];
                }
                finally
                {
                    Marshal.FreeHGlobal(buf);
                }
            }
        }

        return [];
    }

    public bool TerminateJobProcesses(uint exitCode = 0)
    {
        if (Volatile.Read(ref _disposed) != 0) return false;

        lock (_jobSync)
        {
            if (_disposed != 0 || _hJob == IntPtr.Zero) return false;
            return TerminateJobObject(_hJob, exitCode);
        }
    }

    public void StartTargetExitWatchdog(JobTargetMonitorOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (Volatile.Read(ref _disposed) != 0 || _allExitedTcs.Task.IsCompleted)
        {
            return;
        }

        CancellationTokenSource cts;
        CancellationToken token;
        lock (_jobSync)
        {
            if (_disposed != 0 || _allExitedTcs.Task.IsCompleted)
            {
                return;
            }
            if (Interlocked.Exchange(ref _watchdogStarted, 1) != 0)
            {
                return;
            }

            cts = new CancellationTokenSource();
            _watchdogCts = cts;
            token = cts.Token;
        }

        _ = Task.Run(() => TargetWatchdogLoopAsync(options, token), CancellationToken.None);
    }

    private void SignalAllProcessesExited()
    {
        _allExitedTcs.TrySetResult();
        CancellationTokenSource? cts;
        lock (_jobSync)
        {
            cts = _watchdogCts;
        }
        try { cts?.Cancel(); } catch { }
    }

    private async Task TargetWatchdogLoopAsync(JobTargetMonitorOptions options, CancellationToken ct)
    {
        string normalizedTarget = ProcessInstanceCounter.NormalizePath(options.TargetExePath);
        string? canonicalTarget = ProcessInstanceCounter.TryGetFinalFilePath(normalizedTarget);
        bool isShellTarget = ProcessInspectionHelper.IsShellOrWrapperLauncherExe(options.TargetExePath);
        TimeSpan pollInterval = options.PollInterval < TimeSpan.FromMilliseconds(50)
            ? TimeSpan.FromMilliseconds(50)
            : options.PollInterval;

        uint activePrimaryPid = options.TargetPid;
        long? orphanSinceTicks = null;

        try
        {
            while (!ct.IsCancellationRequested &&
                   Volatile.Read(ref _disposed) == 0 &&
                   !_allExitedTcs.Task.IsCompleted)
            {
                await Task.Delay(pollInterval, ct);

                bool jobSupported = IsJobSupported;
                uint[] candidatePids = jobSupported
                    ? GetActiveProcessIds()
                    : _trackedPids.Keys.ToArray();

                if (candidatePids.Length == 0)
                {
                    if (jobSupported || _trackedPids.IsEmpty)
                    {
                        SignalAllProcessesExited();
                        return;
                    }
                    continue;
                }

                uint selfPid = (uint)Environment.ProcessId;
                if (activePrimaryPid != 0 &&
                    activePrimaryPid != selfPid &&
                    Array.IndexOf(candidatePids, activePrimaryPid) >= 0)
                {
                    ProcessLiveState primaryState = ProcessInspectionHelper.InspectProcess(
                        activePrimaryPid,
                        includeCommandLine: true,
                        out string? primaryImage,
                        out string? primaryCmdLine);

                    if (primaryState == ProcessLiveState.AccessDenied)
                    {
                        orphanSinceTicks = null;
                        continue;
                    }

                    if (primaryState == ProcessLiveState.Alive)
                    {
                        string primaryExe = !string.IsNullOrWhiteSpace(primaryImage)
                            ? Path.GetFileName(primaryImage)
                            : $"pid:{activePrimaryPid}";

                        if (!ProcessInspectionHelper.IsPureInfrastructureProcess(primaryExe, primaryCmdLine) &&
                            !ProcessInspectionHelper.IsChromiumSubprocess(primaryCmdLine) &&
                            (string.IsNullOrWhiteSpace(primaryImage) ||
                             ProcessInstanceCounter.PathsMatch(primaryImage, normalizedTarget, canonicalTarget)))
                        {
                            orphanSinceTicks = null;
                            continue;
                        }
                    }
                }

                bool hasPrimaryTarget = false;
                bool hasAnyAlive = false;
                var infraSurvivors = new List<(uint Pid, string Label)>();
                var nonTargetSurvivors = new List<(uint Pid, string Label)>();
                HashSet<uint>? fallbackGuiCandidates = null;

                foreach (uint pid in candidatePids)
                {
                    if (pid == 0 || pid == selfPid) continue;

                    ProcessLiveState state = ProcessInspectionHelper.InspectProcess(
                        pid,
                        includeCommandLine: true,
                        out string? imagePath,
                        out string? commandLine);

                    if (state == ProcessLiveState.Exited)
                    {
                        continue;
                    }

                    hasAnyAlive = true;
                    string exeName = !string.IsNullOrWhiteSpace(imagePath)
                        ? Path.GetFileName(imagePath)
                        : $"pid:{pid}";

                    if (state == ProcessLiveState.AccessDenied)
                    {
                        nonTargetSurvivors.Add((pid, exeName));
                        continue;
                    }

                    bool isCrashpadOrCrash = ProcessInspectionHelper.IsCrashpadOrCrashReporterProcess(exeName, commandLine);
                    bool isPureInfra = ProcessInspectionHelper.IsPureInfrastructureProcess(exeName, commandLine);
                    bool matchesTargetPath = !string.IsNullOrWhiteSpace(imagePath) &&
                                             ProcessInstanceCounter.PathsMatch(imagePath, normalizedTarget, canonicalTarget);

                    if (matchesTargetPath && !isCrashpadOrCrash && !isPureInfra)
                    {
                        if (ProcessInspectionHelper.IsElectronRunAsNodeProcess(pid, commandLine))
                        {
                            nonTargetSurvivors.Add((pid, $"{exeName}[node]"));
                            continue;
                        }

                        string? chromiumType = ProcessInspectionHelper.TryGetChromiumProcessType(commandLine);
                        if (ProcessInspectionHelper.IsChromiumSubprocessType(chromiumType))
                        {
                            nonTargetSurvivors.Add((pid, $"{exeName}[{chromiumType}]"));
                            continue;
                        }

                        if (activePrimaryPid == 0)
                        {
                            activePrimaryPid = pid;
                            hasPrimaryTarget = true;
                            break;
                        }

                        if (pid == activePrimaryPid)
                        {
                            hasPrimaryTarget = true;
                            break;
                        }

                        // The original launched TargetPid has already exited, leaving a secondary same-EXE process.
                        // Keep it alive only if it actually presents a visible GUI window (e.g. self-restart);
                        // otherwise let OrphanHelperGracePeriod clean up headless workers.
                        fallbackGuiCandidates ??= new HashSet<uint>();
                        fallbackGuiCandidates.Add(pid);
                        nonTargetSurvivors.Add((pid, $"{exeName}[secondary]"));
                        continue;
                    }

                    if (isPureInfra)
                    {
                        string tag = isCrashpadOrCrash &&
                                     !string.Equals(exeName, "crashpad_handler.exe", StringComparison.OrdinalIgnoreCase)
                            ? $"{exeName}[crashpad]"
                            : exeName;
                        infraSurvivors.Add((pid, tag));
                    }
                    else
                    {
                        nonTargetSurvivors.Add((pid, exeName));
                    }
                }

                if (hasPrimaryTarget)
                {
                    orphanSinceTicks = null;
                    continue;
                }

                if (!hasAnyAlive)
                {
                    // All queried PIDs had just exited; confirm job/fallback empty next cycle or immediately if Job reports empty.
                    if (jobSupported && GetActiveProcessIds().Length == 0)
                    {
                        SignalAllProcessesExited();
                        return;
                    }
                    continue;
                }

                if (nonTargetSurvivors.Count > 0)
                {
                    if (isShellTarget)
                    {
                        orphanSinceTicks = null;
                        continue;
                    }

                    var nonTargetPids = new HashSet<uint>(nonTargetSurvivors.Count);
                    foreach (var s in nonTargetSurvivors)
                    {
                        nonTargetPids.Add(s.Pid);
                    }

                    HashSet<uint> visibleWindowPids = ProcessInspectionHelper.GetProcessIdsWithVisibleWindows(nonTargetPids);
                    if (visibleWindowPids.Count > 0)
                    {
                        if (fallbackGuiCandidates is not null)
                        {
                            foreach (uint cand in fallbackGuiCandidates)
                            {
                                if (visibleWindowPids.Contains(cand))
                                {
                                    activePrimaryPid = cand;
                                    break;
                                }
                            }
                        }
                        orphanSinceTicks = null;
                        continue;
                    }
                }

                TimeSpan requiredGrace = nonTargetSurvivors.Count > 0
                    ? options.OrphanHelperGracePeriod
                    : options.InfraOnlyGracePeriod;

                orphanSinceTicks ??= Stopwatch.GetTimestamp();
                if (Stopwatch.GetElapsedTime(orphanSinceTicks.Value) < requiredGrace)
                {
                    continue;
                }

                // Grace period elapsed continuously with zero primary target processes and zero visible child GUI windows.
                var summaryParts = new List<string>(8);
                foreach (var s in nonTargetSurvivors)
                {
                    if (summaryParts.Count >= 8) break;
                    summaryParts.Add($"{s.Label}#{s.Pid}");
                }
                foreach (var s in infraSurvivors)
                {
                    if (summaryParts.Count >= 8) break;
                    summaryParts.Add($"{s.Label}#{s.Pid}");
                }
                string summary = string.Join(", ", summaryParts);

                if (options.TerminateOrphansOnTargetExit && jobSupported)
                {
                    TerminateJobProcesses(0);
                }

                try
                {
                    options.OnJobCleanup?.Invoke(summary);
                }
                catch
                {
                }

                SignalAllProcessesExited();
                return;
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch
        {
        }
    }

    private void IocpLoop()
    {
        bool exitedCleanly = false;
        while (Volatile.Read(ref _disposed) == 0)
        {
            bool ok = GetQueuedCompletionStatus(
                _hIocp,
                out uint msgId,
                out _,
                out IntPtr overlapped,
                uint.MaxValue);

            if (!ok && overlapped == IntPtr.Zero)
            {
                break;
            }

            if (msgId == JOB_OBJECT_MSG_NEW_PROCESS)
            {
                uint pid = (uint)overlapped.ToInt64();
                if (pid != 0) _trackedPids.TryAdd(pid, 1);
            }
            else if (msgId == JOB_OBJECT_MSG_EXIT_PROCESS || msgId == JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS)
            {
                uint pid = (uint)overlapped.ToInt64();
                if (pid != 0) _trackedPids.TryRemove(pid, out _);
            }
            else if (msgId == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO)
            {
                exitedCleanly = true;
                SignalAllProcessesExited();
                break;
            }
        }

        if (!exitedCleanly &&
            Volatile.Read(ref _disposed) == 0 &&
            !_allExitedTcs.Task.IsCompleted &&
            GetActiveProcessIds().Length == 0)
        {
            SignalAllProcessesExited();
        }
    }

    private static IntPtr BuildUnicodeEnvironmentBlock(
        IReadOnlyDictionary<string, string> extraEnv,
        IEnumerable<string>? removeEnvKeys = null)
    {
        var merged = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (System.Collections.DictionaryEntry entry in Environment.GetEnvironmentVariables())
        {
            if (entry.Key is string k && entry.Value is string v)
            {
                merged[k] = v;
            }
        }
        if (removeEnvKeys is not null)
        {
            foreach (string key in removeEnvKeys)
            {
                if (!string.IsNullOrWhiteSpace(key))
                {
                    merged.Remove(key);
                }
            }
        }
        foreach (var kv in extraEnv)
        {
            merged[kv.Key] = kv.Value;
        }

        var sb = new StringBuilder();
        foreach (var kv in merged)
        {
            sb.Append(kv.Key).Append('=').Append(kv.Value).Append('\0');
        }
        sb.Append('\0');

        byte[] bytes = Encoding.Unicode.GetBytes(sb.ToString());
        IntPtr ptr = Marshal.AllocHGlobal(bytes.Length);
        Marshal.Copy(bytes, 0, ptr, bytes.Length);
        return ptr;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;

        CancellationTokenSource? watchdogCts;
        lock (_jobSync)
        {
            watchdogCts = _watchdogCts;
            _watchdogCts = null;
        }
        try { watchdogCts?.Cancel(); } catch { }
        try { watchdogCts?.Dispose(); } catch { }

        if (_hIocp != IntPtr.Zero)
        {
            PostQueuedCompletionStatus(_hIocp, 0, UIntPtr.Zero, IntPtr.Zero);
            if (_iocpThread is not null && !ReferenceEquals(_iocpThread, Thread.CurrentThread))
            {
                try { _iocpThread.Join(TimeSpan.FromSeconds(2)); } catch { }
            }
            CloseHandle(_hIocp);
            _hIocp = IntPtr.Zero;
        }

        lock (_jobSync)
        {
            if (_hJob != IntPtr.Zero)
            {
                CloseHandle(_hJob);
                _hJob = IntPtr.Zero;
            }
        }
    }
}

/// <summary>
/// Launches AppProxy.Bridge.exe completely detached from the parent UI process tree
/// (via CREATE_BREAKAWAY_FROM_JOB | CREATE_NEW_PROCESS_GROUP) so closing the UI never
/// terminates the bridge process.
/// </summary>
public static class DetachedProcessLauncher
{
    private const uint CREATE_BREAKAWAY_FROM_JOB = 0x01000000;
    private const uint CREATE_NEW_PROCESS_GROUP = 0x00000200;
    private const uint CREATE_NO_WINDOW = 0x08000000;
    private const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
    private const uint STARTF_USESTDHANDLES = 0x00000100;
    private const uint HANDLE_FLAG_INHERIT = 0x00000001;
    private const int ERROR_ACCESS_DENIED = 5;

    [StructLayout(LayoutKind.Sequential)]
    private struct SECURITY_ATTRIBUTES
    {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)]
        public bool bInheritHandle;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct STARTUPINFOW
    {
        public int cb;
        public IntPtr lpReserved;
        public IntPtr lpDesktop;
        public IntPtr lpTitle;
        public uint dwX;
        public uint dwY;
        public uint dwXSize;
        public uint dwYSize;
        public uint dwXCountChars;
        public uint dwYCountChars;
        public uint dwFillAttribute;
        public uint dwFlags;
        public ushort wShowWindow;
        public ushort cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public uint dwProcessId;
        public uint dwThreadId;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CreatePipe(
        out SafeFileHandle hReadPipe,
        out SafeFileHandle hWritePipe,
        ref SECURITY_ATTRIBUTES lpPipeAttributes,
        uint nSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetHandleInformation(SafeFileHandle hObject, uint dwMask, uint dwFlags);

    [StructLayout(LayoutKind.Sequential)]
    private struct STARTUPINFOEXW
    {
        public STARTUPINFOW StartupInfo;
        public IntPtr lpAttributeList;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessW(
        string? lpApplicationName,
        StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFOEXW lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetExitCodeProcess(SafeProcessHandle hProcess, out uint lpExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsProcessInJob(IntPtr processHandle, IntPtr jobHandle, [MarshalAs(UnmanagedType.Bool)] out bool result);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    public static async Task<(uint ProcessId, string FirstLine)> StartDetachedAndReadFirstLineAsync(
        string exePath,
        string arguments,
        string workingDirectory,
        TimeSpan timeout,
        string? stdinPayload = null)
    {
        var sa = new SECURITY_ATTRIBUTES
        {
            nLength = Marshal.SizeOf<SECURITY_ATTRIBUTES>(),
            bInheritHandle = true
        };

        if (!CreatePipe(out SafeFileHandle readPipe, out SafeFileHandle writePipe, ref sa, 0))
            throw new Win32Exception(Marshal.GetLastWin32Error());

        byte[]? stdinBytes = null;
        SafeFileHandle? stdinRead = null;
        SafeFileHandle? stdinWrite = null;

        try
        {
            if (stdinPayload is not null)
            {
                stdinBytes = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(stdinPayload + "\n");
                uint pipeBufSize = (uint)Math.Max(8192, stdinBytes.Length + 256);
                if (!CreatePipe(out stdinRead, out stdinWrite, ref sa, pipeBufSize))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }
                SetHandleInformation(stdinWrite, HANDLE_FLAG_INHERIT, 0);
            }
        }
        catch
        {
            stdinRead?.Dispose();
            stdinWrite?.Dispose();
            readPipe.Dispose();
            writePipe.Dispose();
            throw;
        }

        using (readPipe)
        using (stdinWrite)
        {
            SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0);

            var si = new STARTUPINFOW
            {
                cb = Marshal.SizeOf<STARTUPINFOEXW>(),
                dwFlags = STARTF_USESTDHANDLES,
                hStdInput = stdinRead is not null ? stdinRead.DangerousGetHandle() : IntPtr.Zero,
                hStdOutput = writePipe.DangerousGetHandle(),
                hStdError = IntPtr.Zero
            };

            IntPtr[] inheritHandles = stdinRead is not null
                ? [stdinRead.DangerousGetHandle(), writePipe.DangerousGetHandle()]
                : [writePipe.DangerousGetHandle()];

            var cmdLine = new StringBuilder($"\"{exePath}\"");
            if (!string.IsNullOrWhiteSpace(arguments))
            {
                cmdLine.Append(' ').Append(arguments);
            }

            IntPtr handleArrayPtr = IntPtr.Zero;
            IntPtr attrListPtr = IntPtr.Zero;
            bool attrListInitialized = false;
            PROCESS_INFORMATION pi;
            try
            {
                (attrListPtr, handleArrayPtr, attrListInitialized) = JobObjectTracker.CreateInheritHandleList(inheritHandles);
                var siEx = new STARTUPINFOEXW
                {
                    StartupInfo = si,
                    lpAttributeList = attrListPtr
                };

                uint baseFlags = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | EXTENDED_STARTUPINFO_PRESENT;
                bool ok = CreateProcessW(
                    exePath,
                    cmdLine,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    bInheritHandles: true,
                    baseFlags | CREATE_BREAKAWAY_FROM_JOB,
                    IntPtr.Zero,
                    string.IsNullOrWhiteSpace(workingDirectory) ? null : workingDirectory,
                    ref siEx,
                    out pi);

                if (!ok && Marshal.GetLastWin32Error() == ERROR_ACCESS_DENIED)
                {
                    cmdLine.Clear().Append($"\"{exePath}\"");
                    if (!string.IsNullOrWhiteSpace(arguments))
                    {
                        cmdLine.Append(' ').Append(arguments);
                    }
                    ok = CreateProcessW(
                        exePath,
                        cmdLine,
                        IntPtr.Zero,
                        IntPtr.Zero,
                        bInheritHandles: true,
                        baseFlags,
                        IntPtr.Zero,
                        string.IsNullOrWhiteSpace(workingDirectory) ? null : workingDirectory,
                        ref siEx,
                        out pi);
                }

                if (!ok)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }
            }
            finally
            {
                if (attrListInitialized) JobObjectTracker.DeleteProcThreadAttributeList(attrListPtr);
                if (attrListPtr != IntPtr.Zero) Marshal.FreeHGlobal(attrListPtr);
                if (handleArrayPtr != IntPtr.Zero) Marshal.FreeHGlobal(handleArrayPtr);
                writePipe.Dispose();
                stdinRead?.Dispose();
            }

            uint pid = pi.dwProcessId;
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);

            using var cts = new CancellationTokenSource(timeout);

            if (stdinWrite is not null && stdinBytes is not null)
            {
                using CancellationTokenRegistration cancelInReg = cts.Token.Register(
                    static h => { try { JobObjectTracker.CancelIoEx((SafeFileHandle)h!, IntPtr.Zero); } catch { } },
                    stdinWrite);
                using (var inStream = new FileStream(stdinWrite, FileAccess.Write, 4096, isAsync: false))
                {
                    await inStream.WriteAsync(stdinBytes, cts.Token);
                    await inStream.FlushAsync(cts.Token);
                }
                stdinWrite.Dispose();
            }

            using CancellationTokenRegistration cancelOutReg = cts.Token.Register(
                static h => { try { JobObjectTracker.CancelIoEx((SafeFileHandle)h!, IntPtr.Zero); } catch { } },
                readPipe);
            using var stream = new FileStream(readPipe, FileAccess.Read, 4096, isAsync: false);
            using var reader = new StreamReader(stream, Encoding.UTF8);
            string? line = await reader.ReadLineAsync(cts.Token);
            return (pid, line ?? string.Empty);
        }
    }
}
