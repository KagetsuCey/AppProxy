using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using AppProxy.Core.Interop;
using AppProxy.Core.Models;
using AppProxy.Core.Services;

namespace AppProxy.Bridge;

internal sealed class NativeLogPipeReceiver
{
    internal const int MaxLogLineBytes = 16 * 1024;
    private const int MaxConcurrentClients = 32;
    private static readonly TimeSpan ClientLivenessPollInterval = TimeSpan.FromSeconds(60);

    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint STILL_ACTIVE = 259;
    private const int ERROR_ACCESS_DENIED = 5;

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle Pipe, out uint ClientProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(
        IntPtr hProcess,
        out long lpCreationTime,
        out long lpExitTime,
        out long lpKernelTime,
        out long lpUserTime);

    private static bool TryGetProcessCreationTime(uint pid, out long creationFileTime)
    {
        creationFileTime = 0;
        if (pid == 0) return false;
        IntPtr handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle == IntPtr.Zero) return false;
        try
        {
            return GetProcessTimes(handle, out creationFileTime, out _, out _, out _);
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    private static bool IsProcessAlive(uint pid)
    {
        if (pid == 0) return false;
        IntPtr handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle == IntPtr.Zero)
        {
            return Marshal.GetLastWin32Error() == ERROR_ACCESS_DENIED;
        }
        try
        {
            return GetExitCodeProcess(handle, out uint exitCode) && exitCode == STILL_ACTIVE;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    private sealed class PipeLogPayload
    {
        [JsonPropertyName("ts")]
        public long Ts { get; set; }

        [JsonPropertyName("sessionId")]
        public uint SessionId { get; set; }

        [JsonPropertyName("pid")]
        public uint Pid { get; set; }

        [JsonPropertyName("parentPid")]
        public uint ParentPid { get; set; }

        [JsonPropertyName("arch")]
        public string? Arch { get; set; }

        [JsonPropertyName("process")]
        public string? Process { get; set; }

        [JsonPropertyName("event")]
        public string? Event { get; set; }

        [JsonPropertyName("message")]
        public string? Message { get; set; }
    }

    private readonly uint _bridgePid;
    private readonly Action<uint> _trackChildPid;
    private readonly Action<ProcessEventRecord> _onEventReceived;
    private readonly SemaphoreSlim _clientSlots = new(MaxConcurrentClients, MaxConcurrentClients);

    public NativeLogPipeReceiver(
        uint bridgePid,
        Action<uint> trackChildPid,
        Action<ProcessEventRecord> onEventReceived)
    {
        _bridgePid = bridgePid;
        _trackChildPid = trackChildPid;
        _onEventReceived = onEventReceived;
    }

    public void Start(CancellationToken ct)
    {
        string pipeName = $"{SharedLayoutConstants.NativeLogPipePrefix}{_bridgePid}";
        _ = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                bool slotAcquired = false;
                NamedPipeServerStream? server = null;
                try
                {
                    await _clientSlots.WaitAsync(ct);
                    slotAcquired = true;

                    // Intentionally keep default pipe security here (no restrictive user-only ACL) so
                    // low-integrity / AppContainer Chromium/Edge/Electron sandbox child processes can report logs.
                    server = new NamedPipeServerStream(
                        pipeName,
                        PipeDirection.In,
                        NamedPipeServerStream.MaxAllowedServerInstances,
                        PipeTransmissionMode.Byte,
                        PipeOptions.Asynchronous);

                    await server.WaitForConnectionAsync(ct);
                    var connectedPipe = server;
                    server = null;
                    slotAcquired = false;
                    _ = Task.Run(() => ReadNativeLogClientAsync(connectedPipe, ct), CancellationToken.None);
                }
                catch (OperationCanceledException)
                {
                    server?.Dispose();
                    if (slotAcquired) _clientSlots.Release();
                    break;
                }
                catch
                {
                    server?.Dispose();
                    if (slotAcquired) _clientSlots.Release();
                    try
                    {
                        await Task.Delay(100, ct);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                }
            }
        });
    }

    private async Task ReadNativeLogClientAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        try
        {
            uint clientPid = 0;
            try
            {
                if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out clientPid))
                {
                    clientPid = 0;
                }
            }
            catch
            {
                clientPid = 0;
            }

            await using (pipe)
            {
                var lineBuffer = new MemoryStream(512);
                byte[] chunk = new byte[1024];
                int chunkOffset = 0;
                int chunkLen = 0;

                while (!ct.IsCancellationRequested && pipe.IsConnected)
                {
                    string? line;
                    try
                    {
                        using var pollCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        pollCts.CancelAfter(ClientLivenessPollInterval);
                        (line, chunkOffset, chunkLen) = await ReadBoundedLineAsync(
                            pipe, lineBuffer, chunk, chunkOffset, chunkLen, MaxLogLineBytes, pollCts.Token);
                    }
                    catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                    {
                        // Keep silent, healthy processes connected; drop stalled partial lines or dead clients.
                        if (lineBuffer.Length > 0 || clientPid == 0 || !IsProcessAlive(clientPid))
                        {
                            break;
                        }
                        continue;
                    }
                    catch
                    {
                        break;
                    }

                    if (line is null) break;
                    if (string.IsNullOrWhiteSpace(line)) continue;

                    try
                    {
                        var payload = JsonSerializer.Deserialize<PipeLogPayload>(line);
                        if (payload is not null)
                        {
                            TryTrackChildPidFromMessage(payload.Event, payload.Message, clientPid);

                            var record = new ProcessEventRecord
                            {
                                Timestamp = payload.Ts > 0
                                    ? DateTimeOffset.FromUnixTimeMilliseconds(payload.Ts).LocalDateTime
                                    : DateTime.Now,
                                BridgePid = _bridgePid,
                                SessionId = payload.SessionId,
                                Pid = payload.Pid,
                                ParentPid = payload.ParentPid,
                                Arch = payload.Arch ?? string.Empty,
                                ProcessName = payload.Process ?? string.Empty,
                                EventType = payload.Event ?? "Log",
                                Message = payload.Message ?? string.Empty
                            };
                            _onEventReceived(record);
                        }
                    }
                    catch
                    {
                    }
                }
            }
        }
        finally
        {
            _clientSlots.Release();
        }
    }

    internal static async Task<(string? Line, int Offset, int Length)> ReadBoundedLineAsync(
        Stream stream,
        MemoryStream lineBuffer,
        byte[] chunk,
        int chunkOffset,
        int chunkLen,
        int maxLineBytes,
        CancellationToken ct)
    {
        lineBuffer.SetLength(0);
        while (true)
        {
            if (chunkOffset >= chunkLen)
            {
                chunkOffset = 0;
                chunkLen = await stream.ReadAsync(chunk, ct);
                if (chunkLen <= 0)
                {
                    if (lineBuffer.Length == 0)
                    {
                        return (null, 0, 0);
                    }
                    return (Encoding.UTF8.GetString(lineBuffer.GetBuffer(), 0, (int)lineBuffer.Length).TrimEnd('\r'), 0, 0);
                }
            }

            int newlineIdx = Array.IndexOf(chunk, (byte)'\n', chunkOffset, chunkLen - chunkOffset);
            if (newlineIdx >= 0)
            {
                int segmentLen = newlineIdx - chunkOffset;
                if (lineBuffer.Length + segmentLen > maxLineBytes)
                {
                    throw new InvalidDataException($"Native log line exceeded {maxLineBytes} bytes.");
                }
                if (segmentLen > 0)
                {
                    lineBuffer.Write(chunk, chunkOffset, segmentLen);
                }
                string result = Encoding.UTF8.GetString(lineBuffer.GetBuffer(), 0, (int)lineBuffer.Length).TrimEnd('\r');
                return (result, newlineIdx + 1, chunkLen);
            }

            int remaining = chunkLen - chunkOffset;
            if (lineBuffer.Length + remaining > maxLineBytes)
            {
                throw new InvalidDataException($"Native log line exceeded {maxLineBytes} bytes.");
            }
            lineBuffer.Write(chunk, chunkOffset, remaining);
            chunkOffset = chunkLen;
        }
    }

    private void TryTrackChildPidFromMessage(string? eventType, string? message, uint pipeClientPid)
    {
        if (!string.Equals(eventType, "ChildSpawned", StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrWhiteSpace(message))
        {
            return;
        }

        const string prefix = "Child PID ";
        if (message.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            int start = prefix.Length;
            int end = start;
            while (end < message.Length && char.IsDigit(message[end]))
            {
                end++;
            }
            if (end > start && uint.TryParse(message.AsSpan(start, end - start), out uint childPid) && childPid > 4)
            {
                // Fail closed: only track claimed child PIDs verified to descend from the connecting pipe client.
                if (pipeClientPid == 0 ||
                    !ProcessInspectionHelper.TryGetParentPid(childPid, out uint actualParentPid) ||
                    actualParentPid != pipeClientPid)
                {
                    return;
                }
                if (TryGetProcessCreationTime(pipeClientPid, out long parentCreated) &&
                    TryGetProcessCreationTime(childPid, out long childCreated) &&
                    childCreated < parentCreated)
                {
                    return;
                }
                _trackChildPid(childPid);
            }
        }
    }
}
