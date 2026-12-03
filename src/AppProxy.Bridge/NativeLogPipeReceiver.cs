using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using AppProxy.Core.Models;
using AppProxy.Core.Services;

namespace AppProxy.Bridge;

internal sealed class NativeLogPipeReceiver
{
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
                NamedPipeServerStream? server = null;
                try
                {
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
                    _ = Task.Run(() => ReadNativeLogClientAsync(connectedPipe, ct), ct);
                }
                catch (OperationCanceledException)
                {
                    server?.Dispose();
                    break;
                }
                catch
                {
                    server?.Dispose();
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
        await using (pipe)
        using (var reader = new StreamReader(pipe, Encoding.UTF8))
        {
            while (!ct.IsCancellationRequested && pipe.IsConnected)
            {
                string? line;
                try
                {
                    line = await reader.ReadLineAsync(ct);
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
                        TryTrackChildPidFromMessage(payload.Event, payload.Message);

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

    private void TryTrackChildPidFromMessage(string? eventType, string? message)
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
            if (end > start && uint.TryParse(message.AsSpan(start, end - start), out uint childPid) && childPid != 0)
            {
                _trackChildPid(childPid);
            }
        }
    }
}
