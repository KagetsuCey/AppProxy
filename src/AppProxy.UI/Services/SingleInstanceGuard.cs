using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace AppProxy.UI.Services;

public sealed class SingleInstanceGuard : IDisposable
{
    private const int MaxActivationLineBytes = 256;
    private static readonly HashSet<string> ActiveProcessKeys = new(StringComparer.Ordinal);
    private readonly string _pipeName;
    private readonly string? _instanceKey;
    private readonly TimeSpan _activationReadTimeout;
    private readonly Mutex _mutex;
    private readonly bool _ownsMutex;
    private readonly CancellationTokenSource _cts = new();
    private int _disposed;

    public bool IsPrimaryInstance => _ownsMutex;
    public event Action? ActivationRequested;

    public SingleInstanceGuard(
        string instanceKey = "AppProxy_UI_SingleInstance_v1",
        TimeSpan? activationReadTimeout = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(instanceKey);
        _pipeName = $"{instanceKey}_Activate";
        _activationReadTimeout = activationReadTimeout is { } t && t > TimeSpan.Zero
            ? t
            : TimeSpan.FromSeconds(1);
        string mutexName = $@"Local\{instanceKey}";

        bool createdNew;
        var mutex = new Mutex(initiallyOwned: false, mutexName, out createdNew);
        bool acquired = false;
        try
        {
            acquired = mutex.WaitOne(0);
        }
        catch (AbandonedMutexException)
        {
            acquired = true;
        }
        catch
        {
            acquired = false;
        }

        _mutex = mutex;
        _ownsMutex = createdNew && acquired || (!createdNew && acquired);
        if (!createdNew)
        {
            // Another instance holds the mutex unless it was abandoned.
            _ownsMutex = acquired;
        }

        // Note: On Windows, a single thread re-entering the same Mutex succeeds immediately.
        // We check a companion EventWaitHandle/named pipe ownership or process-level creation flag:
        // createdNew is false when any instance (including the current process) already created the Mutex.
        if (!createdNew && acquired)
        {
            // Check whether our own process already holds this instance key.
            lock (ActiveProcessKeys)
            {
                if (ActiveProcessKeys.Contains(instanceKey))
                {
                    // Same-process duplicate guard check must report secondary!
                    try { _mutex.ReleaseMutex(); } catch { }
                    _ownsMutex = false;
                }
                else
                {
                    ActiveProcessKeys.Add(instanceKey);
                }
            }
        }
        else if (createdNew && acquired)
        {
            lock (ActiveProcessKeys)
            {
                ActiveProcessKeys.Add(instanceKey);
            }
        }

        if (_ownsMutex)
        {
            _instanceKey = instanceKey;
            StartActivationListener(_cts.Token);
        }
    }

    public bool SignalPrimaryInstance(int timeoutMs = 1500)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return false;
        }

        try
        {
            using var client = new NamedPipeClientStream(
                ".",
                _pipeName,
                PipeDirection.Out,
                PipeOptions.CurrentUserOnly);
            client.Connect(timeoutMs);
            byte[] payload = Encoding.UTF8.GetBytes("ACTIVATE\n");
            client.Write(payload, 0, payload.Length);
            client.Flush();
            return true;
        }
        catch
        {
            return false;
        }
    }

    private void StartActivationListener(CancellationToken ct)
    {
        _ = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested && Volatile.Read(ref _disposed) == 0)
            {
                NamedPipeServerStream? server = null;
                try
                {
                    server = CreateActivationPipeServer(_pipeName);
                    await server.WaitForConnectionAsync(ct);

                    using (server)
                    {
                        using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        readCts.CancelAfter(_activationReadTimeout);
                        string? line = await ReadBoundedLineAsync(server, MaxActivationLineBytes, readCts.Token);
                        if (string.Equals(line?.Trim(), "ACTIVATE", StringComparison.OrdinalIgnoreCase))
                        {
                            ActivationRequested?.Invoke();
                        }
                    }
                    server = null;
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    server?.Dispose();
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

    private static NamedPipeServerStream CreateActivationPipeServer(string pipeName)
    {
        try
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            SecurityIdentifier? currentUser = identity.User;
            if (currentUser is not null)
            {
                var security = new PipeSecurity();
                security.AddAccessRule(new PipeAccessRule(
                    currentUser,
                    PipeAccessRights.FullControl,
                    AccessControlType.Allow));

                return NamedPipeServerStreamAcl.Create(
                    pipeName,
                    PipeDirection.In,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    inBufferSize: 0,
                    outBufferSize: 0,
                    security);
            }
        }
        catch
        {
            // Fall back to CurrentUserOnly if SID resolution fails.
        }

        return new NamedPipeServerStream(
            pipeName,
            PipeDirection.In,
            NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
    }

    private static async Task<string?> ReadBoundedLineAsync(Stream stream, int maxBytes, CancellationToken ct)
    {
        byte[] buffer = new byte[maxBytes];
        int total = 0;
        while (total < maxBytes)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(total, maxBytes - total), ct);
            if (n <= 0)
            {
                break;
            }

            int nl = Array.IndexOf(buffer, (byte)'\n', total, n);
            if (nl >= 0)
            {
                return Encoding.UTF8.GetString(buffer, 0, nl).TrimEnd('\r');
            }

            total += n;
        }

        return total == 0 ? null : Encoding.UTF8.GetString(buffer, 0, total).TrimEnd('\r');
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try { _cts.Cancel(); } catch { }
        try { _cts.Dispose(); } catch { }

        if (_ownsMutex)
        {
            if (_instanceKey is not null)
            {
                lock (ActiveProcessKeys)
                {
                    ActiveProcessKeys.Remove(_instanceKey);
                }
            }
            try { _mutex.ReleaseMutex(); } catch { }
        }
        try { _mutex.Dispose(); } catch { }
    }
}
