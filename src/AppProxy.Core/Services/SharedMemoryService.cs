using System.IO.MemoryMappedFiles;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;

namespace AppProxy.Core.Services;

public sealed record NatLookupResult(
    uint SessionId,
    uint Pid,
    byte IpFamily,
    NativeTargetAddrType TargetType,
    string TargetHost,
    ushort TargetPort,
    string? FakeIpString,
    IPAddress? TargetIp);

public sealed class SharedMemoryService : IDisposable
{
    public const uint SharedMagic = SharedLayoutConstants.SharedMagic;
    public const uint SharedVersion = SharedLayoutConstants.SharedVersion;
    public const ulong SharedLayoutHash = SharedLayoutConstants.SharedLayoutHash;
    public const int MaxSessions = SharedLayoutConstants.MaxSessions;
    public const int MaxFakeIps = SharedLayoutConstants.MaxFakeIps;
    public const int MaxNatSlots = SharedLayoutConstants.MaxNatSlots;
    public const uint FakeIpBase = SharedLayoutConstants.FakeIpBase;
    public const int TotalSharedBytes = SharedLayoutConstants.TotalSharedBytes;

    private readonly uint _bridgeId;
    private readonly MemoryMappedFile _mmf;
    private readonly MemoryMappedViewAccessor _view;
    private readonly Mutex _mutex;
    private bool _disposed;

    public uint BridgeId => _bridgeId;

    public SharedMemoryService(uint? bridgeIdOverride = null)
    {
        _bridgeId = bridgeIdOverride ?? (uint)Environment.ProcessId;
        try
        {
            _mutex = new Mutex(false, $"{SharedLayoutConstants.MutexPrefix}{_bridgeId}");
            _mmf = MemoryMappedFile.CreateNew($"{SharedLayoutConstants.SharedMemoryPrefix}{_bridgeId}", TotalSharedBytes);
            _view = _mmf.CreateViewAccessor(0, TotalSharedBytes, MemoryMappedFileAccess.ReadWrite);

            InitializeHeader();
        }
        catch
        {
            try { _view?.Dispose(); } catch { }
            try { _mmf?.Dispose(); } catch { }
            try { _mutex?.Dispose(); } catch { }
            throw;
        }
    }

    private void InitializeHeader()
    {
        WithMutex(() =>
        {
            var header = new NativeSharedHeader
            {
                Magic = SharedMagic,
                Version = SharedVersion,
                LayoutHash = SharedLayoutHash,
                TotalSharedBytes = TotalSharedBytes,
                BridgePid = _bridgeId,
                BridgePortV4 = 0,
                BridgePortV6 = 0,
                BridgeUdpPortV4 = 0,
                BridgeUdpPortV6 = 0,
                NextFakeIpOffset = 0,
                NextNatSlot = 0
            };
            WriteStruct(0, ref header);
        }, throwOnTimeout: true);
    }

    public NativeSharedHeader ReadHeaderForTest()
    {
        NativeSharedHeader header = default;
        WithMutex(() => header = ReadStruct<NativeSharedHeader>(0));
        return header;
    }

    public void CorruptLayoutHashForTest(ulong bogusHash)
    {
        WithMutex(() =>
        {
            NativeSharedHeader header = ReadStruct<NativeSharedHeader>(0);
            header.LayoutHash = bogusHash;
            WriteStruct(0, ref header);
        });
    }

    public void SetBridgePorts(ushort portV4, ushort portV6)
    {
        WithMutex(() =>
        {
            NativeSharedHeader header = ReadStruct<NativeSharedHeader>(0);
            header.BridgePortV4 = portV4;
            header.BridgePortV6 = portV6;
            WriteStruct(0, ref header);
        }, throwOnTimeout: true);
    }

    public void SetBridgeUdpPorts(ushort udpPortV4, ushort udpPortV6)
    {
        WithMutex(() =>
        {
            NativeSharedHeader header = ReadStruct<NativeSharedHeader>(0);
            header.BridgeUdpPortV4 = udpPortV4;
            header.BridgeUdpPortV6 = udpPortV6;
            WriteStruct(0, ref header);
        }, throwOnTimeout: true);
    }

    public void RegisterSession(uint sessionId, NativeSessionFlags flags)
    {
        WithMutex(() =>
        {
            int freeSlot = -1;
            for (int i = 0; i < MaxSessions; i++)
            {
                long off = SessionOffset(i);
                NativeSessionEntry entry = ReadStruct<NativeSessionEntry>(off);
                if (entry.Active != 0 && entry.SessionId == sessionId)
                {
                    entry.Flags = (uint)flags;
                    WriteStruct(off, ref entry);
                    return;
                }
                if (entry.Active == 0 && freeSlot == -1)
                {
                    freeSlot = i;
                }
            }

            int slot = freeSlot >= 0 ? freeSlot : (int)(sessionId % MaxSessions);
            var target = new NativeSessionEntry
            {
                SessionId = sessionId,
                Flags = (uint)flags,
                Active = 1
            };
            WriteStruct(SessionOffset(slot), ref target);
        }, throwOnTimeout: true);
    }

    public void UnregisterSession(uint sessionId)
    {
        WithMutex(() =>
        {
            for (int i = 0; i < MaxSessions; i++)
            {
                long off = SessionOffset(i);
                NativeSessionEntry entry = ReadStruct<NativeSessionEntry>(off);
                if (entry.Active != 0 && entry.SessionId == sessionId)
                {
                    entry.Active = 0;
                    WriteStruct(off, ref entry);
                    return;
                }
            }
        });
    }

    public uint WriteFakeIpForTest(string domain)
    {
        uint assigned = 0;
        byte[] domainBytes = Encoding.UTF8.GetBytes(domain.TrimEnd('.').ToLowerInvariant());
        WithMutex(() =>
        {
            NativeSharedHeader header = ReadStruct<NativeSharedHeader>(0);
            uint offset = header.NextFakeIpOffset % MaxFakeIps;
            header.NextFakeIpOffset = (offset + 1) % MaxFakeIps;
            WriteStruct(0, ref header);

            assigned = FakeIpBase + offset;
            WriteFakeIpSlotUnlocked(offset, assigned, domainBytes);
        });
        return assigned;
    }

    public void OverwriteFakeIpSlotForTest(uint fakeIpHostOrder, string newDomain)
    {
        if (fakeIpHostOrder < FakeIpBase) throw new ArgumentOutOfRangeException(nameof(fakeIpHostOrder));
        uint slot = fakeIpHostOrder - FakeIpBase;
        if (slot >= MaxFakeIps) throw new ArgumentOutOfRangeException(nameof(fakeIpHostOrder));

        byte[] domainBytes = Encoding.UTF8.GetBytes(newDomain.TrimEnd('.').ToLowerInvariant());
        WithMutex(() => WriteFakeIpSlotUnlocked(slot, fakeIpHostOrder, domainBytes));
    }

    public string? LookupFakeDomainForTest(uint fakeIpHostOrder)
    {
        string? domain = null;
        WithMutex(() => domain = LookupFakeDomainUnlocked(fakeIpHostOrder));
        return domain;
    }

    public void WriteNatEntryForTest(
        ushort localPort,
        byte ipFamily,
        NativeTargetAddrType targetType,
        uint sessionId,
        uint pid,
        byte[] addrBytes,
        ushort targetPort,
        NativeNatProtocol protocol = NativeNatProtocol.Tcp)
    {
        WithMutex(() =>
        {
            NativeSharedHeader header = ReadStruct<NativeSharedHeader>(0);
            uint slot = header.NextNatSlot % MaxNatSlots;
            header.NextNatSlot = (slot + 1) % MaxNatSlots;
            WriteStruct(0, ref header);

            var entry = BuildNatEntry(localPort, ipFamily, targetType, sessionId, pid, addrBytes, targetPort, protocol);
            WriteStruct(NatOffset(slot), ref entry);
        });
    }

    public NatLookupResult? LookupNatAndResolveTarget(
        ushort localPort, byte ipFamily, NativeNatProtocol protocol = NativeNatProtocol.Tcp)
    {
        NatLookupResult? result = null;
        ulong nowMs = (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

        WithMutex(() =>
        {
            NativeSharedHeader header = ReadStruct<NativeSharedHeader>(0);
            uint head = header.NextNatSlot % MaxNatSlots;
            for (int i = 1; i <= MaxNatSlots; i++)
            {
                int idx = (int)((head + MaxNatSlots - (uint)i) % MaxNatSlots);
                NativeNatEntry entry = ReadStruct<NativeNatEntry>(NatOffset(idx));

                if (entry.LocalPortHostOrder == 0) break;
                if (entry.LocalPortHostOrder != localPort || entry.IpFamily != ipFamily) continue;
                bool protocolMatches = entry.Protocol == (byte)protocol ||
                                       (protocol == NativeNatProtocol.Tcp && entry.Protocol == 0);
                if (!protocolMatches) continue;
                if (nowMs > entry.TimestampMs && (nowMs - entry.TimestampMs) > 60_000) continue;

                Span<byte> addrBytes = stackalloc byte[SharedLayoutConstants.NatTargetAddrBytes];
                CopyNatTargetAddr(entry, addrBytes);
                result = ResolveTarget(
                    entry.SessionId,
                    entry.Pid,
                    ipFamily,
                    (NativeTargetAddrType)entry.TargetType,
                    addrBytes,
                    entry.TargetPortHostOrder);
                return;
            }
        });

        return result;
    }

    private NatLookupResult ResolveTarget(
        uint sessionId,
        uint pid,
        byte ipFamily,
        NativeTargetAddrType targetType,
        ReadOnlySpan<byte> addrBytes,
        ushort targetPort)
    {
        if (targetType == NativeTargetAddrType.FakeIp)
        {
            uint fakeIpHostOrder;
            string fakeIpDisplay;
            if (ipFamily == 4)
            {
                fakeIpHostOrder = ((uint)addrBytes[0] << 24) |
                                  ((uint)addrBytes[1] << 16) |
                                  ((uint)addrBytes[2] << 8) |
                                  addrBytes[3];
                fakeIpDisplay = new IPAddress(addrBytes[..4]).ToString();
            }
            else
            {
                fakeIpHostOrder = ((uint)addrBytes[12] << 24) |
                                  ((uint)addrBytes[13] << 16) |
                                  ((uint)addrBytes[14] << 8) |
                                  addrBytes[15];
                fakeIpDisplay = new IPAddress(addrBytes).ToString();
            }

            string? domain = LookupFakeDomainUnlocked(fakeIpHostOrder);
            if (!string.IsNullOrEmpty(domain))
            {
                return new NatLookupResult(sessionId, pid, ipFamily, targetType, domain, targetPort, fakeIpDisplay, null);
            }
        }

        IPAddress ip = ipFamily == 4 ? new IPAddress(addrBytes[..4]) : new IPAddress(addrBytes);
        return new NatLookupResult(sessionId, pid, ipFamily, targetType, ip.ToString(), targetPort, null, ip);
    }

    private string? LookupFakeDomainUnlocked(uint fakeIpHostOrder)
    {
        if (fakeIpHostOrder < FakeIpBase) return null;
        uint slot = fakeIpHostOrder - FakeIpBase;
        if (slot >= MaxFakeIps) return null;

        NativeFakeIpEntry entry = ReadStruct<NativeFakeIpEntry>(FakeIpOffset(slot));
        if (entry.FakeIpHostOrder != fakeIpHostOrder) return null;

        return ExtractFakeIpDomain(entry);
    }

    private unsafe void WriteFakeIpSlotUnlocked(uint slot, uint fakeIpHostOrder, byte[] domainBytes)
    {
        var entry = new NativeFakeIpEntry
        {
            FakeIpHostOrder = fakeIpHostOrder,
            LastUsedTick = (uint)Environment.TickCount
        };
        int copyLen = Math.Min(domainBytes.Length, SharedLayoutConstants.FakeIpDomainMaxBytes - 1);
        for (int i = 0; i < copyLen; i++)
        {
            entry.Domain[i] = domainBytes[i];
        }
        WriteStruct(FakeIpOffset(slot), ref entry);
    }

    private static unsafe NativeNatEntry BuildNatEntry(
        ushort localPort,
        byte ipFamily,
        NativeTargetAddrType targetType,
        uint sessionId,
        uint pid,
        byte[] addrBytes,
        ushort targetPort,
        NativeNatProtocol protocol)
    {
        var entry = new NativeNatEntry
        {
            LocalPortHostOrder = localPort,
            IpFamily = ipFamily,
            TargetType = (byte)targetType,
            SessionId = sessionId,
            Pid = pid,
            TargetPortHostOrder = targetPort,
            Protocol = (byte)protocol,
            Reserved = 0,
            TimestampMs = (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()
        };
        int copyLen = Math.Min(addrBytes.Length, SharedLayoutConstants.NatTargetAddrBytes);
        for (int i = 0; i < copyLen; i++)
        {
            entry.TargetAddr[i] = addrBytes[i];
        }
        return entry;
    }

    private static unsafe void CopyNatTargetAddr(in NativeNatEntry entry, Span<byte> destination)
    {
        fixed (byte* src = entry.TargetAddr)
        {
            new ReadOnlySpan<byte>(src, SharedLayoutConstants.NatTargetAddrBytes).CopyTo(destination);
        }
    }

    private static unsafe string? ExtractFakeIpDomain(in NativeFakeIpEntry entry)
    {
        fixed (byte* src = entry.Domain)
        {
            var span = new ReadOnlySpan<byte>(src, SharedLayoutConstants.FakeIpDomainMaxBytes);
            int len = span.IndexOf((byte)0);
            if (len < 0) len = SharedLayoutConstants.FakeIpDomainMaxBytes;
            return len == 0 ? null : Encoding.UTF8.GetString(span[..len]);
        }
    }

    private static long SessionOffset(int index) =>
        SharedLayoutConstants.SessionsOffset + ((long)index * SharedLayoutConstants.SessionEntrySize);

    private static long FakeIpOffset(uint slot) =>
        SharedLayoutConstants.FakeIpsOffset + ((long)slot * SharedLayoutConstants.FakeIpEntrySize);

    private static long NatOffset(long slot) =>
        SharedLayoutConstants.NatTableOffset + (slot * SharedLayoutConstants.NatEntrySize);

    private T ReadStruct<T>(long offset) where T : struct
    {
        _view.Read(offset, out T value);
        return value;
    }

    private void WriteStruct<T>(long offset, ref T value) where T : struct
    {
        _view.Write(offset, ref value);
    }

    private void WithMutex(Action action, bool throwOnTimeout = false)
    {
        bool acquired = false;
        try
        {
            acquired = _mutex.WaitOne(500);
        }
        catch (AbandonedMutexException)
        {
            acquired = true;
        }

        if (!acquired)
        {
            if (throwOnTimeout)
            {
                throw new TimeoutException($"Timed out acquiring shared memory mutex for bridge {_bridgeId}.");
            }
            return;
        }
        try
        {
            action();
        }
        finally
        {
            _mutex.ReleaseMutex();
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _view.Dispose();
        _mmf.Dispose();
        _mutex.Dispose();
    }
}
