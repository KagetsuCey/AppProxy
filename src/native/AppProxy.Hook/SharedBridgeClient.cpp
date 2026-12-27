#include "SharedBridgeClient.h"
#include "LogProtocol.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstring>
#include <deque>
#include <mutex>
#include <unordered_map>

namespace AppProxy::Hook {

namespace {

inline uint8_t AtomicLoadU8(const uint8_t& field) {
    return std::atomic_ref<const uint8_t>(field).load(std::memory_order_acquire);
}

inline uint16_t AtomicLoadU16(const uint16_t& field) {
    return std::atomic_ref<const uint16_t>(field).load(std::memory_order_acquire);
}

inline uint32_t AtomicLoadU32(const uint32_t& field) {
    return std::atomic_ref<const uint32_t>(field).load(std::memory_order_acquire);
}

std::mutex g_shmMutex;
HANDLE g_hMapFile = nullptr;
HANDLE g_hNamedMutex = nullptr;
IPC::SharedState* g_shared = nullptr;
std::atomic<IPC::SharedState*> g_sharedAtomic{nullptr};
std::atomic<int> g_cachedSessionSlot{-1};
bool g_abiMismatchLogged = false;

std::mutex g_fakeCacheMutex;
std::unordered_map<std::string, uint32_t> g_fakeIpCache;

std::mutex g_logQueueMutex;
std::deque<std::string> g_logQueue;
HANDLE g_logEvent = nullptr;
HANDLE g_logThread = nullptr;
std::once_flag g_logWorkerOnce;

std::string NormalizeDomain(const char* domain) {
    if (!domain) return {};
    std::string out(domain);
    while (!out.empty() && out.back() == '.') {
        out.pop_back();
    }
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

void RequeueUnsentBatch(std::deque<std::string>& batch, size_t startIndex) {
    if (startIndex >= batch.size()) return;
    constexpr size_t kMaxQueuedLogs = 1024;
    std::lock_guard<std::mutex> lock(g_logQueueMutex);
    for (size_t i = batch.size(); i > startIndex; --i) {
        g_logQueue.push_front(std::move(batch[i - 1]));
    }
    while (g_logQueue.size() > kMaxQueuedLogs) {
        g_logQueue.pop_front();
    }
}

DWORD WINAPI LogWorkerProc(LPVOID) {
    wchar_t pipeName[128]{};
    swprintf_s(pipeName, L"\\\\.\\pipe\\%s%u", IPC::kNativeLogPipePrefixW, g_config.bridgePid);

    HANDLE hPipe = INVALID_HANDLE_VALUE;
    while (!g_shuttingDown.load(std::memory_order_acquire)) {
        std::deque<std::string> batch;
        {
            std::lock_guard<std::mutex> lock(g_logQueueMutex);
            if (!g_logQueue.empty()) {
                batch.swap(g_logQueue);
            }
        }

        if (batch.empty()) {
            if (g_logEvent) {
                WaitForSingleObject(g_logEvent, 250);
            } else {
                Sleep(50);
            }
            continue;
        }

        if (g_config.bridgePid == 0) {
            continue;
        }

        if (hPipe == INVALID_HANDLE_VALUE) {
            const DWORD pipeFlags = FILE_ATTRIBUTE_NORMAL | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS;
            hPipe = CreateFileW(
                pipeName,
                GENERIC_WRITE,
                0,
                nullptr,
                OPEN_EXISTING,
                pipeFlags,
                nullptr);
            if (hPipe == INVALID_HANDLE_VALUE) {
                if (GetLastError() == ERROR_PIPE_BUSY) {
                    WaitNamedPipeW(pipeName, 100);
                    hPipe = CreateFileW(
                        pipeName,
                        GENERIC_WRITE,
                        0,
                        nullptr,
                        OPEN_EXISTING,
                        pipeFlags,
                        nullptr);
                }
            }
            if (hPipe != INVALID_HANDLE_VALUE) {
                ULONG serverPid = 0;
                if (!GetNamedPipeServerProcessId(hPipe, &serverPid) || serverPid != g_config.bridgePid) {
                    CloseHandle(hPipe);
                    hPipe = INVALID_HANDLE_VALUE;
                }
            }
        }

        if (hPipe == INVALID_HANDLE_VALUE) {
            RequeueUnsentBatch(batch, 0);
            if (!g_shuttingDown.load(std::memory_order_acquire)) {
                if (g_logEvent) {
                    WaitForSingleObject(g_logEvent, 150);
                } else {
                    Sleep(150);
                }
            }
            continue;
        }

        for (size_t i = 0; i < batch.size(); ++i) {
            const auto& line = batch[i];
            DWORD written = 0;
            if (!WriteFile(hPipe, line.data(), static_cast<DWORD>(line.size()), &written, nullptr)) {
                CloseHandle(hPipe);
                hPipe = INVALID_HANDLE_VALUE;
                RequeueUnsentBatch(batch, i);
                break;
            }
        }
    }

    if (hPipe != INVALID_HANDLE_VALUE) {
        CloseHandle(hPipe);
    }
    return 0;
}

} // namespace

bool SharedBridgeClient::EnsureConnected() {
    if (g_config.bridgePid == 0) return false;
    if (g_sharedAtomic.load(std::memory_order_acquire) != nullptr) {
        return true;
    }
    std::string abiError;
    {
        std::lock_guard<std::mutex> lock(g_shmMutex);
        if (g_shared &&
            g_shared->magic == IPC::kSharedMagic &&
            g_shared->version == IPC::kSharedVersion &&
            g_shared->layoutHash == IPC::kSharedLayoutHash &&
            g_shared->totalSharedBytes == sizeof(IPC::SharedState)) {
            return true;
        }

        if (!g_hMapFile) {
            wchar_t mapName[128]{};
            swprintf_s(mapName, L"%s%u", IPC::kSharedMemoryPrefixW, g_config.bridgePid);
            g_hMapFile = OpenFileMappingW(FILE_MAP_READ | FILE_MAP_WRITE, FALSE, mapName);
            if (!g_hMapFile) {
                return false;
            }
        }

        if (!g_shared) {
            g_shared = static_cast<IPC::SharedState*>(
                MapViewOfFile(g_hMapFile, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, sizeof(IPC::SharedState)));
            if (!g_shared) {
                DWORD err = GetLastError();
                CloseHandle(g_hMapFile);
                g_hMapFile = nullptr;
                if (!g_abiMismatchLogged) {
                    g_abiMismatchLogged = true;
                    char buf[220]{};
                    std::snprintf(
                        buf,
                        sizeof(buf),
                        "Shared memory ABI mismatch or MapViewOfFile failed (expectedBytes=%zu, win32Error=%lu)",
                        sizeof(IPC::SharedState),
                        err);
                    abiError = buf;
                }
            }
        }

        if (g_shared) {
            if (g_shared->magic != IPC::kSharedMagic ||
                g_shared->version != IPC::kSharedVersion ||
                g_shared->layoutHash != IPC::kSharedLayoutHash ||
                g_shared->totalSharedBytes != sizeof(IPC::SharedState) ||
                g_shared->bridgePid != g_config.bridgePid) {
                if (!g_abiMismatchLogged) {
                    g_abiMismatchLogged = true;
                    char buf[320]{};
                    std::snprintf(
                        buf,
                        sizeof(buf),
                        "Shared memory ABI mismatch: expected(magic=0x%08X,ver=%u,hash=0x%016llX,bytes=%zu) actual(magic=0x%08X,ver=%u,hash=0x%016llX,bytes=%u)",
                        IPC::kSharedMagic,
                        IPC::kSharedVersion,
                        static_cast<unsigned long long>(IPC::kSharedLayoutHash),
                        sizeof(IPC::SharedState),
                        g_shared->magic,
                        g_shared->version,
                        static_cast<unsigned long long>(g_shared->layoutHash),
                        g_shared->totalSharedBytes);
                    abiError = buf;
                }
                UnmapViewOfFile(g_shared);
                g_shared = nullptr;
                CloseHandle(g_hMapFile);
                g_hMapFile = nullptr;
            } else {
                if (!g_hNamedMutex) {
                    wchar_t mutexName[128]{};
                    swprintf_s(mutexName, L"%s%u", IPC::kMutexPrefixW, g_config.bridgePid);
                    g_hNamedMutex = OpenMutexW(SYNCHRONIZE, FALSE, mutexName);
                }
                if (!g_hNamedMutex) {
                    UnmapViewOfFile(g_shared);
                    g_shared = nullptr;
                    g_sharedAtomic.store(nullptr, std::memory_order_release);
                    CloseHandle(g_hMapFile);
                    g_hMapFile = nullptr;
                    return false;
                }
                g_sharedAtomic.store(g_shared, std::memory_order_release);
                return true;
            }
        }
    }

    if (!abiError.empty()) {
        EmitLogEvent("Error", abiError);
    }
    return false;
}

bool SharedBridgeClient::GetBridgePorts(uint16_t& outPortV4, uint16_t& outPortV6) {
    if (!EnsureConnected()) return false;
    const IPC::SharedState* shared = g_sharedAtomic.load(std::memory_order_acquire);
    if (!shared) return false;
    outPortV4 = AtomicLoadU16(shared->bridgePortV4);
    outPortV6 = AtomicLoadU16(shared->bridgePortV6);
    return outPortV4 != 0 || outPortV6 != 0;
}

bool SharedBridgeClient::GetBridgeUdpPorts(uint16_t& outUdpPortV4, uint16_t& outUdpPortV6) {
    if (!EnsureConnected()) return false;
    const IPC::SharedState* shared = g_sharedAtomic.load(std::memory_order_acquire);
    if (!shared) return false;
    outUdpPortV4 = AtomicLoadU16(shared->bridgeUdpPortV4);
    outUdpPortV6 = AtomicLoadU16(shared->bridgeUdpPortV6);
    return outUdpPortV4 != 0 || outUdpPortV6 != 0;
}

uint32_t SharedBridgeClient::GetLiveFlagsNoConnect() {
    uint32_t flags = g_config.flags;
    const IPC::SharedState* shared = g_sharedAtomic.load(std::memory_order_acquire);
    if (!shared) return flags;

    int cachedSlot = g_cachedSessionSlot.load(std::memory_order_relaxed);
    if (cachedSlot >= 0 && static_cast<uint32_t>(cachedSlot) < IPC::kMaxSessions) {
        const auto& s = shared->sessions[cachedSlot];
        if (AtomicLoadU8(s.active) && AtomicLoadU32(s.sessionId) == g_config.sessionId) {
            uint32_t candidate = AtomicLoadU32(s.flags);
            if (AtomicLoadU8(s.active) && AtomicLoadU32(s.sessionId) == g_config.sessionId) {
                return candidate;
            }
        }
    }

    for (uint32_t i = 0; i < IPC::kMaxSessions; ++i) {
        const auto& s = shared->sessions[i];
        if (AtomicLoadU8(s.active) && AtomicLoadU32(s.sessionId) == g_config.sessionId) {
            uint32_t candidate = AtomicLoadU32(s.flags);
            if (AtomicLoadU8(s.active) && AtomicLoadU32(s.sessionId) == g_config.sessionId) {
                g_cachedSessionSlot.store(static_cast<int>(i), std::memory_order_relaxed);
                return candidate;
            }
        }
    }
    g_cachedSessionSlot.store(-1, std::memory_order_relaxed);
    return flags;
}

uint32_t SharedBridgeClient::GetEffectiveFlags() {
    uint32_t flags = g_config.flags;
    if (!EnsureConnected()) return flags;
    const IPC::SharedState* shared = g_sharedAtomic.load(std::memory_order_acquire);
    if (!shared) return flags;

    int cachedSlot = g_cachedSessionSlot.load(std::memory_order_relaxed);
    if (cachedSlot >= 0 && static_cast<uint32_t>(cachedSlot) < IPC::kMaxSessions) {
        const auto& s = shared->sessions[cachedSlot];
        if (AtomicLoadU8(s.active) && AtomicLoadU32(s.sessionId) == g_config.sessionId) {
            uint32_t candidate = AtomicLoadU32(s.flags);
            if (AtomicLoadU8(s.active) && AtomicLoadU32(s.sessionId) == g_config.sessionId) {
                return candidate;
            }
        }
    }

    for (uint32_t i = 0; i < IPC::kMaxSessions; ++i) {
        const auto& s = shared->sessions[i];
        if (AtomicLoadU8(s.active) && AtomicLoadU32(s.sessionId) == g_config.sessionId) {
            uint32_t candidate = AtomicLoadU32(s.flags);
            if (AtomicLoadU8(s.active) && AtomicLoadU32(s.sessionId) == g_config.sessionId) {
                g_cachedSessionSlot.store(static_cast<int>(i), std::memory_order_relaxed);
                return candidate;
            }
        }
    }
    g_cachedSessionSlot.store(-1, std::memory_order_relaxed);
    return flags;
}

uint32_t GetLiveFlagsNoConnect() {
    return SharedBridgeClient::GetLiveFlagsNoConnect();
}

uint32_t SharedBridgeClient::AllocateOrGetFakeIp(const char* domain) {
    std::string norm = NormalizeDomain(domain);
    if (norm.empty() || norm.size() >= sizeof(IPC::FakeIpEntry::domain)) {
        return 0;
    }

    uint32_t cachedIp = 0;
    {
        std::lock_guard<std::mutex> lock(g_fakeCacheMutex);
        auto it = g_fakeIpCache.find(norm);
        if (it != g_fakeIpCache.end()) {
            cachedIp = it->second;
        }
    }

    if (!EnsureConnected() || !g_hNamedMutex) return 0;

    DWORD waitRes = WaitForSingleObject(g_hNamedMutex, 500);
    if (waitRes != WAIT_OBJECT_0 && waitRes != WAIT_ABANDONED) {
        return 0;
    }

    uint32_t nowTick = GetTickCount();

    auto DomainMatchesBounded = [](const char (&slotDomain)[sizeof(IPC::FakeIpEntry::domain)], const std::string& target) -> bool {
        size_t slotLen = strnlen(slotDomain, sizeof(slotDomain));
        return slotLen == target.size() && _strnicmp(slotDomain, target.c_str(), slotLen) == 0;
    };

    // O(1) cross-process coherence check on local cache hit: verifies the shared slot
    // still belongs to this domain (guarding against ring-buffer wrap-around eviction).
    if (cachedIp >= IPC::kFakeIpBase) {
        uint32_t cachedSlot = cachedIp - IPC::kFakeIpBase;
        if (cachedSlot < IPC::kMaxFakeIps) {
            auto& cachedEntry = g_shared->fakeIps[cachedSlot];
            if (cachedEntry.fakeIpHostOrder == cachedIp &&
                DomainMatchesBounded(cachedEntry.domain, norm)) {
                cachedEntry.lastUsedTick = nowTick;
                ReleaseMutex(g_hNamedMutex);
                return cachedIp;
            }
        }
    }

    uint32_t resultIp = 0;
    bool newlyAllocated = false;
    std::string evictedDomain;

    // Look for existing mapping in shared memory
    const char firstChar = norm[0];
    for (uint32_t i = 0; i < IPC::kMaxFakeIps; ++i) {
        auto& entry = g_shared->fakeIps[i];
        if (entry.fakeIpHostOrder == 0) break;
        if (static_cast<char>(std::tolower(static_cast<unsigned char>(entry.domain[0]))) != firstChar) {
            continue;
        }
        if (DomainMatchesBounded(entry.domain, norm)) {
            entry.lastUsedTick = nowTick;
            resultIp = entry.fakeIpHostOrder;
            break;
        }
    }

    if (resultIp == 0) {
        uint32_t startSlot = g_shared->nextFakeIpOffset % IPC::kMaxFakeIps;
        uint32_t chosenSlot = startSlot;

        // If the ring buffer has wrapped and the candidate slot is occupied, inspect a
        // 32-slot window and evict the stalest entry (approximate LRU via lastUsedTick)
        // so hot domains are not immediately evicted upon wrap-around.
        if (g_shared->fakeIps[startSlot].fakeIpHostOrder != 0) {
            constexpr uint32_t kEvictionWindow = 32;
            uint32_t maxAge = 0;
            for (uint32_t offset = 0; offset < kEvictionWindow; ++offset) {
                uint32_t candidate = (startSlot + offset) % IPC::kMaxFakeIps;
                const auto& candEntry = g_shared->fakeIps[candidate];
                if (candEntry.fakeIpHostOrder == 0) {
                    chosenSlot = candidate;
                    break;
                }
                uint32_t age = nowTick - candEntry.lastUsedTick;
                if (offset == 0 || age > maxAge) {
                    maxAge = age;
                    chosenSlot = candidate;
                }
            }
        }

        g_shared->nextFakeIpOffset = (chosenSlot + 1) % IPC::kMaxFakeIps;

        auto& entry = g_shared->fakeIps[chosenSlot];
        if (entry.fakeIpHostOrder != 0 && entry.domain[0] != '\0') {
            evictedDomain.assign(entry.domain, strnlen(entry.domain, sizeof(entry.domain)));
        }

        entry.fakeIpHostOrder = IPC::kFakeIpBase + chosenSlot;
        entry.lastUsedTick = nowTick;
        std::memset(entry.domain, 0, sizeof(entry.domain));
        std::memcpy(entry.domain, norm.data(), norm.size());
        resultIp = entry.fakeIpHostOrder;
        newlyAllocated = true;
    }

    if (g_hNamedMutex) {
        ReleaseMutex(g_hNamedMutex);
    }

    if (resultIp != 0) {
        {
            std::lock_guard<std::mutex> lock(g_fakeCacheMutex);
            if (!evictedDomain.empty()) {
                std::string normEvicted = NormalizeDomain(evictedDomain.c_str());
                auto evictedIt = g_fakeIpCache.find(normEvicted);
                if (evictedIt != g_fakeIpCache.end() && evictedIt->second == resultIp) {
                    g_fakeIpCache.erase(evictedIt);
                }
            }
            if (g_fakeIpCache.size() >= IPC::kMaxFakeIps) {
                g_fakeIpCache.clear();
            }
            g_fakeIpCache[norm] = resultIp;
        }

        if (newlyAllocated) {
            char ipBuf[32]{};
            std::snprintf(
                ipBuf,
                sizeof(ipBuf),
                "%u.%u.%u.%u",
                (resultIp >> 24) & 0xFF,
                (resultIp >> 16) & 0xFF,
                (resultIp >> 8) & 0xFF,
                resultIp & 0xFF);
            EmitLogEvent("DnsResolved", norm + " -> " + ipBuf);
        }
    }

    return resultIp;
}

bool SharedBridgeClient::RegisterNatMapping(
    uint16_t localPortHostOrder,
    uint8_t ipFamily,
    const sockaddr* origAddr,
    uint8_t protocol) {
    if (!origAddr || localPortHostOrder == 0 || !EnsureConnected()) {
        return false;
    }

    IPC::NatEntry entry{};
    entry.localPortHostOrder = localPortHostOrder;
    entry.ipFamily = ipFamily;
    entry.protocol = protocol;
    entry.sessionId = g_config.sessionId;
    entry.pid = g_config.currentPid;
    entry.timestampMs = GetUnixTimeMs();

    if (origAddr->sa_family == AF_INET) {
        const auto* sa4 = reinterpret_cast<const sockaddr_in*>(origAddr);
        uint32_t ipHost = ntohl(sa4->sin_addr.s_addr);
        entry.targetPortHostOrder = ntohs(sa4->sin_port);
        entry.targetType = IPC::IsFakeIpv4HostOrder(ipHost) ? IPC::ADDR_FAKEIP : IPC::ADDR_IPV4;
        std::memcpy(entry.targetAddr, &sa4->sin_addr.s_addr, 4);
    } else if (origAddr->sa_family == AF_INET6) {
        const auto* sa6 = reinterpret_cast<const sockaddr_in6*>(origAddr);
        entry.targetPortHostOrder = ntohs(sa6->sin6_port);
        if (IN6_IS_ADDR_V4MAPPED(&sa6->sin6_addr)) {
            const uint8_t* v4Bytes = sa6->sin6_addr.s6_addr + 12;
            uint32_t ipHost = (static_cast<uint32_t>(v4Bytes[0]) << 24) |
                              (static_cast<uint32_t>(v4Bytes[1]) << 16) |
                              (static_cast<uint32_t>(v4Bytes[2]) << 8) |
                              static_cast<uint32_t>(v4Bytes[3]);
            entry.ipFamily = 4;
            entry.targetType = IPC::IsFakeIpv4HostOrder(ipHost) ? IPC::ADDR_FAKEIP : IPC::ADDR_IPV4;
            std::memcpy(entry.targetAddr, v4Bytes, 4);
        } else {
            uint32_t fakeIpHost = 0;
            if (IPC::IsFakeIpv6Bytes(sa6->sin6_addr.s6_addr, &fakeIpHost)) {
                entry.targetType = IPC::ADDR_FAKEIP;
            } else {
                entry.targetType = IPC::ADDR_IPV6;
            }
            std::memcpy(entry.targetAddr, sa6->sin6_addr.s6_addr, 16);
        }
    } else {
        return false;
    }

    if (!g_hNamedMutex) {
        return false;
    }
    DWORD waitRes = WaitForSingleObject(g_hNamedMutex, 250);
    if (waitRes != WAIT_OBJECT_0 && waitRes != WAIT_ABANDONED) {
        return false;
    }

    uint32_t slot = g_shared->nextNatSlot % IPC::kMaxNatSlots;
    g_shared->nextNatSlot = (slot + 1) % IPC::kMaxNatSlots;
    g_shared->natTable[slot] = entry;

    ReleaseMutex(g_hNamedMutex);
    return true;
}

void SharedBridgeClient::StartLogWorker() {
    if (g_config.bridgePid == 0) return;
    std::call_once(g_logWorkerOnce, []() {
        g_logEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        g_logThread = CreateThread(nullptr, 0, LogWorkerProc, nullptr, 0, nullptr);
    });
}

void SharedBridgeClient::EmitLogEvent(const char* eventType, const std::string& message) {
    if (g_config.bridgePid == 0 || g_shuttingDown.load(std::memory_order_acquire)) {
        return;
    }
    StartLogWorker();

    std::string line = IPC::FormatLogLineJson(
        GetUnixTimeMs(),
        g_config.sessionId,
        g_config.currentPid,
        g_config.parentPid,
        CurrentArchString(),
        g_config.processName,
        eventType,
        message);

    {
        std::lock_guard<std::mutex> lock(g_logQueueMutex);
        if (g_logQueue.size() >= 1024) {
            g_logQueue.pop_front();
        }
        g_logQueue.push_back(std::move(line));
    }

    if (g_logEvent) {
        SetEvent(g_logEvent);
    }
}

void SharedBridgeClient::Shutdown(bool /*processTerminating*/) {
    g_shuttingDown.store(true, std::memory_order_release);
    if (g_logEvent) {
        SetEvent(g_logEvent);
    }
    // Never WaitForSingleObject on g_logThread or close/unmap shared resources here:
    // Shutdown runs inside DllMain(DLL_PROCESS_DETACH) under the OS loader lock, and
    // the hook DLL is pinned in memory until process exit where the OS reclaims handles.
}

} // namespace AppProxy::Hook
