#include "HookContext.h"
#include "SharedBridgeClient.h"
#include <MinHook.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>

namespace AppProxy::Hook {

namespace {

struct RedirectedSocketInfo {
    sockaddr_storage origAddr{};
    int origLen = 0;
    sockaddr_storage bridgeAddr{};
    int bridgeLen = 0;
    uint16_t localPort = 0;
    uint64_t lastNatRegisterTick = 0;
};

struct PendingUdpRecvFrom {
    SOCKET socket;
    sockaddr* from;
    int* fromLen;        // nullable (nullptr for WSARecvMsg where WSAMSG may live on stack)
    int maxFromLen;      // fallback buffer capacity when fromLen == nullptr
    uint64_t createdTick;
    uint64_t generation;
};

constexpr size_t kMaxPendingUdpRecvFrom = 1024;
constexpr uint64_t kPendingUdpRecvFromStaleMs = 30000ULL;
std::atomic<uint64_t> g_nextPendingRecvGen{1};
std::mutex g_sockMapMutex;
std::unordered_map<SOCKET, RedirectedSocketInfo> g_redirectedSockets;
std::unordered_map<SOCKET, RedirectedSocketInfo> g_udpPeerMap;
std::atomic<size_t> g_udpPeerCount{0};
std::unordered_map<LPWSAOVERLAPPED, PendingUdpRecvFrom> g_pendingUdpRecvFrom;

std::mutex g_udpLogThrottleMutex;
std::unordered_map<std::string, uint64_t> g_udpLogLastTickMs;

using FnConnect = int(WSAAPI*)(SOCKET, const struct sockaddr*, int);
using FnWSAConnect = int(WSAAPI*)(SOCKET, const struct sockaddr*, int, LPWSABUF, LPWSABUF, LPQOS, LPQOS);
using FnWSAConnectByNameW = BOOL(WSAAPI*)(SOCKET, LPWSTR, LPWSTR, LPDWORD, LPSOCKADDR, LPDWORD, LPSOCKADDR, const struct timeval*, LPWSAOVERLAPPED);
using FnWSAConnectByNameA = BOOL(WSAAPI*)(SOCKET, LPCSTR, LPCSTR, LPDWORD, LPSOCKADDR, LPDWORD, LPSOCKADDR, const struct timeval*, LPWSAOVERLAPPED);
using FnWSAIoctl = int(WSAAPI*)(SOCKET, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
using FnGetPeerName = int(WSAAPI*)(SOCKET, struct sockaddr*, int*);
using FnCloseSocket = int(WSAAPI*)(SOCKET);
using FnSendTo = int(WSAAPI*)(SOCKET, const char*, int, int, const struct sockaddr*, int);
using FnWSASendTo = int(WSAAPI*)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, const struct sockaddr*, int, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
using FnRecvFrom = decltype(&::recvfrom);
using FnWSARecvFrom = decltype(&::WSARecvFrom);
using FnWSAGetOverlappedResult = decltype(&::WSAGetOverlappedResult);

FnConnect g_TrueConnect = nullptr;
FnWSAConnect g_TrueWSAConnect = nullptr;
FnWSAConnectByNameW g_TrueWSAConnectByNameW = nullptr;
FnWSAConnectByNameA g_TrueWSAConnectByNameA = nullptr;
FnWSAIoctl g_TrueWSAIoctl = nullptr;
FnGetPeerName g_TrueGetPeerName = nullptr;
FnCloseSocket g_TrueCloseSocket = nullptr;
FnSendTo g_TrueSendTo = nullptr;
FnWSASendTo g_TrueWSASendTo = nullptr;
FnRecvFrom g_TrueRecvFrom = nullptr;
FnWSARecvFrom g_TrueWSARecvFrom = nullptr;
FnWSAGetOverlappedResult g_TrueWSAGetOverlappedResult = nullptr;
std::atomic<LPFN_CONNECTEX> g_TrueConnectEx{nullptr};
std::atomic<LPFN_WSASENDMSG> g_TrueWSASendMsg{nullptr};
std::atomic<LPFN_WSARECVMSG> g_TrueWSARecvMsg{nullptr};

void EraseRedirectedSocket(SOCKET s, bool eraseUdpPeer = false) {
    std::lock_guard<std::mutex> lock(g_sockMapMutex);
    g_redirectedSockets.erase(s);
    if (eraseUdpPeer) {
        g_udpPeerMap.erase(s);
        g_udpPeerCount.store(g_udpPeerMap.size(), std::memory_order_release);
    }
}

enum class RedirectResult {
    Bypassed,
    Redirected,
    Failed
};

bool IsDnsPort53(const sockaddr* name, int namelen) {
    if (!name || namelen < static_cast<int>(sizeof(name->sa_family))) return false;
    if (name->sa_family == AF_INET && namelen >= static_cast<int>(sizeof(sockaddr_in))) {
        return ntohs(reinterpret_cast<const sockaddr_in*>(name)->sin_port) == 53;
    }
    if (name->sa_family == AF_INET6 && namelen >= static_cast<int>(sizeof(sockaddr_in6))) {
        return ntohs(reinterpret_cast<const sockaddr_in6*>(name)->sin6_port) == 53;
    }
    return false;
}

bool IsLoopbackOrZeroV4(uint32_t ipHostOrder) {
    if (ipHostOrder == 0) return true; // 0.0.0.0
    if ((ipHostOrder & 0xFF000000u) == 0x7F000000u) return true; // 127.0.0.0/8
    return false;
}

bool IsPrivateOrSpecialV4(uint32_t ipHostOrder) {
    if (IPC::IsFakeIpv4HostOrder(ipHostOrder)) return false; // Never bypass Fake-IP
    if (IsLoopbackOrZeroV4(ipHostOrder)) return true;
    if ((ipHostOrder & 0xFF000000u) == 0x0A000000u) return true; // 10.0.0.0/8
    if ((ipHostOrder & 0xFFF00000u) == 0xAC100000u) return true; // 172.16.0.0/12
    if ((ipHostOrder & 0xFFFF0000u) == 0xC0A80000u) return true; // 192.168.0.0/16
    if ((ipHostOrder & 0xFFFF0000u) == 0xA9FE0000u) return true; // 169.254.0.0/16
    if ((ipHostOrder & 0xFFC00000u) == 0x64400000u) return true; // 100.64.0.0/10
    if ((ipHostOrder & 0xF0000000u) == 0xE0000000u) return true; // 224.0.0.0/4 multicast/broadcast
    return false;
}

bool IsLoopbackOrZeroV6(const in6_addr& addr) {
    if (IN6_IS_ADDR_LOOPBACK(&addr) || IN6_IS_ADDR_UNSPECIFIED(&addr)) return true;
    return false;
}

bool IsPrivateOrSpecialV6(const in6_addr& addr) {
    if (IPC::IsFakeIpv6Bytes(addr.s6_addr)) return false;
    if (IsLoopbackOrZeroV6(addr)) return true;
    if (IN6_IS_ADDR_LINKLOCAL(&addr) || IN6_IS_ADDR_MULTICAST(&addr)) return true;
    // fc00::/7 Unique Local Address
    if ((addr.s6_addr[0] & 0xFE) == 0xFC) return true;
    return false;
}

bool IsFakeIpTarget(const sockaddr* name, int namelen) {
    if (!name || namelen < static_cast<int>(sizeof(name->sa_family))) return false;
    if (name->sa_family == AF_INET && namelen >= static_cast<int>(sizeof(sockaddr_in))) {
        const auto* sa4 = reinterpret_cast<const sockaddr_in*>(name);
        return IPC::IsFakeIpv4HostOrder(ntohl(sa4->sin_addr.s_addr));
    }
    if (name->sa_family == AF_INET6 && namelen >= static_cast<int>(sizeof(sockaddr_in6))) {
        const auto* sa6 = reinterpret_cast<const sockaddr_in6*>(name);
        if (IN6_IS_ADDR_V4MAPPED(&sa6->sin6_addr)) {
            const uint8_t* b = sa6->sin6_addr.s6_addr + 12;
            uint32_t ipHost = (static_cast<uint32_t>(b[0]) << 24) |
                              (static_cast<uint32_t>(b[1]) << 16) |
                              (static_cast<uint32_t>(b[2]) << 8) |
                              static_cast<uint32_t>(b[3]);
            return IPC::IsFakeIpv4HostOrder(ipHost);
        }
        return IPC::IsFakeIpv6Bytes(sa6->sin6_addr.s6_addr);
    }
    return false;
}

std::string FormatSockAddr(const sockaddr* name, int namelen) {
    if (!name || namelen < static_cast<int>(sizeof(name->sa_family))) return "unknown";
    if (name->sa_family == AF_INET && namelen >= static_cast<int>(sizeof(sockaddr_in))) {
        const auto* sa4 = reinterpret_cast<const sockaddr_in*>(name);
        char ipBuf[INET_ADDRSTRLEN]{};
        if (inet_ntop(AF_INET, &sa4->sin_addr, ipBuf, sizeof(ipBuf))) {
            char out[64]{};
            std::snprintf(out, sizeof(out), "%s:%u", ipBuf, ntohs(sa4->sin_port));
            return out;
        }
    } else if (name->sa_family == AF_INET6 && namelen >= static_cast<int>(sizeof(sockaddr_in6))) {
        const auto* sa6 = reinterpret_cast<const sockaddr_in6*>(name);
        char ipBuf[INET6_ADDRSTRLEN]{};
        if (inet_ntop(AF_INET6, &sa6->sin6_addr, ipBuf, sizeof(ipBuf))) {
            char out[96]{};
            std::snprintf(out, sizeof(out), "[%s]:%u", ipBuf, ntohs(sa6->sin6_port));
            return out;
        }
    }
    return "unknown";
}

void EmitUdpBlockedThrottled(const sockaddr* name, int namelen, const char* reason) {
    std::string target = FormatSockAddr(name, namelen);
    std::string key = target + "|" + (reason ? reason : "");
    uint64_t nowMs = GetTickCount64();

    {
        std::lock_guard<std::mutex> lock(g_udpLogThrottleMutex);
        if (g_udpLogLastTickMs.size() >= 256) {
            g_udpLogLastTickMs.clear();
        }
        auto it = g_udpLogLastTickMs.find(key);
        if (it != g_udpLogLastTickMs.end() && (nowMs - it->second) < 5000ULL) {
            return;
        }
        g_udpLogLastTickMs[key] = nowMs;
    }

    std::string msg = target + " (" + (reason ? reason : "UDP blocked") + ")";
    SharedBridgeClient::EmitLogEvent("UdpBlocked", msg);
}

bool IsUdpProxyEnabled(uint32_t flags) {
    return (flags & IPC::FLAG_UDP_PROXY) != 0 &&
           (flags & IPC::FLAG_DIRECT_MODE) == 0 &&
           (flags & IPC::FLAG_BLOCK_PUBLIC_UDP) == 0;
}

bool ShouldBlockUdpTarget(const sockaddr* name, int namelen, const char** outReason = nullptr) {
    if (!name || namelen < static_cast<int>(sizeof(name->sa_family))) return false;
    uint32_t flags = SharedBridgeClient::GetEffectiveFlags();
    if (IsUdpProxyEnabled(flags)) return false;

    if (IsFakeIpTarget(name, namelen)) {
        if (outReason) *outReason = "Fake-IP UDP/QUIC fast-fail -> TCP fallback";
        return true;
    }

    if ((flags & IPC::FLAG_DIRECT_MODE) != 0) {
        return false;
    }

    if ((flags & IPC::FLAG_REMOTE_DNS) != 0) {
        if (name->sa_family == AF_INET && namelen >= static_cast<int>(sizeof(sockaddr_in))) {
            const auto* sa4 = reinterpret_cast<const sockaddr_in*>(name);
            if (ntohs(sa4->sin_port) == 53) {
                if (outReason) *outReason = "UDP:53 blocked under RemoteDns";
                return true;
            }
        } else if (name->sa_family == AF_INET6 && namelen >= static_cast<int>(sizeof(sockaddr_in6))) {
            const auto* sa6 = reinterpret_cast<const sockaddr_in6*>(name);
            if (ntohs(sa6->sin6_port) == 53) {
                if (outReason) *outReason = "UDP:53 blocked under RemoteDns";
                return true;
            }
        }
    }

    if ((flags & IPC::FLAG_BLOCK_PUBLIC_UDP) != 0) {
        bool bypassLan = (flags & IPC::FLAG_BYPASS_LAN) != 0;
        if (name->sa_family == AF_INET && namelen >= static_cast<int>(sizeof(sockaddr_in))) {
            const auto* sa4 = reinterpret_cast<const sockaddr_in*>(name);
            if (ntohs(sa4->sin_port) == 0) return false;
            uint32_t ipHost = ntohl(sa4->sin_addr.s_addr);
            if (IsLoopbackOrZeroV4(ipHost)) return false;
            if (bypassLan && IsPrivateOrSpecialV4(ipHost)) return false;
            if (outReason) *outReason = "Public UDP blocked (BlockPublicUdp)";
            return true;
        }
        if (name->sa_family == AF_INET6 && namelen >= static_cast<int>(sizeof(sockaddr_in6))) {
            const auto* sa6 = reinterpret_cast<const sockaddr_in6*>(name);
            if (ntohs(sa6->sin6_port) == 0) return false;
            if (IN6_IS_ADDR_V4MAPPED(&sa6->sin6_addr)) {
                const uint8_t* b = sa6->sin6_addr.s6_addr + 12;
                uint32_t ipHost = (static_cast<uint32_t>(b[0]) << 24) |
                                  (static_cast<uint32_t>(b[1]) << 16) |
                                  (static_cast<uint32_t>(b[2]) << 8) |
                                  static_cast<uint32_t>(b[3]);
                if (IsLoopbackOrZeroV4(ipHost)) return false;
                if (bypassLan && IsPrivateOrSpecialV4(ipHost)) return false;
                if (outReason) *outReason = "Public UDP blocked (BlockPublicUdp)";
                return true;
            }
            if (IsLoopbackOrZeroV6(sa6->sin6_addr)) return false;
            if (bypassLan && IsPrivateOrSpecialV6(sa6->sin6_addr)) return false;
            if (outReason) *outReason = "Public UDP blocked (BlockPublicUdp)";
            return true;
        }
    }

    return false;
}

int GetSocketType(SOCKET s) {
    const int savedErr = WSAGetLastError();
    int sockType = 0;
    int optLen = sizeof(sockType);
    const int ok = getsockopt(s, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&sockType), &optLen);
    if (WSAGetLastError() != savedErr) {
        WSASetLastError(savedErr);
    }
    return ok == 0 ? sockType : -1;
}

bool IsUdpSocket(SOCKET s) {
    return GetSocketType(s) == SOCK_DGRAM;
}

bool ShouldBypassTarget(const sockaddr* name, int namelen, uint32_t flags, bool isUdp = false) {
    if (!name || namelen < static_cast<int>(sizeof(name->sa_family))) return true;

    // Always route Fake-IP addresses through LocalProxyBridge even after hot-switching to DirectMode,
    // so cached domains resolve back to real hosts instead of connecting to the 198.18.0.0/15 blackhole.
    if (name->sa_family == AF_INET && namelen >= static_cast<int>(sizeof(sockaddr_in))) {
        const auto* sa4 = reinterpret_cast<const sockaddr_in*>(name);
        if (ntohs(sa4->sin_port) != 0 && IPC::IsFakeIpv4HostOrder(ntohl(sa4->sin_addr.s_addr))) {
            return false;
        }
    } else if (name->sa_family == AF_INET6 && namelen >= static_cast<int>(sizeof(sockaddr_in6))) {
        const auto* sa6 = reinterpret_cast<const sockaddr_in6*>(name);
        if (ntohs(sa6->sin6_port) != 0) {
            if (IN6_IS_ADDR_V4MAPPED(&sa6->sin6_addr)) {
                const uint8_t* b = sa6->sin6_addr.s6_addr + 12;
                uint32_t ipHost = (static_cast<uint32_t>(b[0]) << 24) |
                                  (static_cast<uint32_t>(b[1]) << 16) |
                                  (static_cast<uint32_t>(b[2]) << 8) |
                                  static_cast<uint32_t>(b[3]);
                if (IPC::IsFakeIpv4HostOrder(ipHost)) return false;
            } else if (IPC::IsFakeIpv6Bytes(sa6->sin6_addr.s6_addr)) {
                return false;
            }
        }
    }

    if (flags & IPC::FLAG_DIRECT_MODE) return true;

    bool bypassLan = (flags & IPC::FLAG_BYPASS_LAN) != 0;
    bool protectUdpDns = isUdp && (flags & IPC::FLAG_REMOTE_DNS) != 0 && IsDnsPort53(name, namelen);

    if (name->sa_family == AF_INET && namelen >= static_cast<int>(sizeof(sockaddr_in))) {
        const auto* sa4 = reinterpret_cast<const sockaddr_in*>(name);
        if (ntohs(sa4->sin_port) == 0) return true;
        uint32_t ipHost = ntohl(sa4->sin_addr.s_addr);
        if (IPC::IsFakeIpv4HostOrder(ipHost)) return false;
        if (IsLoopbackOrZeroV4(ipHost)) return true;
        if (protectUdpDns) return false;
        return bypassLan && IsPrivateOrSpecialV4(ipHost);
    }

    if (name->sa_family == AF_INET6 && namelen >= static_cast<int>(sizeof(sockaddr_in6))) {
        const auto* sa6 = reinterpret_cast<const sockaddr_in6*>(name);
        if (ntohs(sa6->sin6_port) == 0) return true;
        if (IN6_IS_ADDR_V4MAPPED(&sa6->sin6_addr)) {
            const uint8_t* b = sa6->sin6_addr.s6_addr + 12;
            uint32_t ipHost = (static_cast<uint32_t>(b[0]) << 24) |
                              (static_cast<uint32_t>(b[1]) << 16) |
                              (static_cast<uint32_t>(b[2]) << 8) |
                              static_cast<uint32_t>(b[3]);
            if (IPC::IsFakeIpv4HostOrder(ipHost)) return false;
            if (IsLoopbackOrZeroV4(ipHost)) return true;
            if (protectUdpDns) return false;
            return bypassLan && IsPrivateOrSpecialV4(ipHost);
        }
        if (IPC::IsFakeIpv6Bytes(sa6->sin6_addr.s6_addr)) return false;
        if (IsLoopbackOrZeroV6(sa6->sin6_addr)) return true;
        if (protectUdpDns) return false;
        return bypassLan && IsPrivateOrSpecialV6(sa6->sin6_addr);
    }

    return true;
}

bool ShouldProxyUdpTarget(const sockaddr* name, int namelen, uint32_t flags) {
    return IsUdpProxyEnabled(flags) && !ShouldBypassTarget(name, namelen, flags, true);
}

bool EnsureSocketBoundAndGetLocalPort(SOCKET s, int bindFamily, bool bindAnyV6, uint16_t& outPortHostOrder) {
    sockaddr_storage localAddr{};
    int localLen = sizeof(localAddr);
    if (getsockname(s, reinterpret_cast<sockaddr*>(&localAddr), &localLen) == SOCKET_ERROR) {
        if (WSAGetLastError() != WSAEINVAL) {
            return false;
        }
        if (bindFamily == AF_INET) {
            sockaddr_in sa4{};
            sa4.sin_family = AF_INET;
            sa4.sin_addr.s_addr = htonl(INADDR_ANY);
            sa4.sin_port = 0;
            if (bind(s, reinterpret_cast<const sockaddr*>(&sa4), sizeof(sa4)) == SOCKET_ERROR) {
                return false;
            }
        } else if (bindFamily == AF_INET6) {
            sockaddr_in6 sa6{};
            sa6.sin6_family = AF_INET6;
            sa6.sin6_addr = in6addr_any;
            sa6.sin6_port = 0;
            if (bind(s, reinterpret_cast<const sockaddr*>(&sa6), sizeof(sa6)) == SOCKET_ERROR) {
                return false;
            }
        } else {
            return false;
        }

        localLen = sizeof(localAddr);
        if (getsockname(s, reinterpret_cast<sockaddr*>(&localAddr), &localLen) == SOCKET_ERROR) {
            return false;
        }
    }

    if (localAddr.ss_family == AF_INET) {
        outPortHostOrder = ntohs(reinterpret_cast<const sockaddr_in*>(&localAddr)->sin_port);
    } else if (localAddr.ss_family == AF_INET6) {
        outPortHostOrder = ntohs(reinterpret_cast<const sockaddr_in6*>(&localAddr)->sin6_port);
    } else {
        return false;
    }

    return outPortHostOrder != 0;
}

constexpr uint8_t kV4MappedLoopback[16] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 127, 0, 0, 1
};

bool BuildBridgeAddress(
    const sockaddr* name,
    int namelen,
    uint16_t portV4,
    uint16_t portV6,
    sockaddr_storage& outBridgeAddr,
    int& outBridgeLen,
    uint8_t& natFamily,
    bool& bindAnyV6) {
    std::memset(&outBridgeAddr, 0, sizeof(outBridgeAddr));
    bindAnyV6 = false;
    if (!name || namelen < static_cast<int>(sizeof(name->sa_family))) return false;

    if (name->sa_family == AF_INET && namelen >= static_cast<int>(sizeof(sockaddr_in))) {
        if (portV4 == 0) return false;
        natFamily = 4;
        auto* b4 = reinterpret_cast<sockaddr_in*>(&outBridgeAddr);
        b4->sin_family = AF_INET;
        b4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        b4->sin_port = htons(portV4);
        outBridgeLen = sizeof(sockaddr_in);
    } else if (name->sa_family == AF_INET6 && namelen >= static_cast<int>(sizeof(sockaddr_in6))) {
        const auto* target6 = reinterpret_cast<const sockaddr_in6*>(name);
        if (IN6_IS_ADDR_V4MAPPED(&target6->sin6_addr)) {
            if (portV4 == 0) return false;
            natFamily = 4;
            bindAnyV6 = true;
            auto* b6 = reinterpret_cast<sockaddr_in6*>(&outBridgeAddr);
            b6->sin6_family = AF_INET6;
            b6->sin6_port = htons(portV4);
            std::memcpy(b6->sin6_addr.s6_addr, kV4MappedLoopback, sizeof(kV4MappedLoopback));
            outBridgeLen = sizeof(sockaddr_in6);
        } else {
            if (portV6 == 0) return false;
            natFamily = 6;
            auto* b6 = reinterpret_cast<sockaddr_in6*>(&outBridgeAddr);
            b6->sin6_family = AF_INET6;
            b6->sin6_port = htons(portV6);
            b6->sin6_addr = in6addr_loopback;
            outBridgeLen = sizeof(sockaddr_in6);
        }
    } else {
        return false;
    }
    return true;
}

RedirectResult TryPrepareRedirect(
    SOCKET s,
    const sockaddr* name,
    int namelen,
    sockaddr_storage& outBridgeAddr,
    int& outBridgeLen,
    bool skipSockTypeCheck = false) {
    if (!name || namelen < static_cast<int>(sizeof(name->sa_family)) || g_config.bridgePid == 0) return RedirectResult::Bypassed;

    // Handle repeated non-blocking connect() polling calls cleanly
    {
        std::lock_guard<std::mutex> lock(g_sockMapMutex);
        auto it = g_redirectedSockets.find(s);
        if (it != g_redirectedSockets.end()) {
            outBridgeAddr = it->second.bridgeAddr;
            outBridgeLen = it->second.bridgeLen;
            return RedirectResult::Redirected;
        }
    }

    // Only redirect TCP (SOCK_STREAM) sockets
    if (!skipSockTypeCheck && GetSocketType(s) != SOCK_STREAM) {
        return RedirectResult::Bypassed;
    }

    uint32_t flags = SharedBridgeClient::GetEffectiveFlags();
    if (ShouldBypassTarget(name, namelen, flags)) {
        return RedirectResult::Bypassed;
    }

    uint16_t portV4 = 0;
    uint16_t portV6 = 0;
    uint8_t natFamily = 0;
    bool bindAnyV6 = false;
    if (!SharedBridgeClient::GetBridgePorts(portV4, portV6) ||
        !BuildBridgeAddress(name, namelen, portV4, portV6, outBridgeAddr, outBridgeLen, natFamily, bindAnyV6)) {
        return RedirectResult::Failed;
    }

    uint16_t localPort = 0;
    if (!EnsureSocketBoundAndGetLocalPort(s, name->sa_family, bindAnyV6, localPort)) {
        return RedirectResult::Failed;
    }

    if (!SharedBridgeClient::RegisterNatMapping(localPort, natFamily, name)) {
        return RedirectResult::Failed;
    }

    RedirectedSocketInfo info{};
    int maxCopyLen = (name->sa_family == AF_INET)
        ? static_cast<int>(sizeof(sockaddr_in))
        : static_cast<int>(sizeof(sockaddr_in6));
    int copyLen = (std::min)(namelen, maxCopyLen);
    std::memcpy(&info.origAddr, name, static_cast<size_t>(copyLen));
    info.origLen = copyLen;
    info.bridgeAddr = outBridgeAddr;
    info.bridgeLen = outBridgeLen;
    info.localPort = localPort;

    {
        std::lock_guard<std::mutex> lock(g_sockMapMutex);
        g_redirectedSockets[s] = info;
    }
    return RedirectResult::Redirected;
}

bool IsNonFatalConnectError(int err) {
    return err == WSAEWOULDBLOCK ||
           err == WSA_IO_PENDING ||
           err == ERROR_IO_PENDING ||
           err == WSAEALREADY ||
           err == WSAEISCONN;
}

bool IsOverlappedSafeToTouchOnSyncReturn(LPWSAOVERLAPPED lpOverlapped) {
    // On Windows, if a socket is bound to an IOCP, a completion packet is posted unless
    // bit 0 of hEvent is set (or lpOverlapped is null). Only rewrite synchronously when
    // lpOverlapped == nullptr or bit 0 of hEvent is set.
    return !lpOverlapped || ((reinterpret_cast<ULONG_PTR>(lpOverlapped->hEvent) & 1u) != 0);
}

void RestoreOrEraseUdpPeer(SOCKET s, bool hadPrev, const RedirectedSocketInfo& prev) {
    std::lock_guard<std::mutex> lock(g_sockMapMutex);
    g_redirectedSockets.erase(s);
    if (hadPrev) {
        g_udpPeerMap[s] = prev;
    } else {
        g_udpPeerMap.erase(s);
    }
    g_udpPeerCount.store(g_udpPeerMap.size(), std::memory_order_release);
}

RedirectResult TryPrepareUdpRedirect(
    SOCKET s,
    const sockaddr* name,
    int namelen,
    sockaddr_storage& outBridgeAddr,
    int& outBridgeLen,
    bool saveConnectedPeer,
    bool skipSockTypeCheck = false,
    bool* outHadPrevUdpPeer = nullptr,
    RedirectedSocketInfo* outPrevUdpPeer = nullptr) {
    if (outHadPrevUdpPeer) *outHadPrevUdpPeer = false;
    if (!name || namelen < static_cast<int>(sizeof(name->sa_family)) ||
        g_config.bridgePid == 0 ||
        !ShouldProxyUdpTarget(name, namelen, SharedBridgeClient::GetEffectiveFlags()) ||
        (!skipSockTypeCheck && !IsUdpSocket(s))) {
        return RedirectResult::Bypassed;
    }

    uint16_t udpV4 = 0;
    uint16_t udpV6 = 0;
    uint8_t natFamily = 0;
    bool bindAnyV6 = false;
    if (!SharedBridgeClient::GetBridgeUdpPorts(udpV4, udpV6) ||
        !BuildBridgeAddress(name, namelen, udpV4, udpV6, outBridgeAddr, outBridgeLen, natFamily, bindAnyV6)) {
        return RedirectResult::Failed;
    }

    uint16_t localPort = 0;
    if (!EnsureSocketBoundAndGetLocalPort(s, name->sa_family, bindAnyV6, localPort)) {
        return RedirectResult::Failed;
    }

    int origCopyLen = (name->sa_family == AF_INET) ? static_cast<int>(sizeof(sockaddr_in)) : static_cast<int>(sizeof(sockaddr_in6));
    int clampedLen = (std::min)(namelen, origCopyLen);
    uint64_t nowTick = GetTickCount64();
    uint64_t effectiveNatTick = nowTick;
    bool needNatRegister = true;
    {
        std::lock_guard<std::mutex> lock(g_sockMapMutex);
        auto it = g_udpPeerMap.find(s);
        if (it != g_udpPeerMap.end() &&
            it->second.localPort == localPort &&
            it->second.origLen == clampedLen &&
            std::memcmp(&it->second.origAddr, name, static_cast<size_t>(clampedLen)) == 0 &&
            (nowTick - it->second.lastNatRegisterTick) < 2000ULL) {
            needNatRegister = false;
            effectiveNatTick = it->second.lastNatRegisterTick;
        }
    }

    if (needNatRegister && !SharedBridgeClient::RegisterNatMapping(localPort, natFamily, name, IPC::NAT_PROTO_UDP)) {
        return RedirectResult::Failed;
    }

    // The original and bridge addresses have the same sockaddr family.
    RedirectedSocketInfo info{};
    info.origLen = clampedLen;
    std::memcpy(&info.origAddr, name, static_cast<size_t>(info.origLen));
    info.bridgeAddr = outBridgeAddr;
    info.bridgeLen = outBridgeLen;
    info.localPort = localPort;
    info.lastNatRegisterTick = effectiveNatTick;

    std::lock_guard<std::mutex> lock(g_sockMapMutex);
    auto existingIt = g_udpPeerMap.find(s);
    if (existingIt != g_udpPeerMap.end()) {
        if (outHadPrevUdpPeer) *outHadPrevUdpPeer = true;
        if (outPrevUdpPeer) *outPrevUdpPeer = existingIt->second;
    }
    g_udpPeerMap[s] = info;
    g_udpPeerCount.store(g_udpPeerMap.size(), std::memory_order_release);
    if (saveConnectedPeer) {
        g_redirectedSockets[s] = info;
    }
    return RedirectResult::Redirected;
}

void RewriteUdpFromIfBridge(SOCKET s, sockaddr* from, int* fromlen, int fallbackFromLen = 0) {
    if (g_udpPeerCount.load(std::memory_order_acquire) == 0) return;
    const int availableLen = fromlen ? *fromlen : fallbackFromLen;
    if (!from || availableLen < static_cast<int>(sizeof(from->sa_family))) return;

    const int savedErr = WSAGetLastError();
    uint16_t udpV4 = 0;
    uint16_t udpV6 = 0;
    if (!SharedBridgeClient::GetBridgeUdpPorts(udpV4, udpV6)) {
        if (WSAGetLastError() != savedErr) WSASetLastError(savedErr);
        return;
    }

    bool fromBridge = false;
    if (from->sa_family == AF_INET && availableLen >= static_cast<int>(sizeof(sockaddr_in))) {
        const auto* from4 = reinterpret_cast<const sockaddr_in*>(from);
        fromBridge = udpV4 != 0 && from4->sin_port == htons(udpV4) &&
                     from4->sin_addr.s_addr == htonl(INADDR_LOOPBACK);
    } else if (from->sa_family == AF_INET6 && availableLen >= static_cast<int>(sizeof(sockaddr_in6))) {
        const auto* from6 = reinterpret_cast<const sockaddr_in6*>(from);
        fromBridge = (udpV6 != 0 && from6->sin6_port == htons(udpV6) &&
                      IN6_IS_ADDR_LOOPBACK(&from6->sin6_addr)) ||
                     (udpV4 != 0 && from6->sin6_port == htons(udpV4) &&
                      std::memcmp(from6->sin6_addr.s6_addr, kV4MappedLoopback, sizeof(kV4MappedLoopback)) == 0);
    }
    if (fromBridge) {
        std::lock_guard<std::mutex> lock(g_sockMapMutex);
        const auto peer = g_udpPeerMap.find(s);
        if (peer != g_udpPeerMap.end() && availableLen >= peer->second.origLen) {
            std::memcpy(from, &peer->second.origAddr, static_cast<size_t>(peer->second.origLen));
            if (fromlen) {
                *fromlen = peer->second.origLen;
            }
        }
    }
    if (WSAGetLastError() != savedErr) WSASetLastError(savedErr);
}

int WSAAPI HookedConnect(SOCKET s, const struct sockaddr* name, int namelen) {
    sockaddr_storage bridgeAddr{};
    int bridgeLen = 0;
    const int sockType = GetSocketType(s);
    if (sockType == SOCK_DGRAM) {
        if (name && namelen >= static_cast<int>(sizeof(name->sa_family)) && name->sa_family == AF_UNSPEC) {
            EraseRedirectedSocket(s, true);
            return g_TrueConnect(s, name, namelen);
        }
        bool hadPrevPeer = false;
        RedirectedSocketInfo prevPeer{};
        RedirectResult res = TryPrepareUdpRedirect(s, name, namelen, bridgeAddr, bridgeLen, true, true, &hadPrevPeer, &prevPeer);
        if (res == RedirectResult::Redirected) {
            int ret = g_TrueConnect(s, reinterpret_cast<const sockaddr*>(&bridgeAddr), bridgeLen);
            if (ret == SOCKET_ERROR) {
                int err = WSAGetLastError();
                if (!IsNonFatalConnectError(err)) {
                    RestoreOrEraseUdpPeer(s, hadPrevPeer, prevPeer);
                }
                WSASetLastError(err);
            }
            return ret;
        }
        if (res == RedirectResult::Failed) {
            EmitUdpBlockedThrottled(name, namelen, "UDP redirect failed (fail-closed)");
            WSASetLastError(WSAECONNREFUSED);
            return SOCKET_ERROR;
        }
        const char* blockReason = nullptr;
        if (ShouldBlockUdpTarget(name, namelen, &blockReason)) {
            EmitUdpBlockedThrottled(name, namelen, blockReason);
            WSASetLastError(WSAECONNREFUSED);
            return SOCKET_ERROR;
        }
        return g_TrueConnect(s, name, namelen);
    }
    if (sockType != SOCK_STREAM) {
        return g_TrueConnect(s, name, namelen);
    }
    RedirectResult res = TryPrepareRedirect(s, name, namelen, bridgeAddr, bridgeLen, true);
    if (res == RedirectResult::Redirected) {
        int ret = g_TrueConnect(s, reinterpret_cast<const sockaddr*>(&bridgeAddr), bridgeLen);
        if (ret == SOCKET_ERROR) {
            int err = WSAGetLastError();
            if (!IsNonFatalConnectError(err)) {
                EraseRedirectedSocket(s, false);
            }
            WSASetLastError(err);
        }
        return ret;
    }
    if (res == RedirectResult::Failed) {
        WSASetLastError(WSAECONNREFUSED);
        return SOCKET_ERROR;
    }
    return g_TrueConnect(s, name, namelen);
}

int WSAAPI HookedWSAConnect(
    SOCKET s,
    const struct sockaddr* name,
    int namelen,
    LPWSABUF lpCallerData,
    LPWSABUF lpCalleeData,
    LPQOS lpSQOS,
    LPQOS lpGQOS) {
    sockaddr_storage bridgeAddr{};
    int bridgeLen = 0;
    const int sockType = GetSocketType(s);
    if (sockType == SOCK_DGRAM) {
        if (name && namelen >= static_cast<int>(sizeof(name->sa_family)) && name->sa_family == AF_UNSPEC) {
            EraseRedirectedSocket(s, true);
            return g_TrueWSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
        }
        bool hadPrevPeer = false;
        RedirectedSocketInfo prevPeer{};
        RedirectResult res = TryPrepareUdpRedirect(s, name, namelen, bridgeAddr, bridgeLen, true, true, &hadPrevPeer, &prevPeer);
        if (res == RedirectResult::Redirected) {
            int ret = g_TrueWSAConnect(
                s, reinterpret_cast<const sockaddr*>(&bridgeAddr), bridgeLen,
                lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
            if (ret == SOCKET_ERROR) {
                int err = WSAGetLastError();
                if (!IsNonFatalConnectError(err)) {
                    RestoreOrEraseUdpPeer(s, hadPrevPeer, prevPeer);
                }
                WSASetLastError(err);
            }
            return ret;
        }
        if (res == RedirectResult::Failed) {
            EmitUdpBlockedThrottled(name, namelen, "UDP redirect failed (fail-closed)");
            WSASetLastError(WSAECONNREFUSED);
            return SOCKET_ERROR;
        }
        const char* blockReason = nullptr;
        if (ShouldBlockUdpTarget(name, namelen, &blockReason)) {
            EmitUdpBlockedThrottled(name, namelen, blockReason);
            WSASetLastError(WSAECONNREFUSED);
            return SOCKET_ERROR;
        }
        return g_TrueWSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
    }
    if (sockType != SOCK_STREAM) {
        return g_TrueWSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
    }
    RedirectResult res = TryPrepareRedirect(s, name, namelen, bridgeAddr, bridgeLen, true);
    if (res == RedirectResult::Redirected) {
        int ret = g_TrueWSAConnect(
            s,
            reinterpret_cast<const sockaddr*>(&bridgeAddr),
            bridgeLen,
            lpCallerData,
            lpCalleeData,
            lpSQOS,
            lpGQOS);
        if (ret == SOCKET_ERROR) {
            int err = WSAGetLastError();
            if (!IsNonFatalConnectError(err)) {
                EraseRedirectedSocket(s, false);
            }
            WSASetLastError(err);
        }
        return ret;
    }
    if (res == RedirectResult::Failed) {
        WSASetLastError(WSAECONNREFUSED);
        return SOCKET_ERROR;
    }
    return g_TrueWSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
}

BOOL PASCAL HookedConnectEx(
    SOCKET s,
    const struct sockaddr* name,
    int namelen,
    PVOID lpSendBuffer,
    DWORD dwSendDataLength,
    LPDWORD lpdwBytesSent,
    LPOVERLAPPED lpOverlapped) {
    LPFN_CONNECTEX realFn = g_TrueConnectEx.load(std::memory_order_acquire);
    if (!realFn) {
        WSASetLastError(WSAEFAULT);
        return FALSE;
    }

    sockaddr_storage bridgeAddr{};
    int bridgeLen = 0;
    RedirectResult res = TryPrepareRedirect(s, name, namelen, bridgeAddr, bridgeLen);
    if (res == RedirectResult::Redirected) {
        BOOL ok = realFn(
            s,
            reinterpret_cast<const sockaddr*>(&bridgeAddr),
            bridgeLen,
            lpSendBuffer,
            dwSendDataLength,
            lpdwBytesSent,
            lpOverlapped);
        if (!ok) {
            DWORD err = WSAGetLastError();
            if (!IsNonFatalConnectError(static_cast<int>(err))) {
                EraseRedirectedSocket(s, false);
            }
            WSASetLastError(static_cast<int>(err));
        }
        return ok;
    }
    if (res == RedirectResult::Failed) {
        WSASetLastError(WSAECONNREFUSED);
        return FALSE;
    }
    return realFn(s, name, namelen, lpSendBuffer, dwSendDataLength, lpdwBytesSent, lpOverlapped);
}

int PASCAL HookedWSASendMsg(
    SOCKET s,
    LPWSAMSG lpMsg,
    DWORD dwFlags,
    LPDWORD lpNumberOfBytesSent,
    LPWSAOVERLAPPED lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    LPFN_WSASENDMSG realFn = g_TrueWSASendMsg.load(std::memory_order_acquire);
    if (!realFn) {
        WSASetLastError(WSAEFAULT);
        return SOCKET_ERROR;
    }

    if (lpMsg && lpMsg->name && lpMsg->namelen > 0) {
        sockaddr_storage bridgeAddr{};
        int bridgeLen = 0;
        RedirectResult res = TryPrepareUdpRedirect(s, lpMsg->name, lpMsg->namelen, bridgeAddr, bridgeLen, false);
        if (res == RedirectResult::Redirected) {
            WSAMSG rewritten = *lpMsg;
            rewritten.name = reinterpret_cast<LPSOCKADDR>(&bridgeAddr);
            rewritten.namelen = bridgeLen;
            return realFn(s, &rewritten, dwFlags, lpNumberOfBytesSent, lpOverlapped, lpCompletionRoutine);
        }
        if (res == RedirectResult::Failed) {
            EmitUdpBlockedThrottled(lpMsg->name, lpMsg->namelen, "UDP redirect failed (fail-closed)");
            WSASetLastError(WSAECONNREFUSED);
            return SOCKET_ERROR;
        }
        const char* blockReason = nullptr;
        if (ShouldBlockUdpTarget(lpMsg->name, lpMsg->namelen, &blockReason)) {
            EmitUdpBlockedThrottled(lpMsg->name, lpMsg->namelen, blockReason);
            WSASetLastError(WSAECONNREFUSED);
            return SOCKET_ERROR;
        }
    }

    return realFn(s, lpMsg, dwFlags, lpNumberOfBytesSent, lpOverlapped, lpCompletionRoutine);
}

int PASCAL HookedWSARecvMsg(
    SOCKET s,
    LPWSAMSG lpMsg,
    LPDWORD lpdwNumberOfBytesRecvd,
    LPWSAOVERLAPPED lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    LPFN_WSARECVMSG realFn = g_TrueWSARecvMsg.load(std::memory_order_acquire);
    if (!realFn) {
        WSASetLastError(WSAEFAULT);
        return SOCKET_ERROR;
    }

    bool registered = false;
    uint64_t gen = 0;
    if (lpOverlapped && !lpCompletionRoutine && lpMsg && lpMsg->name && lpMsg->namelen > 0) {
        const uint64_t nowTick = GetTickCount64();
        gen = g_nextPendingRecvGen.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lock(g_sockMapMutex);
        if (g_pendingUdpRecvFrom.size() >= kMaxPendingUdpRecvFrom) {
            for (auto it = g_pendingUdpRecvFrom.begin(); it != g_pendingUdpRecvFrom.end(); ) {
                if ((nowTick - it->second.createdTick) > kPendingUdpRecvFromStaleMs) {
                    it = g_pendingUdpRecvFrom.erase(it);
                } else {
                    ++it;
                }
            }
        }
        if (g_pendingUdpRecvFrom.size() < kMaxPendingUdpRecvFrom) {
            // Never store &lpMsg->namelen: WSAMSG is frequently stack-allocated and dies before async completion.
            g_pendingUdpRecvFrom[lpOverlapped] = {s, lpMsg->name, nullptr, lpMsg->namelen, nowTick, gen};
            registered = true;
        }
    }

    const int ret = realFn(s, lpMsg, lpdwNumberOfBytesRecvd, lpOverlapped, lpCompletionRoutine);
    if (ret == 0) {
        if (registered) {
            std::lock_guard<std::mutex> lock(g_sockMapMutex);
            auto it = g_pendingUdpRecvFrom.find(lpOverlapped);
            if (it != g_pendingUdpRecvFrom.end() && it->second.socket == s && it->second.generation == gen) {
                g_pendingUdpRecvFrom.erase(it);
            }
        }
        if (lpMsg && lpMsg->name && lpMsg->namelen > 0 &&
            IsOverlappedSafeToTouchOnSyncReturn(lpOverlapped)) {
            RewriteUdpFromIfBridge(s, lpMsg->name, &lpMsg->namelen);
        }
    } else if (ret == SOCKET_ERROR) {
        const DWORD err = WSAGetLastError();
        if (err != WSA_IO_PENDING && registered) {
            std::lock_guard<std::mutex> lock(g_sockMapMutex);
            auto it = g_pendingUdpRecvFrom.find(lpOverlapped);
            if (it != g_pendingUdpRecvFrom.end() && it->second.socket == s && it->second.generation == gen) {
                g_pendingUdpRecvFrom.erase(it);
            }
        }
        WSASetLastError(static_cast<int>(err));
    }
    return ret;
}

int WSAAPI HookedWSAIoctl(
    SOCKET s,
    DWORD dwIoControlCode,
    LPVOID lpvInBuffer,
    DWORD cbInBuffer,
    LPVOID lpvOutBuffer,
    DWORD cbOutBuffer,
    LPDWORD lpcbBytesReturned,
    LPWSAOVERLAPPED lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    int ret = g_TrueWSAIoctl(
        s,
        dwIoControlCode,
        lpvInBuffer,
        cbInBuffer,
        lpvOutBuffer,
        cbOutBuffer,
        lpcbBytesReturned,
        lpOverlapped,
        lpCompletionRoutine);

    if (ret == 0 &&
        dwIoControlCode == SIO_GET_EXTENSION_FUNCTION_POINTER &&
        lpvInBuffer && cbInBuffer >= sizeof(GUID) &&
        lpvOutBuffer && cbOutBuffer >= sizeof(PVOID)) {
        static const GUID kConnectExGuid = WSAID_CONNECTEX;
        static const GUID kWSASendMsgGuid = WSAID_WSASENDMSG;
        static const GUID kWSARecvMsgGuid = WSAID_WSARECVMSG;
        if (std::memcmp(lpvInBuffer, &kConnectExGuid, sizeof(GUID)) == 0) {
            auto* outFn = reinterpret_cast<LPFN_CONNECTEX*>(lpvOutBuffer);
            if (*outFn && *outFn != HookedConnectEx) {
                g_TrueConnectEx.store(*outFn, std::memory_order_release);
                *outFn = HookedConnectEx;
            }
        } else if (std::memcmp(lpvInBuffer, &kWSASendMsgGuid, sizeof(GUID)) == 0) {
            auto* outFn = reinterpret_cast<LPFN_WSASENDMSG*>(lpvOutBuffer);
            if (*outFn && *outFn != HookedWSASendMsg) {
                g_TrueWSASendMsg.store(*outFn, std::memory_order_release);
                *outFn = HookedWSASendMsg;
            }
        } else if (std::memcmp(lpvInBuffer, &kWSARecvMsgGuid, sizeof(GUID)) == 0) {
            auto* outFn = reinterpret_cast<LPFN_WSARECVMSG*>(lpvOutBuffer);
            if (*outFn && *outFn != HookedWSARecvMsg) {
                g_TrueWSARecvMsg.store(*outFn, std::memory_order_release);
                *outFn = HookedWSARecvMsg;
            }
        }
    }
    return ret;
}

BOOL WSAAPI HookedWSAConnectByNameW(
    SOCKET s,
    LPWSTR nodename,
    LPWSTR servicename,
    LPDWORD LocalAddressLength,
    LPSOCKADDR LocalAddress,
    LPDWORD RemoteAddressLength,
    LPSOCKADDR RemoteAddress,
    const struct timeval* timeout,
    LPWSAOVERLAPPED Reserved) {
    BOOL ok = g_TrueWSAConnectByNameW(
        s,
        nodename,
        servicename,
        LocalAddressLength,
        LocalAddress,
        RemoteAddressLength,
        RemoteAddress,
        timeout,
        Reserved);
    if (ok && RemoteAddress && RemoteAddressLength) {
        std::lock_guard<std::mutex> lock(g_sockMapMutex);
        auto it = g_redirectedSockets.find(s);
        if (it != g_redirectedSockets.end()) {
            DWORD copyLen = (std::min)(*RemoteAddressLength, static_cast<DWORD>(it->second.origLen));
            std::memcpy(RemoteAddress, &it->second.origAddr, copyLen);
            *RemoteAddressLength = static_cast<DWORD>(it->second.origLen);
        }
    }
    return ok;
}

BOOL WSAAPI HookedWSAConnectByNameA(
    SOCKET s,
    LPCSTR nodename,
    LPCSTR servicename,
    LPDWORD LocalAddressLength,
    LPSOCKADDR LocalAddress,
    LPDWORD RemoteAddressLength,
    LPSOCKADDR RemoteAddress,
    const struct timeval* timeout,
    LPWSAOVERLAPPED Reserved) {
    BOOL ok = g_TrueWSAConnectByNameA(
        s,
        nodename,
        servicename,
        LocalAddressLength,
        LocalAddress,
        RemoteAddressLength,
        RemoteAddress,
        timeout,
        Reserved);
    if (ok && RemoteAddress && RemoteAddressLength) {
        std::lock_guard<std::mutex> lock(g_sockMapMutex);
        auto it = g_redirectedSockets.find(s);
        if (it != g_redirectedSockets.end()) {
            DWORD copyLen = (std::min)(*RemoteAddressLength, static_cast<DWORD>(it->second.origLen));
            std::memcpy(RemoteAddress, &it->second.origAddr, copyLen);
            *RemoteAddressLength = static_cast<DWORD>(it->second.origLen);
        }
    }
    return ok;
}

int WSAAPI HookedGetPeerName(SOCKET s, struct sockaddr* name, int* namelen) {
    int ret = g_TrueGetPeerName(s, name, namelen);
    if (ret == 0 && name && namelen) {
        std::lock_guard<std::mutex> lock(g_sockMapMutex);
        auto it = g_redirectedSockets.find(s);
        if (it != g_redirectedSockets.end()) {
            if (*namelen < it->second.origLen) {
                *namelen = it->second.origLen;
                WSASetLastError(WSAEFAULT);
                return SOCKET_ERROR;
            }
            std::memcpy(name, &it->second.origAddr, static_cast<size_t>(it->second.origLen));
            *namelen = it->second.origLen;
        }
    }
    return ret;
}

int WSAAPI HookedCloseSocket(SOCKET s) {
    {
        std::lock_guard<std::mutex> lock(g_sockMapMutex);
        g_redirectedSockets.erase(s);
        g_udpPeerMap.erase(s);
        g_udpPeerCount.store(g_udpPeerMap.size(), std::memory_order_release);
        for (auto it = g_pendingUdpRecvFrom.begin(); it != g_pendingUdpRecvFrom.end();) {
            if (it->second.socket == s) {
                it = g_pendingUdpRecvFrom.erase(it);
            } else {
                ++it;
            }
        }
    }
    return g_TrueCloseSocket(s);
}

int WSAAPI HookedSendTo(
    SOCKET s,
    const char* buf,
    int len,
    int flags,
    const struct sockaddr* to,
    int tolen) {
    sockaddr_storage bridgeAddr{};
    int bridgeLen = 0;
    if (to != nullptr && tolen > 0) {
        RedirectResult res = TryPrepareUdpRedirect(s, to, tolen, bridgeAddr, bridgeLen, false);
        if (res == RedirectResult::Redirected) {
            return g_TrueSendTo(s, buf, len, flags, reinterpret_cast<const sockaddr*>(&bridgeAddr), bridgeLen);
        }
        if (res == RedirectResult::Failed) {
            EmitUdpBlockedThrottled(to, tolen, "UDP redirect failed (fail-closed)");
            WSASetLastError(WSAECONNREFUSED);
            return SOCKET_ERROR;
        }
    }
    const char* blockReason = nullptr;
    if (ShouldBlockUdpTarget(to, tolen, &blockReason)) {
        // Fast-fail QUIC/UDP packets and emit throttled telemetry so Monitor shows TCP fallback
        EmitUdpBlockedThrottled(to, tolen, blockReason);
        WSASetLastError(WSAECONNREFUSED);
        return SOCKET_ERROR;
    }
    return g_TrueSendTo(s, buf, len, flags, to, tolen);
}

int WSAAPI HookedWSASendTo(
    SOCKET s,
    LPWSABUF lpBuffers,
    DWORD dwBufferCount,
    LPDWORD lpNumberOfBytesSent,
    DWORD dwFlags,
    const struct sockaddr* lpTo,
    int iTolen,
    LPWSAOVERLAPPED lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    sockaddr_storage bridgeAddr{};
    int bridgeLen = 0;
    if (lpTo != nullptr && iTolen > 0) {
        RedirectResult res = TryPrepareUdpRedirect(s, lpTo, iTolen, bridgeAddr, bridgeLen, false);
        if (res == RedirectResult::Redirected) {
            return g_TrueWSASendTo(
                s, lpBuffers, dwBufferCount, lpNumberOfBytesSent, dwFlags,
                reinterpret_cast<const sockaddr*>(&bridgeAddr), bridgeLen, lpOverlapped, lpCompletionRoutine);
        }
        if (res == RedirectResult::Failed) {
            EmitUdpBlockedThrottled(lpTo, iTolen, "UDP redirect failed (fail-closed)");
            WSASetLastError(WSAECONNREFUSED);
            return SOCKET_ERROR;
        }
    }
    const char* blockReason = nullptr;
    if (ShouldBlockUdpTarget(lpTo, iTolen, &blockReason)) {
        EmitUdpBlockedThrottled(lpTo, iTolen, blockReason);
        WSASetLastError(WSAECONNREFUSED);
        return SOCKET_ERROR;
    }
    return g_TrueWSASendTo(
        s,
        lpBuffers,
        dwBufferCount,
        lpNumberOfBytesSent,
        dwFlags,
        lpTo,
        iTolen,
        lpOverlapped,
        lpCompletionRoutine);
}

int WSAAPI HookedRecvFrom(SOCKET s, char* buf, int len, int flags, sockaddr* from, int* fromlen) {
    const int ret = g_TrueRecvFrom(s, buf, len, flags, from, fromlen);
    if (ret >= 0) {
        const int lastErr = WSAGetLastError();
        RewriteUdpFromIfBridge(s, from, fromlen);
        if (WSAGetLastError() != lastErr) {
            WSASetLastError(lastErr);
        }
    }
    return ret;
}

int WSAAPI HookedWSARecvFrom(
    SOCKET s,
    LPWSABUF lpBuffers,
    DWORD dwBufferCount,
    LPDWORD lpNumberOfBytesRecvd,
    LPDWORD lpFlags,
    sockaddr* lpFrom,
    LPINT lpFromlen,
    LPWSAOVERLAPPED lpOverlapped,
    LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine) {
    bool registered = false;
    uint64_t gen = 0;
    if (lpOverlapped && !lpCompletionRoutine && lpFrom && lpFromlen) {
        const uint64_t nowTick = GetTickCount64();
        gen = g_nextPendingRecvGen.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lock(g_sockMapMutex);
        if (g_pendingUdpRecvFrom.size() >= kMaxPendingUdpRecvFrom) {
            for (auto it = g_pendingUdpRecvFrom.begin(); it != g_pendingUdpRecvFrom.end(); ) {
                if ((nowTick - it->second.createdTick) > kPendingUdpRecvFromStaleMs) {
                    it = g_pendingUdpRecvFrom.erase(it);
                } else {
                    ++it;
                }
            }
        }
        if (g_pendingUdpRecvFrom.size() < kMaxPendingUdpRecvFrom) {
            g_pendingUdpRecvFrom[lpOverlapped] = {s, lpFrom, lpFromlen, *lpFromlen, nowTick, gen};
            registered = true;
        }
    }

    const int ret = g_TrueWSARecvFrom(
        s, lpBuffers, dwBufferCount, lpNumberOfBytesRecvd, lpFlags,
        lpFrom, lpFromlen, lpOverlapped, lpCompletionRoutine);
    if (ret == 0) {
        if (registered) {
            std::lock_guard<std::mutex> lock(g_sockMapMutex);
            auto it = g_pendingUdpRecvFrom.find(lpOverlapped);
            if (it != g_pendingUdpRecvFrom.end() && it->second.socket == s && it->second.generation == gen) {
                g_pendingUdpRecvFrom.erase(it);
            }
        }
        if (IsOverlappedSafeToTouchOnSyncReturn(lpOverlapped)) {
            RewriteUdpFromIfBridge(s, lpFrom, lpFromlen);
        }
    } else if (ret == SOCKET_ERROR) {
        const DWORD err = WSAGetLastError();
        if (err != WSA_IO_PENDING && registered) {
            std::lock_guard<std::mutex> lock(g_sockMapMutex);
            auto it = g_pendingUdpRecvFrom.find(lpOverlapped);
            if (it != g_pendingUdpRecvFrom.end() && it->second.socket == s && it->second.generation == gen) {
                g_pendingUdpRecvFrom.erase(it);
            }
        }
        WSASetLastError(err);
    }
    return ret;
}

BOOL WSAAPI HookedWSAGetOverlappedResult(
    SOCKET s,
    LPWSAOVERLAPPED lpOverlapped,
    LPDWORD lpcbTransfer,
    BOOL fWait,
    LPDWORD lpdwFlags) {
    const BOOL ok = g_TrueWSAGetOverlappedResult(s, lpOverlapped, lpcbTransfer, fWait, lpdwFlags);
    const DWORD err = ok ? 0 : WSAGetLastError();

    PendingUdpRecvFrom pending{};
    bool shouldRewrite = false;
    {
        std::lock_guard<std::mutex> lock(g_sockMapMutex);
        const auto it = g_pendingUdpRecvFrom.find(lpOverlapped);
        if (it == g_pendingUdpRecvFrom.end() || it->second.socket != s) {
            if (!ok) WSASetLastError(err);
            return ok;
        }
        if (ok) {
            pending = it->second;
            g_pendingUdpRecvFrom.erase(it);
            shouldRewrite = true;
        } else if (err != WSA_IO_INCOMPLETE) {
            g_pendingUdpRecvFrom.erase(it);
        }
    }

    if (shouldRewrite) {
        RewriteUdpFromIfBridge(pending.socket, pending.from, pending.fromLen, pending.maxFromLen);
    } else if (!ok) {
        WSASetLastError(err);
    }
    return ok;
}

} // namespace

bool InstallNetworkHooks() {
    static bool s_installed = false;
    if (s_installed) return true;
    if (!GetModuleHandleW(L"ws2_32.dll")) return false;

    MH_CreateHookApi(L"ws2_32", "connect", &HookedConnect, reinterpret_cast<LPVOID*>(&g_TrueConnect));
    MH_CreateHookApi(L"ws2_32", "WSAConnect", &HookedWSAConnect, reinterpret_cast<LPVOID*>(&g_TrueWSAConnect));
    MH_CreateHookApi(L"ws2_32", "WSAConnectByNameW", &HookedWSAConnectByNameW, reinterpret_cast<LPVOID*>(&g_TrueWSAConnectByNameW));
    MH_CreateHookApi(L"ws2_32", "WSAConnectByNameA", &HookedWSAConnectByNameA, reinterpret_cast<LPVOID*>(&g_TrueWSAConnectByNameA));
    MH_CreateHookApi(L"ws2_32", "WSAIoctl", &HookedWSAIoctl, reinterpret_cast<LPVOID*>(&g_TrueWSAIoctl));
    MH_CreateHookApi(L"ws2_32", "getpeername", &HookedGetPeerName, reinterpret_cast<LPVOID*>(&g_TrueGetPeerName));
    MH_CreateHookApi(L"ws2_32", "closesocket", &HookedCloseSocket, reinterpret_cast<LPVOID*>(&g_TrueCloseSocket));
    MH_CreateHookApi(L"ws2_32", "sendto", &HookedSendTo, reinterpret_cast<LPVOID*>(&g_TrueSendTo));
    MH_CreateHookApi(L"ws2_32", "WSASendTo", &HookedWSASendTo, reinterpret_cast<LPVOID*>(&g_TrueWSASendTo));
    MH_CreateHookApi(L"ws2_32", "recvfrom", &HookedRecvFrom, reinterpret_cast<LPVOID*>(&g_TrueRecvFrom));
    MH_CreateHookApi(L"ws2_32", "WSARecvFrom", &HookedWSARecvFrom, reinterpret_cast<LPVOID*>(&g_TrueWSARecvFrom));
    MH_CreateHookApi(L"ws2_32", "WSAGetOverlappedResult", &HookedWSAGetOverlappedResult, reinterpret_cast<LPVOID*>(&g_TrueWSAGetOverlappedResult));
    s_installed = true;
    return true;
}

} // namespace AppProxy::Hook
