#pragma once

#include "HookContext.h"
#include <cstdint>
#include <string>

namespace AppProxy::Hook {

class SharedBridgeClient {
public:
    static bool EnsureConnected();
    static bool GetBridgePorts(uint16_t& outPortV4, uint16_t& outPortV6);
    static bool GetBridgeUdpPorts(uint16_t& outUdpPortV4, uint16_t& outUdpPortV6);
    static uint32_t GetEffectiveFlags();
    static uint32_t GetLiveFlagsNoConnect();

    // Returns Fake-IPv4 in host byte order (0 on failure)
    static uint32_t AllocateOrGetFakeIp(const char* domain);

    // Writes a NAT entry before a redirected connect or datagram send.
    static bool RegisterNatMapping(
        uint16_t localPortHostOrder,
        uint8_t ipFamily,
        const sockaddr* origAddr,
        uint8_t protocol = IPC::NAT_PROTO_TCP);

    // Async Named Pipe log queue
    static void StartLogWorker();
    static void EmitLogEvent(const char* eventType, const std::string& message);
    static void Shutdown(bool processTerminating);
};

} // namespace AppProxy::Hook
