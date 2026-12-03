#pragma once

#include "SharedLayout.g.h"

namespace AppProxy::IPC {

inline bool IsFakeIpv4HostOrder(uint32_t ipHostOrder) {
    return (ipHostOrder & kFakeIpMask) == kFakeIpMaskPrefix;
}

inline bool IsFakeIpv6Bytes(const uint8_t addr16[16], uint32_t* outFakeIpHostOrder = nullptr) {
    // Prefix: fd98:0018:0000:0000:0000:0000:<32-bit fakeIpHostOrder>
    for (int i = 0; i < 12; ++i) {
        if (addr16[i] != kFakeIpv6Prefix[i]) {
            return false;
        }
    }
    uint32_t ipHost = (static_cast<uint32_t>(addr16[12]) << 24) |
                      (static_cast<uint32_t>(addr16[13]) << 16) |
                      (static_cast<uint32_t>(addr16[14]) << 8) |
                      static_cast<uint32_t>(addr16[15]);
    if (!IsFakeIpv4HostOrder(ipHost)) {
        return false;
    }
    if (outFakeIpHostOrder) {
        *outFakeIpHostOrder = ipHost;
    }
    return true;
}

} // namespace AppProxy::IPC
