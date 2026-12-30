// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Common.hpp"

#include <cstdint>
#include <string>

namespace ready::xbox {

struct MinecraftSession {
    bool available = false;
    bool ownsJava = false;
    bool hasProfile = false;
    std::string reason{};
    std::string uuid{};
    std::string username{};
    std::string xuid{};
    std::string accessToken{};
    std::int64_t expiresAt = 0;

    JSON statusJSON(std::int64_t now) const;
    JSON launchCredentialsJSON(std::int64_t now) const;
    void clearSecret();
};

/// Exchanges an Xbox Live RPS ticket (already `d=`-prefixed if delegated) for an XSTS token targeting
/// `rp://api.minecraftservices.com/`, logs into Minecraft Services, checks Java entitlements and reads
/// the player profile. Only cancellation throws.
MinecraftSession authenticateMinecraftFromTicket(const std::string& rpsTicket,
                                                 const std::string& xuidHint,
                                                 const Transport& transport,
                                                 const Clock& clock,
                                                 const Cancelled& cancelled = {});

}  // namespace ready::xbox
