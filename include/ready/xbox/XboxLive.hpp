// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Common.hpp"

namespace ready::xbox {
/// Whether Xbox Live accepts this account from this client. Independent of the Microsoft sign-in.
struct XboxAccess {
    bool available = false;
    /// not_requested, not_authorized, no_xbox_account, region_unavailable, adult_verification_required,
    /// child_account or service_unavailable. Empty when available.
    std::string reason;
    std::string gamertag;
    std::string xuid;
};

/// Only cancellation throws.
XboxAccess requestXboxAccess(const std::string& accessToken, const Transport& transport,
                             const Cancelled& cancelled = {});

/// Authenticates with Xbox Live using an RPS ticket already prefixed as needed (`d=` for delegated
/// tickets, raw for plain compact tickets) and fetches XUID + gamertag from profile.xboxlive.com.
/// Only cancellation throws.
XboxAccess requestXboxAccessFromTicket(const std::string& rpsTicket, const Transport& transport,
                                       const Cancelled& cancelled = {});
}
