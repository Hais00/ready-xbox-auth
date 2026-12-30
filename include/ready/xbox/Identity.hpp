// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Common.hpp"

#include <mutex>

namespace ready::xbox {
struct Identity {
    /// Tenant and pairwise subject. Stable for one account and one client ID.
    std::string subject;
    /// The account's own name. Only for display, may be empty.
    std::string name;
};

/// Checks Microsoft ID tokens of personal accounts: RS256 signature, issuer, audience, lifetime, nonce.
class IdentityVerifier {
public:
    IdentityVerifier(Transport transport, Clock clock);

    /// An empty nonce is for a renewed session, whose token does not have to repeat it.
    Identity verify(const std::string& token, const std::string& clientID, const std::string& nonce,
                    const Cancelled& cancelled = {});

private:
    JSON key(const std::string& id, const Cancelled& cancelled);

    Transport transport_;
    Clock clock_;
    std::mutex mutex_;
    JSON keys_ = JSON::array();
    std::int64_t keysExpire_ = 0;
};
}
