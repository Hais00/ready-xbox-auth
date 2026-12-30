// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Common.hpp"

namespace ready::xbox {
/// A public desktop client registered with Microsoft. It has no secret.
struct ClientConfiguration {
    std::string clientID;
    /// Registered for "iOS / macOS" as msauth.<bundle ID>://auth, or any reverse-domain scheme.
    std::string redirectURI;
    /// Also ask for the Xbox Live sign-in scopes.
    bool xboxLive = true;

    /// `oauth_configuration_required` without a client, `oauth_configuration_invalid` for a bad one.
    void validate() const;
    std::string scopes() const;
    std::string callbackScheme() const;
};

/// One-time values of one authorization request.
struct Challenge {
    std::string state;
    std::string nonce;
    std::string verifier;

    static Challenge make();
};

struct TokenSet {
    std::string accessToken;
    std::string refreshToken;
    std::string identityToken;
    std::int64_t expiresAt = 0;
};

std::string authorizationURL(const ClientConfiguration& client, const Challenge& challenge);

/// The code in the redirect that answers `challenge`. Throws `access_denied`, `authorization_rejected`,
/// `oauth_configuration_invalid`, `service_unavailable` or `invalid_callback`.
std::string authorizationCode(const ClientConfiguration& client, const Challenge& challenge,
                              std::string_view callback);

TokenSet redeemCode(const ClientConfiguration& client, const Challenge& challenge, const std::string& code,
                    const Transport& transport, const Clock& clock, const Cancelled& cancelled = {});

/// Throws `session_expired` when Microsoft asks for a new interactive sign-in.
TokenSet renewTokens(const ClientConfiguration& client, const std::string& refreshToken,
                     const Transport& transport, const Clock& clock, const Cancelled& cancelled = {});
}
