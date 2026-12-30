// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "Common.hpp"

#include <map>
#include <optional>

namespace ready::xbox {
class CredentialStore {
public:
    virtual ~CredentialStore() = default;
    virtual std::optional<std::string> load(const std::string& account) = 0;
    virtual void save(const std::string& account, const std::string& secret) = 0;
    /// Nothing stored is a success.
    virtual void remove(const std::string& account) = 0;
};

class MemoryStore final : public CredentialStore {
public:
    std::optional<std::string> load(const std::string& account) override;
    void save(const std::string& account, const std::string& secret) override;
    void remove(const std::string& account) override;

private:
    std::map<std::string, std::string> values_;
};

/// Generic passwords of one service. A signed app uses its own data protection keychain, bound to this
/// Mac. A build without that entitlement uses the login keychain. No call ever shows a dialog.
/// Throws `credential_storage_locked` or `credential_storage_unavailable`.
class KeychainStore final : public CredentialStore {
public:
    explicit KeychainStore(std::string service);
    std::optional<std::string> load(const std::string& account) override;
    void save(const std::string& account, const std::string& secret) override;
    void remove(const std::string& account) override;

private:
    std::string service_;
};
}
