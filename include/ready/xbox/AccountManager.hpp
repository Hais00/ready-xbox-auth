// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "CredentialStore.hpp"
#include "Identity.hpp"
#include "OAuth.hpp"
#include "XboxLive.hpp"

#include <memory>
#include <mutex>

namespace ready::xbox {
/// Microsoft sessions of the launcher's profiles. The refresh token is kept in the credential store and
/// the access token in memory. No result contains a token, an e-mail address or a Microsoft identifier.
/// Every method may be called from any thread. A sign-out never waits for the network.
class AccountManager {
public:
    AccountManager(ClientConfiguration client, std::shared_ptr<CredentialStore> store,
                   Transport transport = systemHTTPS, Clock clock = systemClock);
    ~AccountManager();
    AccountManager(const AccountManager&) = delete;
    AccountManager& operator=(const AccountManager&) = delete;

    /// {attempt, url, callbackScheme, expiresIn}. Replaces the profile's previous attempt.
    JSON begin(const std::string& profile);
    /// Uses the attempt, whatever the outcome, and connects the profile.
    JSON complete(const std::string& profile, const std::string& attempt, const std::string& callback,
                  const Cancelled& cancelled = {});
    /// Ends the profile's attempt. With its identifier it also undoes one that had just connected, when
    /// the person went back before the app could show it.
    void cancel(const std::string& profile, const std::string& attempt = {});

    /// Verifies the stored session, renewing it when it is about to expire or `renew` asks for it.
    /// `session_expired` and `account_changed` also delete it. Other failures keep it.
    JSON restore(const std::string& profile, bool renew = false, const Cancelled& cancelled = {});
    /// {stored, accountID, displayName} without the network. Also true for a session of another client ID,
    /// which this one cannot use but can remove.
    JSON stored(const std::string& profile);
    void signOut(const std::string& profile);

private:
    struct Profile;
    struct Record;

    std::shared_ptr<Profile> state(const std::string& profile);
    std::optional<Record> load(const std::string& profile, bool anyClient = false);
    void save(const std::string& profile, const Record& record);
    static void forget(Profile& entry);
    void discard(const std::string& profile, Profile& entry);
    JSON describe(const Profile& entry) const;

    ClientConfiguration client_;
    std::shared_ptr<CredentialStore> store_;
    Transport transport_;
    Clock clock_;
    IdentityVerifier identities_;
    /// Guards the profiles and every use of the store. Never held during a request.
    std::mutex mutex_;
    std::map<std::string, std::shared_ptr<Profile>> profiles_;
};
}
