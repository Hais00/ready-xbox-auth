// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "CredentialStore.hpp"
#include "Identity.hpp"
#include "LiveAuth.hpp"
#include "MinecraftAuth.hpp"
#include "OAuth.hpp"
#include "XboxLive.hpp"
#include "XboxStoreInstall.hpp"

#include <memory>
#include <mutex>

namespace ready::xbox {
/// Microsoft sessions of the launcher's profiles. Supports both public Entra OAuth (when `clientID`
/// is non-empty) and Windows TokenBroker sign-in + Microsoft Store library sync (when `clientID` is
/// empty). Persistent tokens stay in the credential store; short-lived tickets stay in memory. No
/// result contains a token, PUID, e-mail address or Microsoft identifier. Every method may be called
/// from any thread. A sign-out never waits for the network and keeps the device registration.
class AccountManager {
public:
    AccountManager(ClientConfiguration client, std::shared_ptr<CredentialStore> store,
                   Transport transport = systemHTTPS, Clock clock = systemClock,
                   RangeDownloader rangeDownloader = systemHTTPSRange);
    ~AccountManager();
    AccountManager(const AccountManager&) = delete;
    AccountManager& operator=(const AccountManager&) = delete;

    /// OAuth: {attempt, url, callbackScheme, expiresIn}.
    /// TokenBroker: {attempt, mode: "token_broker", url, callbackScheme: "", headers, userAgent, expiresIn}.
    JSON begin(const std::string& profile);
    /// OAuth: consumes the attempt and connects the profile using `callbackOrData` as redirect URL.
    /// TokenBroker: exchanges `DAProperty` JSON; returns {status: "continue", attempt, mode, url, expiresIn}
    /// for step-2 inlineauthurl, or the connected account JSON (+ status: "connected").
    JSON complete(const std::string& profile, const std::string& attempt, const std::string& callbackOrData,
                  const Cancelled& cancelled = {});
    /// Ends the profile's attempt. With its identifier it also undoes one that had just connected, when
    /// the person went back before the app could show it.
    void cancel(const std::string& profile, const std::string& attempt = {});

    /// Verifies the stored session, renewing it when it is about to expire or `renew` asks for it.
    /// `session_expired` and `account_changed` also delete it. Other failures keep it.
    JSON restore(const std::string& profile, bool renew = false, const Cancelled& cancelled = {});
    /// Fetches purchased / Play Anywhere / Game Pass PC games as Ready Game JSON records.
    /// Requires a TokenBroker session (`clientID` empty).
    JSON library(const std::string& profile, const std::string& market = "US",
                 const std::string& language = "en-US", const Cancelled& cancelled = {});
    /// Checks Minecraft Java ownership and profile using the profile's TokenBroker session. No token returned.
    JSON minecraftStatus(const std::string& profile, bool renew = false, const Cancelled& cancelled = {});
    /// Returns short-lived Minecraft Java launch credentials strictly for spawning the local game JVM.
    JSON minecraftLaunchCredentials(const std::string& profile, const Cancelled& cancelled = {});
    /// Builds a verified Microsoft Store MSIXVC install plan for ReadyDownloads.
    JSON installPlan(const std::string& profile, const std::string& productID,
                     const std::string& market = "US", const Cancelled& cancelled = {});
    /// Streams, XTS-decrypts, and installs/delta-updates a Microsoft Store MSIXVC package.
    JSON installPackage(const std::string& profile, const std::string& productID,
                        const std::string& installDir, const std::string& market = "US",
                        const Cancelled& cancelled = {}, const InstallProgress& progress = {});
    /// Checks GetBasePackage for newer versions across installed markers.
    JSON checkUpdates(const std::string& profile, const JSON& installs, const Cancelled& cancelled = {});
    /// {stored, accountID, displayName} without the network. Also true for a session of another client ID,
    /// which this one cannot use but can remove.
    JSON stored(const std::string& profile);
    void signOut(const std::string& profile);

private:
    struct Profile;
    struct Record;
    struct TokenBrokerRecord;

    bool isTokenBroker() const { return client_.clientID.empty(); }
    std::shared_ptr<Profile> state(const std::string& profile);
    std::optional<Record> load(const std::string& profile, bool anyClient = false);
    std::optional<TokenBrokerRecord> loadTokenBroker(const std::string& profile);
    void save(const std::string& profile, const Record& record);
    void saveTokenBroker(const std::string& profile, const TokenBrokerRecord& record);
    static void forget(Profile& entry);
    void discard(const std::string& profile, Profile& entry);
    JSON describe(const Profile& entry) const;
    LegacyToken ensureDeviceLocked(const Cancelled& cancelled, bool forceReauth = false);
    MinecraftSession resolveMinecraft(const std::string& profile, bool renew, const Cancelled& cancelled);

    ClientConfiguration client_;
    std::shared_ptr<CredentialStore> store_;
    Transport transport_;
    Clock clock_;
    RangeDownloader rangeDownloader_;
    IdentityVerifier identities_;
    /// Guards the profiles and every use of the store. Never held during a request.
    std::mutex mutex_;
    std::map<std::string, std::shared_ptr<Profile>> profiles_;
};
}
