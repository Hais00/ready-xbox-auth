// SPDX-License-Identifier: GPL-3.0-only
// The two storage tiers, a persistent one for the session and one in memory for short-lived tokens, follow
// Xodus crates/xodus/src/tokens/manager.rs, commit 75c6fe755b245cfdb31086697c0d188e855c969a.
// Copyright (C) the Xodus contributors. Modified in 2026 for Ready: dual-mode session management
// supporting both public Entra OAuth (non-empty clientID) and Windows TokenBroker sign-in + Microsoft
// Store library sync (empty clientID).
#include <ready/xbox/AccountManager.hpp>
#include <ready/xbox/StoreLibrary.hpp>

#include <algorithm>
#include <cctype>
#include <chrono>

namespace ready::xbox {
namespace {
constexpr std::int64_t attemptLifetime = 600;
constexpr std::int64_t renewalMargin = 300;
constexpr std::int64_t tokenBrokerCacheSeconds = 3600;

struct Attempt {
    std::string id;
    bool tokenBroker = false;
    bool finish = false;
    Challenge challenge;
    std::int64_t deadline = 0;
};

[[noreturn]] void throwCancelled() {
    throw Error("cancelled", "The request was cancelled");
}

bool validProfile(std::string_view profile) {
    return isVisible(profile, 128);
}

std::string accountID(const std::string& subject) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string text;
    for (const unsigned char byte : sha256("ready-xbox-account\n" + subject).substr(0, 16)) {
        text += digits[byte >> 4];
        text += digits[byte & 15];
    }
    return text;
}

std::optional<LegacyToken> findPassportTBToken(const std::vector<LiveIssuedToken>& tokens) {
    for (const auto& token : tokens) {
        if (token.tokenType == "urn:passport:legacy" && !token.legacy.tokenXML.empty() &&
            (token.legacy.keyName == kPassportTBScope || token.address == kPassportTBScope)) {
            return token.legacy;
        }
    }
    for (const auto& token : tokens) {
        if (token.tokenType == "urn:passport:legacy" && !token.legacy.tokenXML.empty()) {
            return token.legacy;
        }
    }
    return std::nullopt;
}

// Serializes CredentialStore accesses with AccountManager::mutex_ without holding the mutex across HTTP.
class SynchronizedStore final : public CredentialStore {
public:
    SynchronizedStore(std::mutex& mutex, CredentialStore& inner) : mutex_(mutex), inner_(inner) {}

    std::optional<std::string> load(const std::string& account) override {
        std::lock_guard lock(mutex_);
        return inner_.load(account);
    }
    void save(const std::string& account, const std::string& secret) override {
        std::lock_guard lock(mutex_);
        inner_.save(account, secret);
    }
    void remove(const std::string& account) override {
        std::lock_guard lock(mutex_);
        inner_.remove(account);
    }

private:
    std::mutex& mutex_;
    CredentialStore& inner_;
};
}  // namespace

struct AccountManager::Record {
    std::string subject;
    std::string name;
    std::string gamertag;
    std::string refreshToken;

    std::string label() const { return gamertag.empty() ? name : gamertag; }
};

struct AccountManager::TokenBrokerRecord {
    std::string puid;
    std::string username;
    std::string gamertag;
    std::string xuid;
    LegacyToken userToken;

    // Never return the e-mail address in UI display names.
    std::string label() const { return gamertag.empty() ? "Microsoft" : gamertag; }
};

struct AccountManager::Profile {
    /// One exchange with Microsoft at a time. A refresh token must not be used by two of them.
    std::timed_mutex exchange;

    // The rest is guarded by AccountManager::mutex_.
    std::optional<Attempt> attempt;
    /// The attempt that stored the current session, until a renewal.
    std::string connectedBy;
    std::uint64_t attempts = 0;
    std::uint64_t signOuts = 0;
    std::string accountID;
    std::string displayName;
    std::string accessToken;
    bool tokenBrokerActive = false;
    std::int64_t expiresAt = 0;
    XboxAccess xbox;
    MinecraftSession minecraft;
};

namespace {
std::unique_lock<std::timed_mutex> waitForExchange(std::timed_mutex& mutex, const Cancelled& cancelled) {
    std::unique_lock lock(mutex, std::defer_lock);
    while (!lock.try_lock_for(std::chrono::milliseconds(50))) {
        if (cancelled && cancelled()) {
            throwCancelled();
        }
    }
    return lock;
}
}  // namespace

AccountManager::AccountManager(ClientConfiguration client, std::shared_ptr<CredentialStore> store,
                               Transport transport, Clock clock, RangeDownloader rangeDownloader)
    : client_(std::move(client)), store_(std::move(store)), transport_(transport), clock_(clock),
      rangeDownloader_(std::move(rangeDownloader)),
      identities_(std::move(transport), std::move(clock)) {
    // Microsoft writes the audience in lower case.
    for (auto& character : client_.clientID) {
        character = static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
    }
}

AccountManager::~AccountManager() {
    for (auto& [name, entry] : profiles_) {
        wipe(entry->accessToken);
        entry->minecraft.clearSecret();
    }
}

std::shared_ptr<AccountManager::Profile> AccountManager::state(const std::string& profile) {
    if (!validProfile(profile)) {
        throw Error("invalid_request", "Invalid profile");
    }
    std::lock_guard lock(mutex_);
    auto& entry = profiles_[profile];
    if (!entry) {
        entry = std::make_shared<Profile>();
    }
    return entry;
}

/// A record of another profile or client ID is not a session of this one. It is left alone: Ready may
/// have been started once with another client.
std::optional<AccountManager::Record> AccountManager::load(const std::string& profile, bool anyClient) {
    auto secret = store_->load(profile);
    if (!secret) {
        return std::nullopt;
    }
    const auto value = JSON::parse(*secret, nullptr, false);
    wipe(*secret);
    Record record{stringField(value, "subject"), stringField(value, "name"), stringField(value, "gamertag"),
                  stringField(value, "refreshToken")};
    const bool valid = value.is_object() && value.contains("version") && value.at("version") == 1 &&
        stringField(value, "profile") == profile &&
        (anyClient || stringField(value, "clientID") == client_.clientID) &&
        isVisible(record.subject, 512) && isVisible(record.refreshToken, 16384);
    return valid ? std::optional(std::move(record)) : std::nullopt;
}

std::optional<AccountManager::TokenBrokerRecord> AccountManager::loadTokenBroker(const std::string& profile) {
    auto secret = store_->load(profile);
    if (!secret) {
        return std::nullopt;
    }
    const auto value = JSON::parse(*secret, nullptr, false);
    wipe(*secret);
    if (!value.is_object() || !value.contains("version") || value.at("version") != 2 ||
        stringField(value, "mode") != "token_broker" || stringField(value, "profile") != profile) {
        return std::nullopt;
    }
    const auto tokenJSON = value.find("userToken");
    if (tokenJSON == value.end() || !tokenJSON->is_object()) {
        return std::nullopt;
    }
    TokenBrokerRecord record{
        stringField(value, "puid"),
        stringField(value, "username"),
        stringField(value, "gamertag"),
        stringField(value, "xuid"),
        LegacyToken::fromJSON(*tokenJSON),
    };
    if (record.puid.empty() || record.username.empty() || record.userToken.tokenXML.empty()) {
        return std::nullopt;
    }
    return record;
}

void AccountManager::save(const std::string& profile, const Record& record) {
    auto secret = JSON{
        {"version", 1}, {"profile", profile}, {"clientID", client_.clientID}, {"subject", record.subject},
        {"name", record.name}, {"gamertag", record.gamertag}, {"refreshToken", record.refreshToken},
    }.dump(-1, ' ', false, JSON::error_handler_t::replace);
    try {
        store_->save(profile, secret);
    } catch (...) {
        wipe(secret);
        throw;
    }
    wipe(secret);
}

void AccountManager::saveTokenBroker(const std::string& profile, const TokenBrokerRecord& record) {
    auto secret = JSON{
        {"version", 2},
        {"mode", "token_broker"},
        {"profile", profile},
        {"puid", record.puid},
        {"username", record.username},
        {"gamertag", record.gamertag},
        {"xuid", record.xuid},
        {"userToken", record.userToken.toJSON()},
    }.dump(-1, ' ', false, JSON::error_handler_t::replace);
    try {
        store_->save(profile, secret);
    } catch (...) {
        wipe(secret);
        throw;
    }
    wipe(secret);
}

void AccountManager::discard(const std::string& profile, Profile& entry) {
    forget(entry);
    store_->remove(profile);
}

void AccountManager::forget(Profile& entry) {
    wipe(entry.accessToken);
    entry.minecraft.clearSecret();
    entry.minecraft = {};
    entry.tokenBrokerActive = false;
    entry.connectedBy.clear();
    entry.accountID.clear();
    entry.displayName.clear();
    entry.expiresAt = 0;
    entry.xbox = {};
}

JSON AccountManager::describe(const Profile& entry) const {
    JSON xbox{{"status", entry.xbox.available ? "available" : "unavailable"}};
    if (entry.xbox.available) {
        xbox["gamertag"] = entry.xbox.gamertag;
    } else {
        xbox["reason"] = entry.xbox.reason;
    }
    JSON out{
        {"accountID", entry.accountID},
        {"displayName", entry.displayName},
        {"expiresIn", std::max<std::int64_t>(0, entry.expiresAt - clock_())},
        {"xbox", std::move(xbox)},
    };
    if (entry.tokenBrokerActive) {
        out["mode"] = "token_broker";
    }
    return out;
}

LegacyToken AccountManager::ensureDeviceLocked(const Cancelled& cancelled, bool forceReauth) {
    SynchronizedStore synced(mutex_, *store_);
    return ensureDeviceToken(synced, transport_, clock_, cancelled, forceReauth);
}

JSON AccountManager::begin(const std::string& profile) {
    const auto entry = state(profile);
    if (isTokenBroker()) {
        Attempt attempt{randomToken(), true, false, {}, clock_() + attemptLifetime};
        JSON result{
            {"attempt", attempt.id},
            {"mode", "token_broker"},
            {"url", tokenBrokerLoginURL()},
            {"callbackScheme", ""},
            {"headers", tokenBrokerLoginHeaders()},
            {"userAgent", std::string(kTokenBrokerUserAgent)},
            {"expiresIn", attemptLifetime},
        };
        std::lock_guard lock(mutex_);
        (void)store_->load(profile);  // Verify keychain accessibility before opening WebView.
        ++entry->attempts;
        entry->attempt = std::move(attempt);
        return result;
    }

    client_.validate();
    Attempt attempt{randomToken(), false, false, Challenge::make(), clock_() + attemptLifetime};
    JSON result{{"attempt", attempt.id}, {"url", authorizationURL(client_, attempt.challenge)},
                {"callbackScheme", client_.callbackScheme()}, {"expiresIn", attemptLifetime}};
    std::lock_guard lock(mutex_);
    load(profile);  // A keychain that refuses this app says so before the page opens.
    ++entry->attempts;
    entry->attempt = std::move(attempt);
    return result;
}

void AccountManager::cancel(const std::string& profile, const std::string& attempt) {
    const auto entry = state(profile);
    std::lock_guard lock(mutex_);
    ++entry->attempts;
    entry->attempt.reset();
    if (!attempt.empty() && equalSecrets(entry->connectedBy, attempt)) {
        discard(profile, *entry);
    }
}

JSON AccountManager::complete(const std::string& profile, const std::string& attemptID,
                              const std::string& callbackOrData, const Cancelled& cancelled) {
    const auto entry = state(profile);
    std::optional<Attempt> attempt;
    std::uint64_t attempts, signOuts;
    {
        std::lock_guard lock(mutex_);
        if (!entry->attempt || !equalSecrets(entry->attempt->id, attemptID)) {
            throw Error("authorization_expired", "This sign-in is no longer active");
        }
        attempt = std::exchange(entry->attempt, std::nullopt);
        attempts = entry->attempts;
        signOuts = entry->signOuts;
    }
    if (clock_() >= attempt->deadline) {
        throw Error("authorization_expired", "This sign-in is no longer active");
    }

    if (attempt->tokenBroker) {
        const JSON payload = parseObject(callbackOrData);
        const DAProperty da = DAProperty::fromJSON(payload);
        const auto exchange = waitForExchange(entry->exchange, cancelled);
        const LegacyToken deviceToken = ensureDeviceLocked(cancelled);

        LegacyToken daLegacy;
        daLegacy.tokenXML = da.daToken;
        daLegacy.lifetime.created = da.daStartTime;
        daLegacy.lifetime.expires = da.daExpires;
        std::vector<std::pair<std::string, bool>> scopes = {{std::string(kTokenBrokerUserAuthScope), true}};
        if (attempt->finish) {
            scopes.emplace_back(std::string(kPassportTBScope), false);
        }
        const auto outcome = exchangeUserToken(
            daLegacy, da.username, deviceToken, da.stsInlineFlowToken, {},
            kTokenBrokerClientID, scopes, transport_, clock_, cancelled);
        if (outcome.isFault) {
            if (!attempt->finish && !outcome.inlineAuthURL.empty() &&
                isAllowedInlineAuthURL(outcome.inlineAuthURL)) {
                std::lock_guard lock(mutex_);
                if (entry->attempts != attempts || entry->signOuts != signOuts || (cancelled && cancelled())) {
                    throwCancelled();
                }
                attempt->finish = true;
                entry->attempt = std::move(attempt);
                const std::int64_t remaining = std::max<std::int64_t>(0, entry->attempt->deadline - clock_());
                return {
                    {"status", "continue"},
                    {"attempt", attemptID},
                    {"mode", "token_broker"},
                    {"url", outcome.inlineAuthURL},
                    {"expiresIn", remaining},
                };
            }
            throw Error("authorization_rejected", "Microsoft refused the sign-in");
        }

        auto tbToken = findPassportTBToken(outcome.tokens);
        if (!tbToken) {
            throw Error("invalid_response", "Microsoft did not return a persistent session token");
        }

        XboxAccess xbox{false, "not_requested", {}, {}};
        if (client_.xboxLive) {
            try {
                const auto [compactTicket, rpsTicket] =
                    requestXboxLiveTicket(*tbToken, da.username, deviceToken, transport_, clock_, cancelled);
                (void)compactTicket;
                xbox = requestXboxAccessFromTicket(rpsTicket, transport_, cancelled);
            } catch (const Error& err) {
                if (err.code == "cancelled") throw;
                xbox = {false, "service_unavailable", {}, {}};
            }
        }

        std::lock_guard lock(mutex_);
        if (entry->attempts != attempts || entry->signOuts != signOuts || (cancelled && cancelled())) {
            throwCancelled();
        }
        TokenBrokerRecord record{da.puid, da.username, xbox.gamertag, xbox.xuid, std::move(*tbToken)};
        saveTokenBroker(profile, record);
        wipe(record.userToken.tokenXML);
        wipe(entry->accessToken);
        entry->tokenBrokerActive = true;
        entry->accountID = accountID("tb:" + record.puid);
        entry->displayName = record.label();
        const std::int64_t parsedExpiry = parseISO8601(record.userToken.lifetime.expires);
        entry->expiresAt = parsedExpiry > 0 ? parsedExpiry : clock_() + tokenBrokerCacheSeconds;
        entry->xbox = std::move(xbox);
        entry->connectedBy = attemptID;
        JSON result = describe(*entry);
        result["status"] = "connected";
        return result;
    }

    const auto code = authorizationCode(client_, attempt->challenge, callbackOrData);
    const auto exchange = waitForExchange(entry->exchange, cancelled);
    auto tokens = redeemCode(client_, attempt->challenge, code, transport_, clock_, cancelled);
    if (tokens.refreshToken.empty()) {
        throw Error("invalid_response", "Microsoft returned an invalid session");
    }
    const auto identity = identities_.verify(tokens.identityToken, client_.clientID, attempt->challenge.nonce, cancelled);
    auto xbox = client_.xboxLive ? requestXboxAccess(tokens.accessToken, transport_, cancelled)
                                 : XboxAccess{false, "not_requested", {}, {}};

    std::lock_guard lock(mutex_);
    // The person went back, started again or signed out meanwhile.
    if (entry->attempts != attempts || entry->signOuts != signOuts || (cancelled && cancelled())) {
        throwCancelled();
    }
    Record record{identity.subject, identity.name, xbox.gamertag, std::move(tokens.refreshToken)};
    save(profile, record);
    wipe(record.refreshToken);
    wipe(entry->accessToken);
    entry->tokenBrokerActive = false;
    entry->accountID = accountID(record.subject);
    entry->displayName = record.label();
    entry->accessToken = std::move(tokens.accessToken);
    entry->expiresAt = tokens.expiresAt;
    entry->xbox = std::move(xbox);
    entry->connectedBy = attemptID;
    return describe(*entry);
}

JSON AccountManager::restore(const std::string& profile, bool renew, const Cancelled& cancelled) {
    const auto entry = state(profile);
    const auto exchange = waitForExchange(entry->exchange, cancelled);

    if (isTokenBroker()) {
        std::optional<TokenBrokerRecord> record;
        std::uint64_t signOuts;
        {
            std::lock_guard lock(mutex_);
            signOuts = entry->signOuts;
            const bool current = !renew && entry->tokenBrokerActive && entry->expiresAt - renewalMargin > clock_();
            const bool answered = entry->xbox.available ||
                (!entry->xbox.reason.empty() && entry->xbox.reason != "service_unavailable");
            if (current && answered) {
                return describe(*entry);
            }
            record = loadTokenBroker(profile);
            if (!record) {
                forget(*entry);
                throw Error("not_signed_in", "No Microsoft account is connected to this profile");
            }
        }

        LegacyToken deviceToken;
        XboxAccess xbox{false, "not_requested", {}, {}};
        try {
            deviceToken = ensureDeviceLocked(cancelled, renew);
            if (client_.xboxLive) {
                const auto [compactTicket, rpsTicket] =
                    requestXboxLiveTicket(record->userToken, record->username, deviceToken,
                                          transport_, clock_, cancelled);
                (void)compactTicket;
                xbox = requestXboxAccessFromTicket(rpsTicket, transport_, cancelled);
            }
        } catch (const Error& error) {
            if (error.code == "session_expired") {
                std::lock_guard lock(mutex_);
                if (entry->signOuts == signOuts) {
                    discard(profile, *entry);
                }
            }
            throw;
        }

        std::lock_guard lock(mutex_);
        if (entry->signOuts != signOuts) {
            throwCancelled();
        }
        if (xbox.reason != "service_unavailable" &&
            (record->gamertag != xbox.gamertag || record->xuid != xbox.xuid)) {
            record->gamertag = xbox.gamertag;
            record->xuid = xbox.xuid;
            saveTokenBroker(profile, *record);
        }
        entry->tokenBrokerActive = true;
        entry->accountID = accountID("tb:" + record->puid);
        entry->displayName = record->label();
        const std::int64_t parsedExpiry = parseISO8601(record->userToken.lifetime.expires);
        entry->expiresAt = parsedExpiry > 0 ? parsedExpiry : clock_() + tokenBrokerCacheSeconds;
        entry->xbox = std::move(xbox);
        wipe(record->userToken.tokenXML);
        return describe(*entry);
    }

    client_.validate();
    std::optional<Record> record;
    std::string accessToken;
    std::uint64_t signOuts;
    {
        std::lock_guard lock(mutex_);
        signOuts = entry->signOuts;
        const bool current = !renew && !entry->accessToken.empty() && entry->expiresAt - renewalMargin > clock_();
        const bool answered = entry->xbox.available ||
            (!entry->xbox.reason.empty() && entry->xbox.reason != "service_unavailable");
        if (current && answered) {
            return describe(*entry);
        }
        record = load(profile);
        if (!record) {
            forget(*entry);
            throw Error("not_signed_in", "No Microsoft account is connected to this profile");
        }
        if (current) {
            accessToken = entry->accessToken;
        }
    }

    if (accessToken.empty()) {
        TokenSet tokens;
        try {
            tokens = renewTokens(client_, record->refreshToken, transport_, clock_, cancelled);
            if (!tokens.identityToken.empty()) {
                const auto identity = identities_.verify(tokens.identityToken, client_.clientID, {}, cancelled);
                if (identity.subject != record->subject) {
                    throw Error("account_changed", "The session belongs to another Microsoft account");
                }
                record->name = identity.name;
            }
        } catch (const Error& error) {
            if (error.code == "session_expired" || error.code == "account_changed") {
                std::lock_guard lock(mutex_);
                if (entry->signOuts == signOuts) {
                    discard(profile, *entry);
                }
            }
            throw;
        }
        // Keep the new refresh token before anything else can fail.
        std::lock_guard lock(mutex_);
        if (entry->signOuts != signOuts) {
            throwCancelled();
        }
        if (!tokens.refreshToken.empty()) {
            wipe(record->refreshToken);
            record->refreshToken = std::move(tokens.refreshToken);
        }
        save(profile, *record);
        entry->connectedBy.clear();
        wipe(entry->accessToken);
        entry->tokenBrokerActive = false;
        entry->accessToken = std::move(tokens.accessToken);
        entry->expiresAt = tokens.expiresAt;
        entry->accountID = accountID(record->subject);
        entry->displayName = record->label();
        accessToken = entry->accessToken;
    }

    auto xbox = client_.xboxLive ? requestXboxAccess(accessToken, transport_, cancelled)
                                 : XboxAccess{false, "not_requested", {}, {}};
    wipe(accessToken);
    std::lock_guard lock(mutex_);
    if (entry->signOuts != signOuts) {
        throwCancelled();
    }
    // An outage of Xbox Live does not take the known gamertag away.
    if (xbox.reason != "service_unavailable" && record->gamertag != xbox.gamertag) {
        record->gamertag = xbox.gamertag;
        save(profile, *record);
    }
    entry->displayName = record->label();
    entry->xbox = std::move(xbox);
    wipe(record->refreshToken);
    return describe(*entry);
}

JSON AccountManager::library(const std::string& profile, const std::string& market,
                             const std::string& language, const Cancelled& cancelled) {
    if (!isTokenBroker()) {
        throw Error("unsupported_operation", "Microsoft Store library requires TokenBroker sign-in");
    }
    const auto entry = state(profile);
    const auto exchange = waitForExchange(entry->exchange, cancelled);
    std::optional<TokenBrokerRecord> record;
    std::uint64_t signOuts;
    {
        std::lock_guard lock(mutex_);
        signOuts = entry->signOuts;
        record = loadTokenBroker(profile);
        if (!record) {
            forget(*entry);
            throw Error("not_signed_in", "No Microsoft account is connected to this profile");
        }
    }

    LegacyToken deviceToken = ensureDeviceLocked(cancelled);
    StoreTickets tickets;
    try {
        tickets = requestStoreTickets(record->userToken, record->username, record->puid,
                                      deviceToken, transport_, clock_, cancelled);
    } catch (const Error& err) {
        if (err.code == "session_expired") {
            std::lock_guard lock(mutex_);
            if (entry->signOuts == signOuts) {
                discard(profile, *entry);
            }
        }
        throw;
    }
    wipe(record->userToken.tokenXML);

    auto result = syncXboxLibrary(tickets, market, language, transport_, clock_, cancelled);
    wipe(tickets.device);
    wipe(tickets.user);
    return result;
}

MinecraftSession AccountManager::resolveMinecraft(const std::string& profile, bool renew,
                                                  const Cancelled& cancelled) {
    if (!isTokenBroker()) {
        throw Error("unsupported_operation", "Minecraft authentication requires TokenBroker sign-in");
    }
    const auto entry = state(profile);
    const auto exchange = waitForExchange(entry->exchange, cancelled);
    std::optional<TokenBrokerRecord> record;
    std::uint64_t signOuts;
    {
        std::lock_guard lock(mutex_);
        signOuts = entry->signOuts;
        if (!renew && entry->minecraft.available &&
            entry->minecraft.expiresAt - renewalMargin > clock_()) {
            return entry->minecraft;
        }
        record = loadTokenBroker(profile);
        if (!record) {
            forget(*entry);
            throw Error("not_signed_in", "No Microsoft account is connected to this profile");
        }
    }

    LegacyToken deviceToken = ensureDeviceLocked(cancelled);
    std::pair<std::string, std::string> tickets;
    try {
        tickets = requestXboxLiveTicket(record->userToken, record->username, deviceToken,
                                        transport_, clock_, cancelled);
    } catch (const Error& err) {
        if (err.code == "session_expired") {
            std::lock_guard lock(mutex_);
            if (entry->signOuts == signOuts) {
                discard(profile, *entry);
            }
        }
        throw;
    }
    wipe(record->userToken.tokenXML);
    wipe(tickets.first);

    MinecraftSession mc = authenticateMinecraftFromTicket(
        tickets.second, record->xuid, transport_, clock_, cancelled);
    wipe(tickets.second);

    std::lock_guard lock(mutex_);
    if (entry->signOuts != signOuts) {
        mc.clearSecret();
        throwCancelled();
    }
    entry->minecraft.clearSecret();
    entry->minecraft = mc;
    return mc;
}

JSON AccountManager::minecraftStatus(const std::string& profile, bool renew, const Cancelled& cancelled) {
    auto mc = resolveMinecraft(profile, renew, cancelled);
    mc.clearSecret();
    return mc.statusJSON(clock_());
}

JSON AccountManager::minecraftLaunchCredentials(const std::string& profile, const Cancelled& cancelled) {
    auto mc = resolveMinecraft(profile, false, cancelled);
    if (!mc.available) {
        mc.clearSecret();
        throw Error(mc.reason.empty() ? "minecraft_auth_refused" : mc.reason,
                    "Minecraft authentication failed");
    }
    if (!mc.ownsJava) {
        mc.clearSecret();
        throw Error("minecraft_not_owned", "This Microsoft account does not own Minecraft: Java Edition");
    }
    if (!mc.hasProfile || mc.accessToken.empty()) {
        mc.clearSecret();
        throw Error("minecraft_no_profile", "This Microsoft account has no Minecraft Java profile yet");
    }
    auto result = mc.launchCredentialsJSON(clock_());
    mc.clearSecret();
    return result;
}

JSON AccountManager::installPlan(const std::string& profile, const std::string& productID,
                                 const std::string& market, const Cancelled& cancelled) {
    if (!isTokenBroker()) {
        throw Error("unsupported_operation", "Microsoft Store installs require TokenBroker sign-in");
    }
    const auto entry = state(profile);
    const auto exchange = waitForExchange(entry->exchange, cancelled);
    std::optional<TokenBrokerRecord> record;
    std::uint64_t signOuts;
    {
        std::lock_guard lock(mutex_);
        signOuts = entry->signOuts;
        record = loadTokenBroker(profile);
        if (!record) {
            forget(*entry);
            throw Error("not_signed_in", "No Microsoft account is connected to this profile");
        }
    }
    LegacyToken deviceToken = ensureDeviceLocked(cancelled);
    std::pair<std::string, std::string> tickets;
    try {
        tickets = requestXboxLiveTicket(record->userToken, record->username, deviceToken,
                                        transport_, clock_, cancelled);
    } catch (const Error& err) {
        if (err.code == "session_expired") {
            std::lock_guard lock(mutex_);
            if (entry->signOuts == signOuts) discard(profile, *entry);
        }
        throw;
    }
    wipe(record->userToken.tokenXML);
    wipe(tickets.first);
    auto plan = buildStoreInstallPlan(productID, tickets.second, market, transport_, cancelled);
    wipe(tickets.second);
    return plan;
}

JSON AccountManager::installPackage(const std::string& profile, const std::string& productID,
                                    const std::string& installDir, const std::string& market,
                                    const Cancelled& cancelled, const InstallProgress& progress) {
    if (!isTokenBroker()) {
        throw Error("unsupported_operation", "Microsoft Store installs require TokenBroker sign-in");
    }
    const auto entry = state(profile);
    const auto exchange = waitForExchange(entry->exchange, cancelled);
    std::optional<TokenBrokerRecord> record;
    std::string deviceSPLicense;
    std::uint64_t signOuts;
    {
        std::lock_guard lock(mutex_);
        signOuts = entry->signOuts;
        record = loadTokenBroker(profile);
        if (!record) {
            forget(*entry);
            throw Error("not_signed_in", "No Microsoft account is connected to this profile");
        }
        if (auto rawDevice = store_->load(std::string(kDeviceCredentialKey))) {
            const auto parsed = JSON::parse(*rawDevice, nullptr, false);
            wipe(*rawDevice);
            deviceSPLicense = stringField(parsed, "splicense");
        }
    }
    LegacyToken deviceToken = ensureDeviceLocked(cancelled);
    if (deviceSPLicense.empty()) {
        std::lock_guard lock(mutex_);
        if (auto rawDevice = store_->load(std::string(kDeviceCredentialKey))) {
            const auto parsed = JSON::parse(*rawDevice, nullptr, false);
            wipe(*rawDevice);
            deviceSPLicense = stringField(parsed, "splicense");
        }
    }
    std::pair<std::string, std::string> xblTickets;
    StoreTickets storeTickets;
    try {
        xblTickets = requestXboxLiveTicket(record->userToken, record->username, deviceToken,
                                           transport_, clock_, cancelled);
        storeTickets = requestStoreTickets(record->userToken, record->username, record->puid,
                                           deviceToken, transport_, clock_, cancelled);
    } catch (const Error& err) {
        if (err.code == "session_expired") {
            std::lock_guard lock(mutex_);
            if (entry->signOuts == signOuts) discard(profile, *entry);
        }
        throw;
    }
    wipe(record->userToken.tokenXML);
    wipe(xblTickets.first);
    auto result = installStorePackage(productID, installDir, xblTickets.second, storeTickets,
                                      deviceSPLicense, market, transport_, rangeDownloader_,
                                      clock_, cancelled, progress);
    wipe(xblTickets.second);
    wipe(storeTickets.device);
    wipe(storeTickets.user);
    return result;
}

JSON AccountManager::checkUpdates(const std::string& profile, const JSON& installs, const Cancelled& cancelled) {
    if (!isTokenBroker()) {
        throw Error("unsupported_operation", "Microsoft Store updates require TokenBroker sign-in");
    }
    const auto entry = state(profile);
    const auto exchange = waitForExchange(entry->exchange, cancelled);
    std::optional<TokenBrokerRecord> record;
    std::uint64_t signOuts;
    {
        std::lock_guard lock(mutex_);
        signOuts = entry->signOuts;
        record = loadTokenBroker(profile);
        if (!record) {
            forget(*entry);
            throw Error("not_signed_in", "No Microsoft account is connected to this profile");
        }
    }
    LegacyToken deviceToken = ensureDeviceLocked(cancelled);
    std::pair<std::string, std::string> tickets;
    try {
        tickets = requestXboxLiveTicket(record->userToken, record->username, deviceToken,
                                        transport_, clock_, cancelled);
    } catch (const Error& err) {
        if (err.code == "session_expired") {
            std::lock_guard lock(mutex_);
            if (entry->signOuts == signOuts) discard(profile, *entry);
        }
        throw;
    }
    wipe(record->userToken.tokenXML);
    wipe(tickets.first);
    auto result = checkStoreUpdates(tickets.second, installs, transport_, cancelled);
    wipe(tickets.second);
    return result;
}

JSON AccountManager::stored(const std::string& profile) {
    state(profile);
    std::lock_guard lock(mutex_);
    if (auto tb = loadTokenBroker(profile)) {
        wipe(tb->userToken.tokenXML);
        return {{"stored", true}, {"accountID", accountID("tb:" + tb->puid)},
                {"displayName", tb->label()}, {"mode", "token_broker"}};
    }
    auto record = load(profile, true);
    if (!record) {
        return {{"stored", false}};
    }
    wipe(record->refreshToken);
    return {{"stored", true}, {"accountID", accountID(record->subject)}, {"displayName", record->label()}};
}

void AccountManager::signOut(const std::string& profile) {
    const auto entry = state(profile);
    std::lock_guard lock(mutex_);
    ++entry->signOuts;
    entry->attempt.reset();
    discard(profile, *entry);
}
}
