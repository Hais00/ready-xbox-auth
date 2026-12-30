// SPDX-License-Identifier: GPL-3.0-only
// The two storage tiers, a persistent one for the session and one in memory for short-lived tokens, follow
// Xodus crates/xodus/src/tokens/manager.rs, commit 75c6fe755b245cfdb31086697c0d188e855c969a.
// Copyright (C) the Xodus contributors. Modified in 2026 for Ready: one session per launcher profile, no
// device registration, renewal and sign-out rules of a public OAuth client.
#include <ready/xbox/AccountManager.hpp>

#include <algorithm>
#include <cctype>
#include <chrono>

namespace ready::xbox {
namespace {
constexpr std::int64_t attemptLifetime = 600;
constexpr std::int64_t renewalMargin = 300;

struct Attempt {
    std::string id;
    Challenge challenge;
    std::int64_t deadline;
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
}

struct AccountManager::Record {
    std::string subject;
    std::string name;
    std::string gamertag;
    std::string refreshToken;

    std::string label() const { return gamertag.empty() ? name : gamertag; }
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
    std::int64_t expiresAt = 0;
    XboxAccess xbox;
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
}

AccountManager::AccountManager(ClientConfiguration client, std::shared_ptr<CredentialStore> store,
                               Transport transport, Clock clock)
    : client_(std::move(client)), store_(std::move(store)), transport_(transport), clock_(clock),
      identities_(std::move(transport), std::move(clock)) {
    // Microsoft writes the audience in lower case.
    for (auto& character : client_.clientID) {
        character = static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
    }
}

AccountManager::~AccountManager() {
    for (auto& [name, entry] : profiles_) {
        wipe(entry->accessToken);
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

void AccountManager::discard(const std::string& profile, Profile& entry) {
    forget(entry);
    store_->remove(profile);
}

void AccountManager::forget(Profile& entry) {
    wipe(entry.accessToken);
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
    return {{"accountID", entry.accountID}, {"displayName", entry.displayName},
            {"expiresIn", std::max<std::int64_t>(0, entry.expiresAt - clock_())}, {"xbox", std::move(xbox)}};
}

JSON AccountManager::begin(const std::string& profile) {
    client_.validate();
    const auto entry = state(profile);
    Attempt attempt{randomToken(), Challenge::make(), clock_() + attemptLifetime};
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

JSON AccountManager::complete(const std::string& profile, const std::string& attemptID, const std::string& callback,
                              const Cancelled& cancelled) {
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
    const auto code = authorizationCode(client_, attempt->challenge, callback);
    const auto exchange = waitForExchange(entry->exchange, cancelled);
    auto tokens = redeemCode(client_, attempt->challenge, code, transport_, clock_, cancelled);
    if (tokens.refreshToken.empty()) {
        throw Error("invalid_response", "Microsoft returned an invalid session");
    }
    const auto identity = identities_.verify(tokens.identityToken, client_.clientID, attempt->challenge.nonce, cancelled);
    auto xbox = client_.xboxLive ? requestXboxAccess(tokens.accessToken, transport_, cancelled)
                                 : XboxAccess{false, "not_requested", {}};

    std::lock_guard lock(mutex_);
    // The person went back, started again or signed out meanwhile.
    if (entry->attempts != attempts || entry->signOuts != signOuts || (cancelled && cancelled())) {
        throwCancelled();
    }
    Record record{identity.subject, identity.name, xbox.gamertag, std::move(tokens.refreshToken)};
    save(profile, record);
    wipe(record.refreshToken);
    wipe(entry->accessToken);
    entry->accountID = accountID(record.subject);
    entry->displayName = record.label();
    entry->accessToken = std::move(tokens.accessToken);
    entry->expiresAt = tokens.expiresAt;
    entry->xbox = std::move(xbox);
    entry->connectedBy = attemptID;
    return describe(*entry);
}

JSON AccountManager::restore(const std::string& profile, bool renew, const Cancelled& cancelled) {
    client_.validate();
    const auto entry = state(profile);
    const auto exchange = waitForExchange(entry->exchange, cancelled);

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
        entry->accessToken = std::move(tokens.accessToken);
        entry->expiresAt = tokens.expiresAt;
        entry->accountID = accountID(record->subject);
        entry->displayName = record->label();
        accessToken = entry->accessToken;
    }

    auto xbox = client_.xboxLive ? requestXboxAccess(accessToken, transport_, cancelled)
                                 : XboxAccess{false, "not_requested", {}};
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

JSON AccountManager::stored(const std::string& profile) {
    state(profile);
    std::lock_guard lock(mutex_);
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
