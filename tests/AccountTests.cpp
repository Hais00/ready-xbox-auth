// SPDX-License-Identifier: GPL-3.0-only
#include "FakeMicrosoft.hpp"

#include <ready/xbox/AccountManager.hpp>

#include <atomic>
#include <thread>

using namespace ready::xbox;

namespace {
const std::string home = "profile-home", guest = "profile-guest";
constexpr auto tokenURL = "https://login.microsoftonline.com/consumers/oauth2/v2.0/token";
constexpr auto keysURL = "https://login.microsoftonline.com/consumers/discovery/v2.0/keys";

struct Fixture {
    FakeMicrosoft microsoft;
    std::shared_ptr<MemoryStore> store = std::make_shared<MemoryStore>();
    std::unique_ptr<AccountManager> accounts = make();

    std::unique_ptr<AccountManager> make(bool xboxLive = true, std::string client = "AAAAAAAA-2222-3333-4444-555555555555") {
        return std::make_unique<AccountManager>(ClientConfiguration{client, FakeMicrosoft::redirect, xboxLive}, store,
            microsoft.transport(), [this] { return microsoft.now; });
    }
    /// A new start of the launcher: only the store remains.
    void restart() { accounts = make(); }

    JSON signIn(const std::string& profile, const std::string& person, const Cancelled& cancelled = {}) {
        const auto page = accounts->begin(profile);
        return accounts->complete(profile, page.at("attempt"), microsoft.signIn(page.at("url"), person), cancelled);
    }
    void requirePrivate(const JSON& result) {
        const auto text = result.dump();
        for (const auto& secret : microsoft.secrets) require(text.find(secret) == text.npos, "a result has a secret");
        for (const auto* name : {"example.invalid", "subject-", FakeMicrosoft::tenant}) {
            require(text.find(name) == text.npos, "a result has a Microsoft identifier");
        }
    }
};

void encodings() {
    require(base64URL("") == "" && base64URL("f") == "Zg" && base64URL("fo") == "Zm8" && base64URL("foo") == "Zm9v",
            "base64url");
    require(base64URL("\xfb\xff") == "-_8" && decodeBase64URL("-_8") == "\xfb\xff", "base64url alphabet");
    require(decodeBase64URL("Zg==").empty() && decodeBase64URL("A").empty(), "invalid base64url");
    // RFC 7636, appendix B.
    require(base64URL(sha256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")) ==
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "PKCE S256");
    require(randomToken().size() == 43 && randomToken() != randomToken(), "random values");
}

void configuration() {
    const auto check = [](std::string client, std::string redirect) {
        ClientConfiguration{std::move(client), std::move(redirect)}.validate();
    };
    const std::string id = FakeMicrosoft::clientID;
    check(id, "msauth.app.ready.launcher://auth");
    check(id, "msal" + id + "://auth");
    expectError("oauth_configuration_required", "no client", [&] { check("", "msauth.app.ready.launcher://auth"); });
    for (const auto* redirect : {"", "https://ready.example/auth", "http://localhost", "javascript:alert(1)", "file:///tmp",
                                 "ready://auth", "msauth.app.ready.launcher://", "msauth.app.ready.launcher://auth?x=1"}) {
        expectError("oauth_configuration_invalid", redirect, [&] { check(id, redirect); });
    }
    expectError("oauth_configuration_invalid", "client", [&] { check("ready", "msauth.app.ready.launcher://auth"); });
    require(ClientConfiguration{id, FakeMicrosoft::redirect, false}.scopes() == "openid profile offline_access",
            "identity scopes");
}

void signsIn() {
    Fixture test;
    const auto page = test.accounts->begin(home);
    require(page.at("callbackScheme") == "msauth.app.ready.test" && page.at("expiresIn") == 600, "sign-in page");
    const auto callback = test.microsoft.signIn(page.at("url"), "alice");
    const auto account = test.accounts->complete(home, page.at("attempt"), callback);
    require(account.at("displayName") == "AliceTag" && account.at("expiresIn") == 3600, "connected account");
    require(account.at("xbox") == JSON({{"status", "available"}, {"gamertag", "AliceTag"}}), "Xbox access");
    require(account.at("accountID").get<std::string>().size() == 32, "account identifier");
    test.requirePrivate(account);
    test.requirePrivate(test.accounts->stored(home));
    require(test.accounts->stored(home).at("accountID") == account.at("accountID"), "stored account");
    expectError("authorization_expired", "a used attempt", [&] {
        test.accounts->complete(home, page.at("attempt"), callback);
    });

    const auto before = test.microsoft.requests;
    require(test.accounts->restore(home) == account && test.microsoft.requests == before,
            "a current session does not use the network");
}

void rejectsForeignCallbacks() {
    Fixture test;
    const auto attempt = [&](std::string_view code, std::string_view what, auto change) {
        const auto page = test.accounts->begin(home);
        const auto callback = change(test.microsoft.signIn(page.at("url"), "alice"));
        expectError(code, what, [&] { test.accounts->complete(home, page.at("attempt"), callback); });
    };
    const auto state = [](const std::string& url) { return url.substr(url.find("&state=") + 1); };
    const std::string base = FakeMicrosoft::redirect;
    attempt("invalid_callback", "another state", [&](auto url) { return url + "x"; });
    attempt("invalid_callback", "a repeated state", [&](auto url) { return url + "&state=x"; });
    attempt("invalid_callback", "another address", [&](auto url) { return "msauth.app.other" + url.substr(url.find("://")); });
    attempt("invalid_callback", "a longer path", [&](auto url) { return base + "/other" + url.substr(base.size()); });
    attempt("invalid_callback", "no code", [&](auto url) { return base + "?" + state(url); });
    attempt("access_denied", "a refused consent", [&](auto url) { return base + "?error=access_denied&" + state(url); });
    attempt("oauth_configuration_invalid", "a refused scope", [&](auto url) {
        return base + "?error=invalid_scope&error_description=x&" + state(url);
    });
    require(!test.microsoft.requests.contains(tokenURL), "a rejected callback reached Microsoft");

    // The page of one profile cannot connect another one.
    const auto page = test.accounts->begin(home);
    const auto callback = test.microsoft.signIn(page.at("url"), "alice");
    expectError("authorization_expired", "another profile", [&] {
        test.accounts->complete(guest, page.at("attempt"), callback);
    });
    test.microsoft.now += 601;
    expectError("authorization_expired", "an old page", [&] {
        test.accounts->complete(home, page.at("attempt"), callback);
    });
    require(test.accounts->stored(home) == JSON({{"stored", false}}), "nothing was stored");
}

void verifiesIdentity() {
    Fixture test;
    const auto& now = test.microsoft.now;
    for (const auto& [what, claims] : std::vector<std::pair<std::string, JSON>>{
        {"another audience", {{"aud", "22222222-2222-3333-4444-555555555555"}}},
        {"another issuer", {{"iss", "https://login.microsoftonline.com/common/v2.0"}}},
        {"another tenant", {{"tid", "22222222-2222-3333-4444-555555555555"}}},
        {"an old token", {{"exp", now - 301}}},
        {"a future token", {{"iat", now + 301}}},
        {"another nonce", {{"nonce", "x"}}},
        {"no subject", {{"sub", ""}}},
    }) {
        test.microsoft.claimChanges = claims;
        expectError("identity_not_verified", what, [&] { test.signIn(home, "alice"); });
    }
    test.microsoft.claimChanges = JSON::object();
    require(test.accounts->stored(home) == JSON({{"stored", false}}), "an unverified identity was stored");

    // A signature of another key with the same name, then no signature.
    IdentityVerifier verifier(test.microsoft.transport(), [&] { return now; });
    const JSON claims{{"iss", "https://login.microsoftonline.com/" + std::string(FakeMicrosoft::tenant) + "/v2.0"},
                      {"tid", FakeMicrosoft::tenant}, {"aud", FakeMicrosoft::clientID}, {"sub", "s"},
                      {"iat", now}, {"exp", now + 3600}};
    require(verifier.verify(test.microsoft.key->sign(claims), FakeMicrosoft::clientID, {}).subject ==
            std::string(FakeMicrosoft::tenant) + ".s", "a valid token");
    SigningKey other;
    other.id = test.microsoft.key->id;
    for (const auto& token : {other.sign(claims), test.microsoft.key->sign(claims, "none"),
                              test.microsoft.key->sign(claims) + ".x", std::string("a.b.c"), std::string()}) {
        expectError("identity_not_verified", "a forged token", [&] { verifier.verify(token, FakeMicrosoft::clientID, {}); });
    }
    // Microsoft replaced its key while the old one was still remembered.
    const auto asked = test.microsoft.requests[keysURL];
    test.microsoft.key = std::make_unique<SigningKey>();
    verifier.verify(test.microsoft.key->sign(claims), FakeMicrosoft::clientID, {});
    verifier.verify(test.microsoft.key->sign(claims), FakeMicrosoft::clientID, {});
    require(test.microsoft.requests[keysURL] == asked + 1, "keys are fetched again once");
}

void renews() {
    Fixture test;
    const auto account = test.signIn(home, "alice");
    test.microsoft.now += 3301;  // less than five minutes left
    require(test.accounts->restore(home).at("expiresIn") == 3600 && test.microsoft.requests[tokenURL] == 2, "renewal");
    test.restart();
    require(test.accounts->restore(home) == account && test.microsoft.requests[tokenURL] == 3, "restart");
    require(test.accounts->restore(home, true) == account && test.microsoft.requests[tokenURL] == 4, "reconnection");
    test.microsoft.rotates = false;
    test.accounts->restore(home, true);
    test.accounts->restore(home, true);
    require(test.microsoft.requests[tokenURL] == 6, "a refresh token that Microsoft did not replace");

    // A renamed account and gamertag keep the identifier.
    test.microsoft.people["alice"].gamertag = "NewTag";
    const auto renamed = test.accounts->restore(home, true);
    require(renamed.at("displayName") == "NewTag" && renamed.at("accountID") == account.at("accountID"), "new gamertag");
    require(test.accounts->stored(home).at("displayName") == "NewTag", "stored gamertag");
}

void keepsSessionThroughOutages() {
    Fixture test;
    test.signIn(home, "alice");
    test.restart();
    test.microsoft.offline = true;
    expectError("network_error", "no network", [&] { test.accounts->restore(home); });
    test.microsoft.offline = false;
    for (const auto& [status, error, code] : std::vector<std::tuple<int, std::string, std::string>>{
        {503, "", "service_unavailable"}, {429, "", "rate_limited"}, {400, "temporarily_unavailable", "service_unavailable"},
        {400, "invalid_scope", "oauth_configuration_invalid"}, {401, "invalid_client", "oauth_configuration_invalid"},
        {400, "something_new", "service_unavailable"},
    }) {
        test.microsoft.tokenStatus = status;
        test.microsoft.tokenError = error;
        try {
            test.accounts->restore(home);
            require(false, "an outage was not reported");
        } catch (const Error& failure) {
            require(failure.code == code && std::string_view(failure.what()).find("PRIVATE") == std::string_view::npos,
                    "outage " + error);
        }
        require(test.accounts->stored(home).at("displayName") == "AliceTag", "an outage removed the session");
    }
    test.microsoft.tokenStatus = 0;
    require(test.accounts->restore(home).at("displayName") == "AliceTag", "recovery");
}

void endsExpiredSessions() {
    for (const auto* error : {"invalid_grant", "interaction_required", "login_required", "consent_required"}) {
        Fixture test;
        test.signIn(home, "alice");
        test.signIn(guest, "bob");
        test.microsoft.tokenStatus = 400;
        test.microsoft.tokenError = error;
        expectError("session_expired", error, [&] { test.accounts->restore(home, true); });
        test.microsoft.tokenStatus = 0;
        require(!test.store->load(home) && test.store->load(guest), "only the ended session is removed");
        expectError("not_signed_in", "after the end", [&] { test.accounts->restore(home); });
        require(test.signIn(home, "alice").at("displayName") == "AliceTag", "a new sign-in");
    }
    Fixture test;
    test.signIn(home, "alice");
    test.microsoft.claimChanges = {{"sub", "subject-bob"}};
    expectError("account_changed", "another account", [&] { test.accounts->restore(home, true); });
    require(!test.store->load(home), "a session of another account was kept");
}

void separatesProfiles() {
    Fixture test;
    const auto alice = test.signIn(home, "alice"), bob = test.signIn(guest, "bob");
    require(alice.at("accountID") != bob.at("accountID"), "different accounts");
    test.restart();
    require(test.accounts->restore(home) == alice && test.accounts->restore(guest) == bob, "each profile has its own");
    // A record moved under another profile is not a session of it.
    test.store->save("profile-third", *test.store->load(home));
    expectError("not_signed_in", "a copied record", [&] { test.accounts->restore("profile-third"); });
    test.accounts->signOut(home);
    require(test.accounts->restore(guest) == bob && !test.store->load(home), "sign-out of one profile");
    // The same account may be used by two profiles, and one signs out.
    test.signIn(home, "bob");
    test.accounts->signOut(home);
    require(test.accounts->restore(guest, true).at("accountID") == bob.at("accountID"), "a shared account");

    const auto other = test.make(true, "22222222-2222-3333-4444-555555555555");
    expectError("not_signed_in", "another client ID", [&] { other->restore(guest); });
    require(other->stored(guest).at("displayName") == "BobTag", "its session can still be seen and removed");
    require(test.accounts->restore(guest, true) == bob, "another client ID removed the session");
    other->signOut(guest);
    require(!test.store->load(guest), "sign-out of another client's session");
}

void cancels() {
    Fixture test;
    auto page = test.accounts->begin(home);
    auto callback = test.microsoft.signIn(page.at("url"), "alice");
    test.accounts->cancel(home);
    expectError("authorization_expired", "a cancelled page", [&] {
        test.accounts->complete(home, page.at("attempt"), callback);
    });
    expectError("cancelled", "before the exchange", [&] { test.signIn(home, "alice", [] { return true; }); });
    for (auto* moment : {&test.microsoft.duringTokens, &test.microsoft.duringXbox}) {
        *moment = [&] { test.accounts->cancel(home); };
        expectError("cancelled", "during the exchange", [&] { test.signIn(home, "alice"); });
        *moment = [&] { test.accounts->begin(home); };
        expectError("cancelled", "a second page", [&] { test.signIn(home, "alice"); });
        *moment = [&] { test.accounts->signOut(home); };
        expectError("cancelled", "a sign-out during the exchange", [&] { test.signIn(home, "alice"); });
    }
    require(!test.store->load(home), "a cancelled sign-in was stored");

    // The person went back just after the session was stored and before the app showed it.
    page = test.accounts->begin(home);
    test.accounts->complete(home, page.at("attempt"), test.microsoft.signIn(page.at("url"), "alice"));
    test.accounts->cancel(home, page.at("attempt"));
    require(!test.store->load(home), "a late cancellation left the account connected");
    expectError("not_signed_in", "a late cancellation", [&] { test.accounts->restore(home); });
    const auto old = page.at("attempt").get<std::string>();
    test.signIn(home, "alice");
    test.accounts->cancel(home, old);
    require(test.store->load(home).has_value(), "an old attempt removed a newer session");
    test.accounts->signOut(home);

    // The connected account stays when a new sign-in is abandoned.
    const auto alice = test.signIn(home, "alice");
    test.microsoft.duringTokens = [&] { test.accounts->cancel(home); };
    expectError("cancelled", "a changed mind", [&] { test.signIn(home, "bob"); });
    require(test.accounts->restore(home) == alice, "the previous account");
}

void signsOut() {
    Fixture test;
    test.signIn(home, "alice");
    test.accounts->signOut(home);
    test.accounts->signOut(home);
    require(!test.store->load(home) && test.accounts->stored(home) == JSON({{"stored", false}}), "local credentials");
    expectError("not_signed_in", "after a sign-out", [&] { test.accounts->restore(home); });

    // A renewal that was already waiting for Microsoft must not bring the session back.
    for (auto* moment : {&test.microsoft.duringTokens, &test.microsoft.duringXbox}) {
        test.signIn(home, "alice");
        *moment = [&] { test.accounts->signOut(home); };
        expectError("cancelled", "a sign-out during a renewal", [&] { test.accounts->restore(home, true); });
        require(!test.store->load(home), "a renewal restored the session");
    }
    // Without a client ID TokenBroker mode is active, and stored OAuth credentials can still be removed.
    test.signIn(home, "alice");
    const auto unconfigured = test.make(true, "");
    require(unconfigured->begin(home).at("mode") == "token_broker", "no client uses TokenBroker");
    unconfigured->signOut(home);
    require(!test.store->load(home), "sign-out without a client");
}

void separatesXboxAccess() {
    Fixture test;
    const auto carol = test.signIn(home, "carol");
    require(carol.at("displayName") == "Carol" &&
            carol.at("xbox") == JSON({{"status", "unavailable"}, {"reason", "no_xbox_account"}}), "no Xbox profile");
    for (const auto& [code, reason] : std::vector<std::pair<std::int64_t, std::string>>{
        {2148916235, "region_unavailable"}, {2148916236, "adult_verification_required"},
        {2148916237, "adult_verification_required"}, {2148916238, "child_account"}, {1, "not_authorized"},
    }) {
        test.microsoft.people["carol"].xboxError = code;
        require(test.accounts->restore(home, true).at("xbox").at("reason") == reason, reason);
    }
    test.microsoft.xboxStatus = 403;
    require(test.signIn(home, "alice").at("xbox").at("reason") == "not_authorized", "a client without Xbox access");
    test.microsoft.xboxStatus = 0;
    require(test.accounts->restore(home, true).at("displayName") == "AliceTag", "access granted later");

    test.microsoft.xboxStatus = 503;
    auto account = test.accounts->restore(home, true);
    require(account.at("xbox").at("reason") == "service_unavailable" && account.at("displayName") == "AliceTag",
            "an outage of Xbox Live");
    test.microsoft.xboxStatus = 0;
    const auto renewals = test.microsoft.requests[tokenURL];
    account = test.accounts->restore(home);
    require(account.at("xbox").at("status") == "available" && test.microsoft.requests[tokenURL] == renewals,
            "Xbox Live is asked again without a new session");

    test.accounts = test.make(false);
    test.microsoft.requests.clear();
    account = test.signIn(guest, "alice");
    require(account.at("displayName") == "Alice" && account.at("xbox").at("reason") == "not_requested" &&
            !test.microsoft.requests.contains("https://user.auth.xboxlive.com/user/authenticate"), "identity only");
}

void reportsLockedStorage() {
    struct Store final : CredentialStore {
        MemoryStore values;
        bool readable = true, writable = true;
        static void check(bool allowed) { if (!allowed) throw Error("credential_storage_locked", "locked"); }
        std::optional<std::string> load(const std::string& account) override { check(readable); return values.load(account); }
        void save(const std::string& account, const std::string& secret) override { check(writable); values.save(account, secret); }
        void remove(const std::string& account) override { check(writable); values.remove(account); }
    };
    FakeMicrosoft microsoft;
    const auto store = std::make_shared<Store>();
    AccountManager accounts({FakeMicrosoft::clientID, FakeMicrosoft::redirect}, store, microsoft.transport(), [&] { return microsoft.now; });
    store->readable = false;
    expectError("credential_storage_locked", "before the page", [&] { accounts.begin(home); });
    expectError("credential_storage_locked", "at a restore", [&] { accounts.restore(home); });
    store->readable = true;
    store->writable = false;
    const auto page = accounts.begin(home);
    const auto callback = microsoft.signIn(page.at("url"), "alice");
    expectError("credential_storage_locked", "at the end", [&] { accounts.complete(home, page.at("attempt"), callback); });
    expectError("credential_storage_locked", "a sign-out that removed nothing", [&] { accounts.signOut(home); });
    store->writable = true;
    expectError("not_signed_in", "nothing is connected", [&] { accounts.restore(home); });
}

void ordersRenewals() {
    Fixture test;
    const auto account = test.signIn(home, "alice");
    test.microsoft.now += 3600;
    std::atomic<int> connected = 0;
    std::vector<std::thread> threads;
    for (int index = 0; index < 8; ++index) {
        threads.emplace_back([&] {
            if (test.accounts->restore(home).at("accountID") == account.at("accountID")) ++connected;
        });
    }
    for (auto& thread : threads) thread.join();
    require(connected == 8 && test.microsoft.requests[tokenURL] == 2, "simultaneous requests renew once");
}

void systemTransport() {
    for (const auto* url : {"http://login.microsoftonline.com/", "https://login.microsoftonline.com.example/",
                            "https://example.com/", "https://login.microsoftonline.com@example.com/"}) {
        expectError("invalid_request", url, [&] { systemHTTPS({"GET", url}); });
    }
    expectError("cancelled", "a cancelled request", [&] {
        systemHTTPS({"GET", keysURL, {}, {}, [] { return true; }});
    });
}
}

int main() {
    encodings();
    configuration();
    signsIn();
    rejectsForeignCallbacks();
    verifiesIdentity();
    renews();
    keepsSessionThroughOutages();
    endsExpiredSessions();
    separatesProfiles();
    cancels();
    signsOut();
    separatesXboxAccess();
    reportsLockedStorage();
    ordersRenewals();
    systemTransport();
    std::cout << "AccountTests passed\n";
}
