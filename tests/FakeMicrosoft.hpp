// SPDX-License-Identifier: GPL-3.0-only
// Microsoft's authorization, token and key endpoints and the two of Xbox Live, in memory. The signing key
// and every token are generated when a test starts.
#pragma once

#include "Check.hpp"
#include "../src/CoreFoundation.hpp"

#include <Security/Security.h>

#include <map>
#include <mutex>
#include <set>

struct SigningKey {
    std::string id = "key-" + ready::xbox::randomToken();
    ready::xbox::CFRef<SecKeyRef> key{nullptr};
    std::string modulus, exponent;

    SigningKey() : key(make()) {
        using namespace ready::xbox;
        const CFRef<SecKeyRef> publicKey(SecKeyCopyPublicKey(key.get()));
        const CFRef<CFDataRef> encoded(SecKeyCopyExternalRepresentation(publicKey.get(), nullptr));
        // RSAPublicKey of 2048 bits: 30 82 .. .. 02 82 01 01 00 <256 bytes> 02 03 <3 bytes>
        const auto der = bytes(encoded.get());
        require(der.size() == 270, "unexpected public key encoding");
        modulus = der.substr(9, 256);
        exponent = der.substr(267, 3);
    }

    static SecKeyRef make() {
        using namespace ready::xbox;
        const int bits = 2048;
        const CFRef<CFNumberRef> size(CFNumberCreate(nullptr, kCFNumberIntType, &bits));
        const auto attributes = cfDictionary({{kSecAttrKeyType, kSecAttrKeyTypeRSA}, {kSecAttrKeySizeInBits, size.get()}});
        auto* key = SecKeyCreateRandomKey(attributes.get(), nullptr);
        require(key != nullptr, "could not make a signing key");
        return key;
    }

    ready::xbox::JSON publicJSON() const {
        using namespace ready::xbox;
        return {{"kty", "RSA"}, {"use", "sig"}, {"kid", id}, {"n", base64URL(modulus)}, {"e", base64URL(exponent)}};
    }

    std::string sign(const ready::xbox::JSON& claims, std::string algorithm = "RS256") const {
        using namespace ready::xbox;
        const auto message = base64URL(JSON{{"alg", algorithm}, {"kid", id}, {"typ", "JWT"}}.dump()) + '.' +
            base64URL(claims.dump());
        const CFRef<CFDataRef> signature(SecKeyCreateSignature(key.get(),
            kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256, cfData(message).get(), nullptr));
        return message + '.' + base64URL(bytes(signature.get()));
    }
};

class FakeMicrosoft {
public:
    struct Person {
        std::string subject, name, gamertag;
        std::int64_t xboxError = 0;
    };

    static constexpr auto clientID = "aaaaaaaa-2222-3333-4444-555555555555";
    static constexpr auto redirect = "msauth.app.ready.test://auth";
    static constexpr auto tenant = "9188040d-6c67-4c5b-b112-36a304b66dad";

    std::int64_t now = 1'800'000'000;
    std::map<std::string, Person> people{
        {"alice", {"subject-alice", "Alice", "AliceTag"}},
        {"bob", {"subject-bob", "Bob", "BobTag"}},
        {"carol", {"subject-carol", "Carol", "", 2148916233}},
    };
    std::map<std::string, int> requests;
    /// Everything that must stay out of results: codes, tokens, verifiers.
    std::set<std::string> secrets;
    std::unique_ptr<SigningKey> key = std::make_unique<SigningKey>();
    ready::xbox::JSON claimChanges = ready::xbox::JSON::object();
    bool offline = false;
    bool rotates = true;
    int tokenStatus = 0;
    std::string tokenError;
    int xboxStatus = 0;
    /// Runs inside a token request, where a real one would be waiting.
    std::function<void()> duringTokens, duringXbox;

    /// What the browser does: checks the request and answers at the redirect address.
    std::string signIn(const std::string& url, const std::string& person) {
        const std::string prefix = "https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize?";
        require(url.starts_with(prefix), "authorization endpoint");
        const auto query = form(url.substr(prefix.size()));
        require(query.at("client_id") == clientID && query.at("response_type") == "code" &&
                query.at("redirect_uri") == redirect && query.at("code_challenge_method") == "S256" &&
                query.at("prompt") == "select_account" && !query.contains("client_secret"), "authorization request");
        const auto code = "M.C5!*$-" + ready::xbox::randomToken();
        codes[code] = {person, query.at("nonce"), query.at("code_challenge"), query.at("scope")};
        secrets.insert(code);
        return std::string(redirect) + "?code=" + ready::xbox::percentEncode(code) + "&state=" + query.at("state");
    }

    void endSession(const std::string& person) {
        std::erase_if(refreshTokens, [&](const auto& item) { return item.second == person; });
    }

    ready::xbox::Transport transport() {
        return [this](const ready::xbox::HTTPRequest& request) { return answer(request); };
    }

    static std::map<std::string, std::string> form(std::string_view text) {
        std::map<std::string, std::string> values;
        while (!text.empty()) {
            const auto item = text.substr(0, text.find('&'));
            text.remove_prefix(std::min(text.size(), item.size() + 1));
            const auto equals = item.find('=');
            std::string value;
            for (auto rest = item.substr(equals + 1); !rest.empty();) {
                if (rest.front() == '%') {
                    value += static_cast<char>(std::stoi(std::string(rest.substr(1, 2)), nullptr, 16));
                    rest.remove_prefix(3);
                } else {
                    value += rest.front();
                    rest.remove_prefix(1);
                }
            }
            require(values.emplace(std::string(item.substr(0, equals)), value).second, "repeated parameter");
        }
        return values;
    }

private:
    struct Code { std::string person, nonce, challenge, scope; };
    std::recursive_mutex mutex;
    std::map<std::string, Code> codes;
    std::map<std::string, std::string> refreshTokens, accessTokens, userTokens;

    static ready::xbox::HTTPResponse reply(int status, const ready::xbox::JSON& body) { return {status, body.dump()}; }

    std::string issue(std::map<std::string, std::string>& tokens, const std::string& person) {
        auto token = ready::xbox::randomToken();
        tokens[token] = person;
        secrets.insert(token);
        return token;
    }

    ready::xbox::HTTPResponse answer(const ready::xbox::HTTPRequest& request) {
        using namespace ready::xbox;
        if (request.cancelled && request.cancelled()) throw Error("cancelled", "cancelled");
        std::unique_lock lock(mutex);
        const auto url = request.url;
        ++requests[url];
        if (offline) throw Error("network_error", "offline");
        if (url == "https://login.microsoftonline.com/consumers/discovery/v2.0/keys") {
            require(request.method == "GET", "keys use GET");
            return reply(200, {{"keys", JSON::array({key->publicJSON()})}});
        }
        require(request.method == "POST", "exchanges use POST");
        if (url == "https://login.microsoftonline.com/consumers/oauth2/v2.0/token") {
            if (duringTokens) {
                auto action = std::exchange(duringTokens, nullptr);
                lock.unlock();
                action();
                lock.lock();
            }
            return tokens(form(request.body));
        }
        const auto body = JSON::parse(request.body);
        const auto& properties = body.at("Properties");
        require(body.at("TokenType") == "JWT", "Xbox token type");
        if (duringXbox) {
            auto action = std::exchange(duringXbox, nullptr);
            lock.unlock();
            action();
            lock.lock();
        }
        if (xboxStatus) return reply(xboxStatus, JSON::object());
        if (url == "https://user.auth.xboxlive.com/user/authenticate") {
            const auto ticket = properties.at("RpsTicket").get<std::string>();
            require(ticket.starts_with("d=") && body.at("RelyingParty") == "http://auth.xboxlive.com" &&
                    properties.at("SiteName") == "user.auth.xboxlive.com", "Xbox user request");
            const auto access = accessTokens.find(ticket.substr(2));
            if (access == accessTokens.end()) return reply(401, JSON::object());
            const auto person = access->second;
            return reply(200, {{"Token", issue(userTokens, person)}, {"DisplayClaims", {{"xui", {{{"uhs", person}}}}}}});
        }
        require(url == "https://xsts.auth.xboxlive.com/xsts/authorize", "unexpected endpoint");
        require(body.at("RelyingParty") == "http://xboxlive.com" && properties.at("SandboxId") == "RETAIL",
                "Xbox service request");
        const auto name = userTokens.at(properties.at("UserTokens").at(0).get<std::string>());
        const auto& person = people.at(name);
        if (person.xboxError) return reply(401, {{"XErr", person.xboxError}, {"Message", ""}});
        return reply(200, {{"Token", issue(userTokens, name)},
                           {"DisplayClaims", {{"xui", {{{"uhs", name}, {"gtg", person.gamertag}, {"xid", "1"}}}}}}});
    }

    ready::xbox::HTTPResponse tokens(const std::map<std::string, std::string>& values) {
        using namespace ready::xbox;
        require(values.at("client_id") == clientID && !values.contains("client_secret"), "public client");
        if (tokenStatus) {
            return reply(tokenStatus, {{"error", tokenError}, {"error_description", "PRIVATE alice@example.invalid"}});
        }
        std::string person, nonce;
        if (values.at("grant_type") == "authorization_code") {
            const auto code = codes.find(values.at("code"));
            secrets.insert(values.at("code_verifier"));
            if (code == codes.end() || base64URL(sha256(values.at("code_verifier"))) != code->second.challenge ||
                values.at("redirect_uri") != redirect || values.at("scope") != code->second.scope) {
                return reply(400, {{"error", "invalid_grant"}});
            }
            person = code->second.person;
            nonce = code->second.nonce;
            codes.erase(code);
        } else {
            require(values.at("grant_type") == "refresh_token", "grant type");
            const auto token = refreshTokens.find(values.at("refresh_token"));
            if (token == refreshTokens.end()) return reply(400, {{"error", "invalid_grant"}});
            person = token->second;
        }
        JSON claims{{"iss", "https://login.microsoftonline.com/" + std::string(tenant) + "/v2.0"}, {"tid", tenant},
                    {"aud", clientID}, {"sub", people.at(person).subject}, {"name", people.at(person).name},
                    {"preferred_username", person + "@example.invalid"}, {"iat", now}, {"exp", now + 3600}};
        if (!nonce.empty()) claims["nonce"] = nonce;
        claims.update(claimChanges);
        JSON result{{"token_type", "Bearer"}, {"expires_in", 3600}, {"access_token", issue(accessTokens, person)},
                    {"id_token", key->sign(claims)}};
        if (!nonce.empty() || rotates) result["refresh_token"] = issue(refreshTokens, person);
        return reply(200, result);
    }
};
