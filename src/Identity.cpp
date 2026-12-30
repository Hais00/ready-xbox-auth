// SPDX-License-Identifier: GPL-3.0-only
// https://learn.microsoft.com/entra/identity-platform/id-token-claims-reference
#include <ready/xbox/Identity.hpp>

#include "CoreFoundation.hpp"

#include <Security/Security.h>

#include <algorithm>

namespace ready::xbox {
namespace {
constexpr std::string_view keysURL = "https://login.microsoftonline.com/consumers/discovery/v2.0/keys";
// The tenant of every personal Microsoft account.
constexpr std::string_view tenant = "9188040d-6c67-4c5b-b112-36a304b66dad";
constexpr std::int64_t clockSkew = 300;
constexpr std::int64_t keysLifetime = 86400;

[[noreturn]] void reject() {
    throw Error("identity_not_verified", "The Microsoft identity could not be verified");
}

std::string issuer() {
    return "https://login.microsoftonline.com/" + std::string(tenant) + "/v2.0";
}

std::string derLength(std::size_t length) {
    if (length < 128) {
        return std::string(1, static_cast<char>(length));
    }
    std::string bytes;
    for (; length > 0; length >>= 8) {
        bytes.insert(bytes.begin(), static_cast<char>(length & 255));
    }
    return static_cast<char>(0x80 | bytes.size()) + bytes;
}

std::string derInteger(std::string value) {
    if (static_cast<unsigned char>(value.front()) & 0x80) {
        value.insert(value.begin(), '\0');
    }
    return '\x02' + derLength(value.size()) + value;
}

bool verifySignature(const JSON& key, std::string_view message, const std::string& signature) {
    const auto modulus = decodeBase64URL(stringField(key, "n"));
    const auto exponent = decodeBase64URL(stringField(key, "e"));
    if (modulus.size() < 256 || modulus.size() > 1024 || exponent.empty() || exponent.size() > 8) {
        return false;
    }
    const auto numbers = derInteger(modulus) + derInteger(exponent);
    const auto encoded = cfData('\x30' + derLength(numbers.size()) + numbers);
    const auto attributes = cfDictionary({{kSecAttrKeyType, kSecAttrKeyTypeRSA},
                                          {kSecAttrKeyClass, kSecAttrKeyClassPublic}});
    const CFRef<SecKeyRef> publicKey(SecKeyCreateWithData(encoded.get(), attributes.get(), nullptr));
    return publicKey && SecKeyVerifySignature(publicKey.get(), kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256,
        cfData(message).get(), cfData(signature).get(), nullptr);
}

std::int64_t timeClaim(const JSON& claims, std::string_view name) {
    const auto claim = claims.find(name);
    if (claim == claims.end() || !claim->is_number_integer()) {
        reject();
    }
    return claim->get<std::int64_t>();
}

std::string displayName(const JSON& claims) {
    auto name = stringField(claims, "name");
    const bool control = std::any_of(name.begin(), name.end(), [](unsigned char c) { return c < 32 || c == 127; });
    return control || name.size() > 256 ? std::string{} : name;
}
}

IdentityVerifier::IdentityVerifier(Transport transport, Clock clock)
    : transport_(std::move(transport)), clock_(std::move(clock)) {}

JSON IdentityVerifier::key(const std::string& id, const Cancelled& cancelled) {
    const auto find = [&]() -> JSON {
        for (const auto& key : keys_) {
            if (stringField(key, "kid") == id && stringField(key, "kty") == "RSA") {
                return key;
            }
        }
        return nullptr;
    };
    {
        std::lock_guard lock(mutex_);
        if (clock_() < keysExpire_) {
            if (auto key = find(); !key.is_null()) {
                return key;
            }
        }
    }
    // Microsoft rolls its keys. An unknown one means that the copy is old.
    const auto response = transport_({"GET", std::string(keysURL), {}, {}, cancelled});
    if (response.status != 200) {
        throw Error("service_unavailable", "The Microsoft identity could not be checked", response.status);
    }
    const auto document = parseObject(response.body);
    std::lock_guard lock(mutex_);
    keys_ = document.value("keys", JSON::array());
    keysExpire_ = clock_() + keysLifetime;
    auto key = find();
    if (key.is_null()) {
        reject();
    }
    return key;
}

Identity IdentityVerifier::verify(const std::string& token, const std::string& clientID, const std::string& nonce,
                                  const Cancelled& cancelled) {
    const auto first = token.find('.'), second = token.find('.', first + 1);
    if (first == token.npos || second == token.npos || token.find('.', second + 1) != token.npos) {
        reject();
    }
    const auto header = JSON::parse(decodeBase64URL(std::string_view(token).substr(0, first)), nullptr, false);
    const auto claims = JSON::parse(decodeBase64URL(std::string_view(token).substr(first + 1, second - first - 1)),
                                    nullptr, false);
    const auto keyID = stringField(header, "kid");
    if (!claims.is_object() || stringField(header, "alg") != "RS256" || !isVisible(keyID, 256) ||
        !verifySignature(key(keyID, cancelled), std::string_view(token).substr(0, second),
                         decodeBase64URL(std::string_view(token).substr(second + 1)))) {
        reject();
    }
    const auto now = clock_();
    const auto subject = stringField(claims, "sub");
    if (stringField(claims, "iss") != issuer() || stringField(claims, "tid") != tenant ||
        stringField(claims, "aud") != clientID || !isVisible(subject, 256) ||
        timeClaim(claims, "exp") <= now - clockSkew || timeClaim(claims, "iat") > now + clockSkew ||
        (!nonce.empty() && !equalSecrets(stringField(claims, "nonce"), nonce))) {
        reject();
    }
    return {std::string(tenant) + '.' + subject, displayName(claims)};
}
}
