// SPDX-License-Identifier: GPL-3.0-only
#include <ready/xbox/Common.hpp>

#include <CommonCrypto/CommonDigest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdlib>

namespace ready::xbox {
namespace {
constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
}

std::int64_t systemClock() {
    using namespace std::chrono;
    return duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
}

JSON parseObject(std::string_view text) {
    auto value = JSON::parse(text, nullptr, false);
    if (!value.is_object()) {
        throw Error("invalid_response", "The service returned an invalid response");
    }
    return value;
}

std::string stringField(const JSON& object, std::string_view key) {
    if (object.is_object()) {
        const auto member = object.find(key);
        if (member != object.end() && member->is_string()) {
            return member->get<std::string>();
        }
    }
    return {};
}

std::string base64URL(std::string_view bytes) {
    std::string text;
    text.reserve((bytes.size() * 4 + 2) / 3);
    std::uint32_t bits = 0;
    int count = 0;
    for (const unsigned char byte : bytes) {
        bits = bits << 8 | byte;
        for (count += 8; count >= 6;) {
            count -= 6;
            text += alphabet[bits >> count & 63];
        }
    }
    if (count > 0) {
        text += alphabet[bits << (6 - count) & 63];
    }
    return text;
}

std::string decodeBase64URL(std::string_view text) {
    if (text.size() % 4 == 1) {
        return {};
    }
    std::string bytes;
    bytes.reserve(text.size() * 3 / 4);
    std::uint32_t bits = 0;
    int count = 0;
    for (const char character : text) {
        const auto value = alphabet.find(character);
        if (value == alphabet.npos) {
            return {};
        }
        bits = bits << 6 | static_cast<std::uint32_t>(value);
        count += 6;
        if (count >= 8) {
            count -= 8;
            bytes += static_cast<char>(bits >> count & 255);
        }
    }
    return bytes;
}

std::string percentEncode(std::string_view value) {
    constexpr std::string_view digits = "0123456789ABCDEF";
    std::string text;
    for (const unsigned char byte : value) {
        const bool plain = (byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z') ||
            (byte >= '0' && byte <= '9') || byte == '-' || byte == '.' || byte == '_' || byte == '~';
        if (plain) {
            text += static_cast<char>(byte);
        } else {
            text += '%';
            text += digits[byte >> 4];
            text += digits[byte & 15];
        }
    }
    return text;
}

std::string formEncode(const Fields& values) {
    std::string text;
    for (const auto& [key, value] : values) {
        if (!text.empty()) {
            text += '&';
        }
        text += percentEncode(key) + '=' + percentEncode(value);
    }
    return text;
}

std::string sha256(std::string_view bytes) {
    std::string digest(CC_SHA256_DIGEST_LENGTH, '\0');
    CC_SHA256(bytes.data(), static_cast<CC_LONG>(bytes.size()), reinterpret_cast<unsigned char*>(digest.data()));
    return digest;
}

std::string randomToken() {
    std::array<char, 32> bytes{};
    arc4random_buf(bytes.data(), bytes.size());
    return base64URL({bytes.data(), bytes.size()});
}

bool equalSecrets(std::string_view left, std::string_view right) {
    if (left.size() != right.size()) {
        return false;
    }
    unsigned char difference = 0;
    for (std::size_t index = 0; index < left.size(); ++index) {
        difference |= static_cast<unsigned char>(left[index] ^ right[index]);
    }
    return difference == 0;
}

bool isVisible(std::string_view value, std::size_t maximum) {
    return !value.empty() && value.size() <= maximum &&
        std::all_of(value.begin(), value.end(), [](unsigned char byte) { return byte > 32 && byte < 127; });
}

void wipe(std::string& secret) {
    volatile char* bytes = secret.data();
    for (std::size_t index = 0; index < secret.size(); ++index) {
        bytes[index] = 0;
    }
    secret.clear();
}
}
