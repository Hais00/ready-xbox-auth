// SPDX-License-Identifier: GPL-3.0-only
#include <ready/xbox/Common.hpp>

#include <CommonCrypto/CommonDigest.h>
#include <CommonCrypto/CommonHMAC.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>

namespace ready::xbox {
namespace {
constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
constexpr std::string_view stdAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
constexpr std::string_view alphanumeric = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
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

std::string base64(std::string_view bytes) {
    std::string text;
    text.reserve(((bytes.size() + 2) / 3) * 4);
    for (std::size_t offset = 0; offset < bytes.size(); offset += 3) {
        const auto first = static_cast<unsigned char>(bytes[offset]);
        const bool hasSecond = offset + 1 < bytes.size();
        const bool hasThird = offset + 2 < bytes.size();
        const auto second = hasSecond ? static_cast<unsigned char>(bytes[offset + 1]) : 0;
        const auto third = hasThird ? static_cast<unsigned char>(bytes[offset + 2]) : 0;
        text += stdAlphabet[first >> 2];
        text += stdAlphabet[((first & 3) << 4) | (second >> 4)];
        text += hasSecond ? stdAlphabet[((second & 15) << 2) | (third >> 6)] : '=';
        text += hasThird ? stdAlphabet[third & 63] : '=';
    }
    return text;
}

std::string decodeBase64(std::string_view text) {
    std::string cleaned;
    cleaned.reserve(text.size());
    for (const char ch : text) {
        if (ch != '\r' && ch != '\n' && ch != ' ' && ch != '\t') {
            cleaned += ch;
        }
    }
    if (cleaned.empty() || cleaned.size() % 4 != 0) {
        return {};
    }
    std::string bytes;
    bytes.reserve((cleaned.size() / 4) * 3);
    for (std::size_t offset = 0; offset < cleaned.size(); offset += 4) {
        const char c0 = cleaned[offset], c1 = cleaned[offset + 1];
        const char c2 = cleaned[offset + 2], c3 = cleaned[offset + 3];
        const auto v0 = stdAlphabet.find(c0);
        const auto v1 = stdAlphabet.find(c1);
        if (v0 == stdAlphabet.npos || v1 == stdAlphabet.npos) {
            return {};
        }
        const bool pad2 = c2 == '=';
        const bool pad3 = c3 == '=';
        if ((pad2 && !pad3) || ((pad2 || pad3) && offset + 4 != cleaned.size())) {
            return {};
        }
        const auto v2 = pad2 ? 0 : stdAlphabet.find(c2);
        const auto v3 = pad3 ? 0 : stdAlphabet.find(c3);
        if (v2 == stdAlphabet.npos || v3 == stdAlphabet.npos) {
            return {};
        }
        bytes += static_cast<char>((v0 << 2) | (v1 >> 4));
        if (!pad2) {
            bytes += static_cast<char>(((v1 & 15) << 4) | (v2 >> 2));
        }
        if (!pad3) {
            bytes += static_cast<char>(((v2 & 3) << 6) | v3);
        }
    }
    return bytes;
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

std::string hmacSHA256(std::string_view key, std::string_view data) {
    std::string digest(CC_SHA256_DIGEST_LENGTH, '\0');
    CCHmac(kCCHmacAlgSHA256, key.data(), key.size(), data.data(), data.size(), digest.data());
    return digest;
}

std::string randomBytes(std::size_t count) {
    std::string bytes(count, '\0');
    if (count > 0) {
        arc4random_buf(bytes.data(), count);
    }
    return bytes;
}

std::string randomAlphanumeric(std::size_t count) {
    std::string text;
    text.reserve(count);
    for (std::size_t index = 0; index < count; ++index) {
        text += alphanumeric[arc4random_uniform(static_cast<std::uint32_t>(alphanumeric.size()))];
    }
    return text;
}

std::string randomUUID(bool uppercase) {
    std::array<unsigned char, 16> bytes{};
    arc4random_buf(bytes.data(), bytes.size());
    bytes[6] = static_cast<unsigned char>((bytes[6] & 0x0f) | 0x40);
    bytes[8] = static_cast<unsigned char>((bytes[8] & 0x3f) | 0x80);
    char buffer[37]{};
    const char* fmt = uppercase
        ? "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X"
        : "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x";
    std::snprintf(buffer, sizeof(buffer), fmt,
                  bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                  bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]);
    return std::string(buffer, 36);
}

std::string randomToken() {
    return base64URL(randomBytes(32));
}

std::string formatISO8601(std::int64_t epoch) {
    const std::time_t raw = static_cast<std::time_t>(epoch);
    std::tm utc{};
    gmtime_r(&raw, &utc);
    char buffer[32]{};
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", &utc);
    return std::string(buffer);
}

std::int64_t parseISO8601(std::string_view text) {
    if (text.size() < 20 || text.size() > 40) {
        return 0;
    }
    auto digit = [&](std::size_t index) -> int {
        const char ch = text[index];
        return ch >= '0' && ch <= '9' ? ch - '0' : -1;
    };
    auto number = [&](std::size_t start, std::size_t count) -> int {
        int value = 0;
        for (std::size_t i = 0; i < count; ++i) {
            const int d = digit(start + i);
            if (d < 0) return -1;
            value = value * 10 + d;
        }
        return value;
    };
    if (text[4] != '-' || text[7] != '-' || (text[10] != 'T' && text[10] != 't') ||
        text[13] != ':' || text[16] != ':') {
        return 0;
    }
    const int year = number(0, 4);
    const int month = number(5, 2);
    const int day = number(8, 2);
    const int hour = number(11, 2);
    const int minute = number(14, 2);
    const int second = number(17, 2);
    if (year < 1970 || month < 1 || month > 12 || day < 1 || day > 31 ||
        hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 60) {
        return 0;
    }
    std::size_t pos = 19;
    if (pos < text.size() && text[pos] == '.') {
        ++pos;
        const std::size_t start = pos;
        while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') {
            ++pos;
        }
        if (pos == start) {
            return 0;
        }
    }
    int offsetSeconds = 0;
    if (pos + 1 == text.size() && (text[pos] == 'Z' || text[pos] == 'z')) {
        offsetSeconds = 0;
    } else if (pos + 6 == text.size() && (text[pos] == '+' || text[pos] == '-') && text[pos + 3] == ':') {
        const int offH = number(pos + 1, 2);
        const int offM = number(pos + 4, 2);
        if (offH < 0 || offH > 23 || offM < 0 || offM > 59) {
            return 0;
        }
        offsetSeconds = (offH * 3600 + offM * 60) * (text[pos] == '+' ? 1 : -1);
    } else {
        return 0;
    }
    std::tm utc{};
    utc.tm_year = year - 1900;
    utc.tm_mon = month - 1;
    utc.tm_mday = day;
    utc.tm_hour = hour;
    utc.tm_min = minute;
    utc.tm_sec = second;
    utc.tm_isdst = 0;
    const std::time_t value = timegm(&utc);
    return value == static_cast<std::time_t>(-1) ? 0 : static_cast<std::int64_t>(value) - offsetSeconds;
}

std::string xmlEscape(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (const char ch : text) {
        switch (ch) {
        case '&': out += "&amp;"; break;
        case '<': out += "&lt;"; break;
        case '>': out += "&gt;"; break;
        case '"': out += "&quot;"; break;
        case '\'': out += "&apos;"; break;
        default: out += ch; break;
        }
    }
    return out;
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
