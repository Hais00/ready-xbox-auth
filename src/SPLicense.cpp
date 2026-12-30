// SPDX-License-Identifier: GPL-3.0-only
// C++ port of Xodus crates/xodus/src/licensing/splicense.rs,
// commit 75c6fe755b245cfdb31086697c0d188e855c969a.
// Built based on CikExtractor:
//
// MIT License
//
// Copyright (c) 2022 LukeFZ
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
#include <ready/xbox/LiveAuth.hpp>

#include <CommonCrypto/CommonCryptor.h>

#include <cstring>

namespace ready::xbox {
namespace {

constexpr std::uint32_t kBlockClepSignState = 0x12du;
constexpr std::uint32_t kBlockLicenseDeviceId = 0xd2u;
constexpr std::uint32_t kBlockDeviceLicenseDeviceId = 0x02u;

std::uint32_t readLE32(const std::uint8_t* p) {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

void writeLE32(std::uint8_t* p, std::uint32_t v) {
    p[0] = static_cast<std::uint8_t>(v & 0xffu);
    p[1] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
    p[2] = static_cast<std::uint8_t>((v >> 16) & 0xffu);
    p[3] = static_cast<std::uint8_t>((v >> 24) & 0xffu);
}

std::array<std::uint8_t, 16> deriveKeyFromSchedule(const std::uint8_t* scheduleBytes) {
    std::uint32_t ks[58]{};
    for (std::size_t i = 0; i < 58; ++i) {
        ks[i] = readLE32(scheduleBytes + i * 4);
    }
    std::array<std::uint8_t, 16> key{};
    writeLE32(key.data() + 0, ks[46] ^ ks[56] ^ 0xE20DF371u ^ 0xCCB22FE6u);
    writeLE32(key.data() + 4, ks[36] ^ ks[47] ^ 0xDF080E39u);
    writeLE32(key.data() + 8, ks[40] ^ ks[51] ^ 0x6D09B2F5u ^ 0x2AE17AB9u);
    writeLE32(key.data() + 12, ks[30] ^ ks[41] ^ 0x37288CECu);
    return key;
}

void decryptAES128CBCZeroIV(const std::uint8_t* scheduleBytes, const std::uint8_t* input,
                            std::uint8_t* output, std::size_t length) {
    if (length == 0 || length % kCCBlockSizeAES128 != 0) {
        throw Error("invalid_response", "Invalid SPLicense cipher length");
    }
    const auto key = deriveKeyFromSchedule(scheduleBytes);
    const std::array<std::uint8_t, kCCBlockSizeAES128> zeroIV{};
    std::size_t moved = 0;
    const CCCryptorStatus status = CCCrypt(
        kCCDecrypt, kCCAlgorithmAES, 0 /* no padding */,
        key.data(), key.size(), zeroIV.data(),
        input, length, output, length, &moved);
    if (status != kCCSuccess || moved != length) {
        throw Error("invalid_response", "Failed to decrypt SPLicense block");
    }
}

std::string hexEncode(const std::uint8_t* data, std::size_t size) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    out.reserve(size * 2);
    for (std::size_t i = 0; i < size; ++i) {
        out += digits[data[i] >> 4];
        out += digits[data[i] & 0x0fu];
    }
    return out;
}

}  // namespace

SPLicenseData parseSPLicenseBase64(std::string_view base64Data) {
    const std::string raw = decodeBase64(base64Data);
    if (raw.size() < 8) {
        throw Error("invalid_response", "Invalid SPLicense header");
    }
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(raw.data());
    std::size_t pos = 8;  // 4-byte header + 4-byte offset
    SPLicenseData license;
    while (pos < raw.size()) {
        if (raw.size() - pos < 8) {
            throw Error("invalid_response", "Truncated SPLicense TLV header");
        }
        const std::uint32_t blockID = readLE32(bytes + pos);
        const std::uint32_t size = readLE32(bytes + pos + 4);
        pos += 8;
        if (size > raw.size() - pos) {
            throw Error("invalid_response", "Truncated SPLicense TLV payload");
        }
        if (blockID == kBlockClepSignState) {
            if (size != 4096) {
                throw Error("invalid_response", "Invalid ClepSignState size");
            }
            std::array<std::uint8_t, 4096> state{};
            std::memcpy(state.data(), bytes + pos, state.size());
            license.clepSignState = state;
        } else if (blockID == kBlockLicenseDeviceId || blockID == kBlockDeviceLicenseDeviceId) {
            license.deviceID = hexEncode(bytes + pos, size);
        }
        pos += size;
    }
    return license;
}

std::array<std::uint8_t, 544> decryptClepSignStateRSA(const std::array<std::uint8_t, 4096>& rawState) {
    // ClepSignState: version (u32 LE at 0), key_data[544] at 4, key_schedule[58] (232 bytes) at 548.
    const std::uint32_t version = readLE32(rawState.data());
    if (version != 4u) {
        throw Error("invalid_response", "Unsupported ClepSignState version");
    }
    std::array<std::uint8_t, 544> out{};
    decryptAES128CBCZeroIV(rawState.data() + 548, rawState.data() + 4, out.data(), out.size());
    return out;
}

std::array<std::uint8_t, 32> decryptClepHmacSecret(const std::string& rawBinarySecret) {
    const std::string decoded = decodeBase64(rawBinarySecret);
    if (decoded.size() != 4096) {
        throw Error("invalid_response", "Invalid ClepHmacState size");
    }
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(decoded.data());
    // ClepHmacState: version (u32 LE at 0), key_data[48] at 4, key_schedule[58] (232 bytes) at 52.
    const std::uint32_t version = readLE32(bytes);
    if (version != 4u) {
        throw Error("invalid_response", "Unsupported ClepHmacState version");
    }
    std::array<std::uint8_t, 48> decrypted{};
    decryptAES128CBCZeroIV(bytes + 52, bytes + 4, decrypted.data(), decrypted.size());
    std::array<std::uint8_t, 32> secret{};
    std::memcpy(secret.data(), decrypted.data() + 12, secret.size());
    return secret;
}

}  // namespace ready::xbox
