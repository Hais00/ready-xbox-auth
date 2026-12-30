// SPDX-License-Identifier: GPL-3.0-only
// C++ port of Xodus crates/xodus/src/clep/challenge.rs, models/clep.rs, and hardware.rs,
// commit 75c6fe755b245cfdb31086697c0d188e855c969a. Copyright (C) the Xodus contributors.
#include <ready/xbox/LiveAuth.hpp>

#include <bit>
#include <cstring>

namespace ready::xbox {
namespace {

constexpr std::uint32_t readLE32(const std::uint8_t* p) {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

constexpr void writeLE32(std::uint8_t* p, std::uint32_t v) {
    p[0] = static_cast<std::uint8_t>(v & 0xffu);
    p[1] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
    p[2] = static_cast<std::uint8_t>((v >> 16) & 0xffu);
    p[3] = static_cast<std::uint8_t>((v >> 24) & 0xffu);
}

constexpr std::uint64_t readLE64(const std::uint8_t* p) {
    return static_cast<std::uint64_t>(readLE32(p)) |
           (static_cast<std::uint64_t>(readLE32(p + 4)) << 32);
}

constexpr void writeLE64(std::uint8_t* p, std::uint64_t v) {
    writeLE32(p, static_cast<std::uint32_t>(v & 0xffffffffu));
    writeLE32(p + 4, static_cast<std::uint32_t>(v >> 32));
}

struct Cipher {
    static constexpr std::uint64_t kMagic = 0x2418162141393243ULL;
    static constexpr std::uint32_t kMagicLo = static_cast<std::uint32_t>(kMagic);
    static constexpr std::uint32_t kMagicHi = static_cast<std::uint32_t>(kMagic >> 32);
    static constexpr std::uint32_t kMagic01 = kMagicHi >> 16;
    static constexpr std::uint32_t kMagic02 = kMagicHi & 0xffffu;
    static constexpr std::uint32_t kMagic03 = kMagicLo >> 16;
    static constexpr std::uint32_t kMagic04 = kMagicLo & 0xffffu;

    static constexpr std::uint32_t round1(std::uint32_t x) {
        return kMagic04 * std::rotr(x ^ kMagicHi, 22) - std::rotr(x, 8);
    }
    static constexpr std::uint32_t round2(std::uint32_t x) {
        return kMagic04 * (std::rotr(x, 15) ^ kMagic01);
    }
    static constexpr std::uint32_t round3(std::uint32_t x) {
        return (x >> 9) + kMagic02 * std::rotl(x ^ kMagic03, 3);
    }
    static constexpr std::uint32_t round4(std::uint32_t x) {
        return std::rotr(x, 28) ^ (kMagic03 * std::rotr(x ^ kMagicHi, 9));
    }
    static constexpr std::uint32_t round5(std::uint32_t x) {
        return std::rotr(x, 12) + kMagic04 * std::rotr(x - kMagicHi, 14);
    }
    static constexpr std::uint32_t round6(std::uint32_t x) {
        return std::rotr(x, 11) ^ (kMagic01 * std::rotl(x ^ kMagic02, 2));
    }
    static constexpr std::uint32_t round7(std::uint32_t x) {
        return x - kMagicLo - kMagic02;
    }
    static constexpr std::uint32_t round8(std::uint32_t x) {
        return kMagic03 * std::rotl(x ^ kMagic01, 2) - std::rotr(x, 18);
    }
    static constexpr std::uint32_t round0(std::uint32_t x) {
        return kMagic04 * std::rotr(x - kMagicHi, 18) - std::rotr(x, 9);
    }
    static constexpr std::uint32_t whiten(std::uint32_t x) {
        return kMagic03 * std::rotr(x + kMagicHi, 10) - std::rotr(x, 29);
    }

    static constexpr std::pair<std::uint32_t, std::uint32_t> runRounds(std::uint32_t a, std::uint32_t b) {
        std::uint32_t t = 0;
        t = a ^ round1(b); a = b; b = t;
        t = a ^ round2(b); a = b; b = t;
        t = a ^ round3(b); a = b; b = t;
        t = a ^ round4(b); a = b; b = t;
        t = a ^ round5(b); a = b; b = t;
        t = a ^ round6(b); a = b; b = t;
        t = a ^ round7(b); a = b; b = t;
        t = a ^ round8(b); a = b; b = t;
        return {a, b};
    }

    static constexpr std::pair<std::uint32_t, std::uint32_t> runRoundsInverse(std::uint32_t a, std::uint32_t b) {
        std::uint32_t t = 0;
        t = b ^ round8(a); b = a; a = t;
        t = b ^ round7(a); b = a; a = t;
        t = b ^ round6(a); b = a; a = t;
        t = b ^ round5(a); b = a; a = t;
        t = b ^ round4(a); b = a; a = t;
        t = b ^ round3(a); b = a; a = t;
        t = b ^ round2(a); b = a; a = t;
        t = b ^ round1(a); b = a; a = t;
        return {a, b};
    }

    static constexpr std::uint32_t initialState() {
        const std::uint32_t k0 = ~(kMagic03 * std::rotr(kMagicHi, 10));
        return runRounds(0, k0).second;
    }

    std::uint32_t lo = 0;
    std::uint32_t hi = 0;
    std::uint64_t plain = 0;

    explicit constexpr Cipher(std::uint32_t iv)
        : lo(initialState() ^ iv), hi(0), plain(static_cast<std::uint64_t>(iv)) {}

    constexpr std::uint64_t encryptInt(std::uint64_t block) {
        const auto blockLo = static_cast<std::uint32_t>(block);
        const auto blockHi = static_cast<std::uint32_t>(block >> 32);
        const auto ppLo = static_cast<std::uint32_t>(plain);
        const auto ppHi = static_cast<std::uint32_t>(plain >> 32);

        const std::uint32_t r0 = lo ^ blockLo;
        const std::uint32_t r1 = hi ^ blockHi ^ round0(r0);
        const auto [r8, r9] = runRoundsInverse(r0, r1);

        const std::uint32_t newLo = ppLo ^ r8 ^ whiten(r9);
        const std::uint32_t newHi = r9 ^ ppHi;

        lo = newLo;
        hi = newHi;
        plain = block;
        return static_cast<std::uint64_t>(newLo) | (static_cast<std::uint64_t>(newHi) << 32);
    }

    constexpr std::uint64_t decryptInt(std::uint64_t block) {
        const auto newLo = static_cast<std::uint32_t>(block);
        const auto newHi = static_cast<std::uint32_t>(block >> 32);
        const auto oldLo = lo;
        const auto oldHi = hi;
        const auto ppLo = static_cast<std::uint32_t>(plain);
        const auto ppHi = static_cast<std::uint32_t>(plain >> 32);

        const std::uint32_t r9 = newHi ^ ppHi;
        const std::uint32_t r8 = newLo ^ ppLo ^ whiten(r9);
        const auto [r0, r1] = runRounds(r8, r9);

        const std::uint32_t blockLo = oldLo ^ r0;
        const std::uint32_t blockHi = oldHi ^ r1 ^ round0(r0);
        const std::uint64_t decrypted =
            static_cast<std::uint64_t>(blockLo) | (static_cast<std::uint64_t>(blockHi) << 32);

        lo = newLo;
        hi = newHi;
        plain = decrypted;
        return decrypted;
    }
};

static_assert(Cipher::kMagicLo == 0x41393243u);
static_assert(Cipher::kMagicHi == 0x24181621u);

}  // namespace

void clepObfuscate(std::array<std::uint8_t, 2048>& buffer) {
    const std::uint32_t iv = readLE32(buffer.data() + 4);
    Cipher cipher(iv);
    writeLE32(buffer.data() + 4, cipher.lo);
    for (std::size_t offset = 8; offset < buffer.size(); offset += 8) {
        const std::uint64_t enc = cipher.encryptInt(readLE64(buffer.data() + offset));
        writeLE64(buffer.data() + offset, enc);
    }
}

void clepDeobfuscate(std::array<std::uint8_t, 2048>& buffer) {
    const std::uint32_t obfuscatedLo = readLE32(buffer.data() + 4);
    const std::uint32_t iv = Cipher::initialState() ^ obfuscatedLo;
    Cipher cipher(iv);
    writeLE32(buffer.data() + 4, iv);
    for (std::size_t offset = 8; offset < buffer.size(); offset += 8) {
        const std::uint64_t dec = cipher.decryptInt(readLE64(buffer.data() + offset));
        writeLE64(buffer.data() + offset, dec);
    }
}

std::pair<std::array<std::uint8_t, 2048>, std::array<std::uint8_t, 2048>>
buildLicenseChallenge(const std::array<std::uint8_t, 256>& smbios,
                      const std::array<std::uint8_t, 64>& diskSerial) {
    // ClepV2 layout (packed, 2048 bytes):
    //   0..4    version = 2 (u32 LE)
    //   4..260  smbios[256]
    //   260..324 disk_serial[64]
    //   324..328 always_0 = 0
    //   328      always_1 = 1
    //   329..1260 unused_tpm[931]
    //   1260     is_windows_to_go = 0
    //   1261..1409 enscrowed_device_key[148]
    //   1409..2048 reserved[639]
    std::array<std::uint8_t, 2048> v2{};
    writeLE32(v2.data(), 2u);
    std::memcpy(v2.data() + 4, smbios.data(), smbios.size());
    std::memcpy(v2.data() + 260, diskSerial.data(), diskSerial.size());
    writeLE32(v2.data() + 324, 0u);
    v2[328] = 1u;

    // ClepV4 layout (packed, 2048 bytes):
    //   0..4     version = 4 (u32 LE)
    //   4..260   smbios[256]
    //   260..324 disk_serial[64]
    //   324      tpm_status = 0
    //   325..607 tpm_srk_public_area[282]
    //   607..829 tpm_srk_public_area_reserved[222]
    //   829..970 tpm_srk_certification_data[141]
    //   970..1226 tpm_srk_certification_signature[256]
    //   1226     is_windows_to_go = 0
    //   1227..1231 debugger_enabled = 0
    //   1231..1235 debuger_not_present = 1
    //   1235..1383 enscrowed_device_key[148]
    //   1383..2048 reserved[665]
    std::array<std::uint8_t, 2048> v4{};
    writeLE32(v4.data(), 4u);
    std::memcpy(v4.data() + 4, smbios.data(), smbios.size());
    std::memcpy(v4.data() + 260, diskSerial.data(), diskSerial.size());
    writeLE32(v4.data() + 1231, 1u);

    clepObfuscate(v2);
    clepObfuscate(v4);
    return {v2, v4};
}

std::vector<ProvisionComponent> probeProvisionComponents() {
    // Matches Xodus hardware.rs on platforms without x86 SMBIOS tables (e.g. Apple Silicon):
    // zeroed SMBIOS buffer, 1-byte drive serial placeholder (0x00), and error -2147024894
    // (ERROR_FILE_NOT_FOUND) for unavailable SMBIOS/TPM components.
    std::array<std::uint8_t, 256> smbios{};
    std::array<std::uint8_t, 64> drive{};
    const auto [clepv2, clepv4] = buildLicenseChallenge(smbios, drive);

    auto err = [](std::uint32_t id) -> ProvisionComponent {
        return {id, std::nullopt, "-2147024894"};
    };
    auto val = [](std::uint32_t id, std::string value) -> ProvisionComponent {
        return {id, std::move(value), std::nullopt};
    };

    std::vector<ProvisionComponent> components;
    components.reserve(10);
    components.push_back(val(4113, "AA=="));
    components.push_back(err(4101));
    components.push_back(val(8196, base64(std::string_view(reinterpret_cast<const char*>(clepv2.data()), clepv2.size()))));
    components.push_back(val(8197, base64(std::string_view(reinterpret_cast<const char*>(clepv4.data()), clepv4.size()))));
    components.push_back(err(4100));
    components.push_back(err(4101));
    components.push_back(err(4102));
    components.push_back(val(4145, "AQAAAA=="));
    components.push_back(err(4160));
    components.push_back(err(4161));
    return components;
}

}  // namespace ready::xbox
