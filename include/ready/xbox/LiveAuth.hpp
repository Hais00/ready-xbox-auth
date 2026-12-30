// SPDX-License-Identifier: GPL-3.0-only
// C++ port of Xodus (commit 75c6fe755b245cfdb31086697c0d188e855c969a) Live device registration,
// CLEP challenge, SPLicense decoding, BCrypt RSA conversion, WS-Trust RST2.srf SOAP signing/decryption,
// and Launchme (commit 49362d1a5f94a98796514e296e648a20bdc56fda) TokenBroker login & Store tickets.
#pragma once

#include "Common.hpp"
#include "CredentialStore.hpp"

#include <array>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ready::xbox {

// --- Constants shared with Xodus 75c6fe75 and Launchme 49362d1a ---
constexpr std::string_view kTokenBrokerClientID = "000000004424da1f";
constexpr std::string_view kTokenBrokerUserAuthScope =
    "scope=service::user.auth.xboxlive.com::MBI_SSL&api-version=2.0";
constexpr std::string_view kXboxLiveScope =
    "scope=service::user.auth.xboxlive.com::mbi_ssl&api-version=2.0&clientid=000000004424da1f&ssoappgroup=none";
constexpr std::string_view kStoreHostingApp = "{d6d5a677-0872-4ab0-9442-bb792fce85c5}";
constexpr std::string_view kPassportTBScope = "http://Passport.NET/tb";
constexpr std::string_view kTokenBrokerUserAgent =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; MSAppHost/3.0) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/70.0.3538.102 Safari/537.36 Edge/18.26100";
constexpr std::string_view kLiveMSAUserAgent =
    "MSAWindows/55 (OS 10.0.26100.0.0 ge_release; IDK 10.0.26100.5074 ge_release; Cfg 16.000.29325.00; Test 0)";
constexpr std::string_view kDeviceCredentialKey = "ready-xbox-device";
constexpr std::string_view kDeviceTokenKey = "ready-xbox-device-sts";

// --- CLEP challenge (Xodus crates/xodus/src/clep/challenge.rs, models/clep.rs, hardware.rs) ---
struct ProvisionComponent {
    std::uint32_t name = 0;
    std::optional<std::string> value{};
    std::optional<std::string> error{};
};

void clepObfuscate(std::array<std::uint8_t, 2048>& buffer);
void clepDeobfuscate(std::array<std::uint8_t, 2048>& buffer);
std::pair<std::array<std::uint8_t, 2048>, std::array<std::uint8_t, 2048>>
buildLicenseChallenge(const std::array<std::uint8_t, 256>& smbios,
                      const std::array<std::uint8_t, 64>& diskSerial);
std::vector<ProvisionComponent> probeProvisionComponents();

// --- SPLicense (Xodus crates/xodus/src/licensing/splicense.rs, MIT LukeFZ/CikExtractor) ---
struct SPLicenseData {
    std::optional<std::array<std::uint8_t, 4096>> clepSignState{};
    std::optional<std::array<std::uint8_t, 4096>> encryptedDeviceKey{};
    std::vector<std::array<std::uint8_t, 40>> packedContentKeys{};
    std::string deviceID{};
};

SPLicenseData parseSPLicenseBase64(std::string_view base64Data);
std::array<std::uint8_t, 544> decryptClepSignStateRSA(const std::array<std::uint8_t, 4096>& rawState);
std::array<std::uint8_t, 32> decryptClepHmacSecret(const std::string& rawBinarySecret);
std::array<std::uint8_t, 16> deriveDeviceKey(const std::array<std::uint8_t, 4096>& rawEncryptedDeviceKey);
std::array<std::uint8_t, 32> unwrapContentKeyAES128(const std::array<std::uint8_t, 40>& packedKey,
                                                    const std::array<std::uint8_t, 16>& deviceKey);

// --- BCrypt RSA blob -> PKCS#1 RSAPrivateKey DER (Xodus crates/xodus/src/bcrypt.rs) ---
std::string bcryptRSAPrivateToPKCS1DER(const std::uint8_t* data, std::size_t size);
std::string signRSASHA256PKCS1DER(const std::string& pkcs1DER, std::string_view message);

// --- Live SOAP / WS-Trust RST2.srf ---
struct LiveTimestamp {
    std::string created{};
    std::string expires{};
};

struct LegacyToken {
    std::string keyName{};
    std::string tokenXML{};
    std::string binarySecret{};
    LiveTimestamp lifetime{};

    JSON toJSON() const;
    static LegacyToken fromJSON(const JSON& value);
    bool expiringWithin(std::int64_t now, std::int64_t marginSeconds) const;
};

struct DeviceRecord {
    std::string puid{};
    std::string hwid{};
    std::string deviceID{};
    std::string splicense{};
    std::string username{};
    std::string password{};

    JSON toJSON() const;
    static DeviceRecord fromJSON(const JSON& value);
};

struct LiveIssuedToken {
    std::string tokenType{};  // "urn:passport:legacy", "urn:passport:compact", "urn:passport:delegationcompact"
    std::string address{};
    std::string compactValue{};
    LegacyToken legacy{};
};

struct ExchangeOutcome {
    bool isFault = false;
    std::string inlineAuthURL{};
    std::string reqStatus{};
    std::vector<LiveIssuedToken> tokens{};
};

struct DAProperty {
    std::string daToken{};
    std::string daSessionKey{};
    std::string daStartTime{};
    std::string daExpires{};
    std::string stsInlineFlowToken{};
    std::string username{};
    std::string puid{};

    static DAProperty fromJSON(const JSON& value);
};

struct StoreTickets {
    std::string device{};
    std::string user{};
    std::string puid{};
};

// Crypto primitives exposed for tests.
std::array<std::uint8_t, 32> sp800108DeriveKey(const std::uint8_t* key, std::size_t keySize,
                                              std::string_view label, const std::uint8_t* context,
                                              std::size_t contextSize);
std::string aes256CBCDecrypt(std::string_view cipherValue, const std::array<std::uint8_t, 32>& key);
std::string aes256CBCEncrypt(std::string_view plaintext, const std::array<std::uint8_t, 32>& key,
                             const std::array<std::uint8_t, 16>& iv);
std::string signRSTXML(const std::string& xml, bool useRSA, const std::string& pkcs1DER,
                       const std::array<std::uint8_t, 32>& hmacSecret,
                       const std::array<std::uint8_t, 32>& nonce);
bool verifyRSTXMLSignature(const std::string& xml, bool useRSA,
                           const std::array<std::uint8_t, 32>& hmacSecret,
                           const std::string& nonceBase64);

// Live endpoints & TokenBroker UI parameters.
std::string tokenBrokerLoginURL(std::string_view market = "en-US");
JSON tokenBrokerLoginHeaders();
bool isAllowedInlineAuthURL(std::string_view url);

// Device provisioning & STS token exchange.
LegacyToken ensureDeviceToken(CredentialStore& store, const Transport& transport, const Clock& clock,
                              const Cancelled& cancelled = {}, bool forceReauth = false);
ExchangeOutcome exchangeDeviceToken(const LegacyToken& deviceToken, std::string_view hostingApp,
                                    std::string_view scope, bool tokenBrokerPolicy,
                                    const Transport& transport, const Clock& clock,
                                    const Cancelled& cancelled = {});
ExchangeOutcome exchangeUserToken(const LegacyToken& userToken, const std::string& username,
                                  const LegacyToken& deviceToken, const std::string& inlineFT,
                                  const std::string& inlineUX, std::string_view hostingApp,
                                  const std::vector<std::pair<std::string, bool>>& scopes,
                                  const Transport& transport, const Clock& clock,
                                  const Cancelled& cancelled = {});
/// Returns {compactTicket, rpsTicket ("d=" prefixed if delegated)}.
std::pair<std::string, std::string> requestXboxLiveTicket(const LegacyToken& userToken,
                                                          const std::string& username,
                                                          const LegacyToken& deviceToken,
                                                          const Transport& transport,
                                                          const Clock& clock,
                                                          const Cancelled& cancelled = {});
StoreTickets requestStoreTickets(const LegacyToken& userToken, const std::string& username,
                                 const std::string& puid, const LegacyToken& deviceToken,
                                 const Transport& transport, const Clock& clock,
                                 const Cancelled& cancelled = {});

}  // namespace ready::xbox
