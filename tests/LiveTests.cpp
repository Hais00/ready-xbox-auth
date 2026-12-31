// SPDX-License-Identifier: GPL-3.0-only
#include <ready/xbox/AccountManager.hpp>
#include <ready/xbox/LiveAuth.hpp>
#include <ready/xbox/MinecraftAuth.hpp>
#include <ready/xbox/StoreLibrary.hpp>
#include <ready/xbox/XboxStoreInstall.hpp>

#include <CommonCrypto/CommonCryptor.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

#include <array>
#include <cassert>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

using namespace ready::xbox;

namespace {

void check(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << "\n";
        std::exit(1);
    }
}

void writeLE32(std::uint8_t* p, std::uint32_t v) {
    p[0] = static_cast<std::uint8_t>(v & 0xffu);
    p[1] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
    p[2] = static_cast<std::uint8_t>((v >> 16) & 0xffu);
    p[3] = static_cast<std::uint8_t>((v >> 24) & 0xffu);
}

std::uint32_t readLE32(const std::uint8_t* p) {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

std::array<std::uint8_t, 16> splKeyFromSchedule(const std::uint32_t ks[58]) {
    std::array<std::uint8_t, 16> key{};
    writeLE32(key.data() + 0, ks[46] ^ ks[56] ^ 0xE20DF371u ^ 0xCCB22FE6u);
    writeLE32(key.data() + 4, ks[36] ^ ks[47] ^ 0xDF080E39u);
    writeLE32(key.data() + 8, ks[40] ^ ks[51] ^ 0x6D09B2F5u ^ 0x2AE17AB9u);
    writeLE32(key.data() + 12, ks[30] ^ ks[41] ^ 0x37288CECu);
    return key;
}

std::vector<std::uint8_t> aes128CBCEncryptZeroIV(const std::uint32_t ks[58],
                                                 const std::uint8_t* data, std::size_t len) {
    const auto key = splKeyFromSchedule(ks);
    const std::array<std::uint8_t, 16> iv{};
    std::vector<std::uint8_t> out(len, 0);
    std::size_t moved = 0;
    const auto status = CCCrypt(kCCEncrypt, kCCAlgorithmAES, 0, key.data(), key.size(),
                                iv.data(), data, len, out.data(), out.size(), &moved);
    check(status == kCCSuccess && moved == len, "AES-128-CBC encrypt");
    return out;
}

std::vector<std::uint8_t> makeClepHmacStateB64Bytes(const std::array<std::uint8_t, 32>& secret) {
    std::uint32_t ks[58]{};
    for (std::uint32_t i = 0; i < 58; ++i) ks[i] = 0x10203040u + i * 17u;
    std::array<std::uint8_t, 48> plain{};
    std::memcpy(plain.data() + 12, secret.data(), secret.size());
    const auto enc = aes128CBCEncryptZeroIV(ks, plain.data(), plain.size());

    std::vector<std::uint8_t> state(4096, 0);
    writeLE32(state.data(), 4u);
    std::memcpy(state.data() + 4, enc.data(), enc.size());
    for (std::size_t i = 0; i < 58; ++i) writeLE32(state.data() + 52 + i * 4, ks[i]);
    return state;
}

std::string makeClepHmacStateBase64(const std::array<std::uint8_t, 32>& secret) {
    const auto raw = makeClepHmacStateB64Bytes(secret);
    return base64(std::string_view(reinterpret_cast<const char*>(raw.data()), raw.size()));
}

// Parse ASN.1 DER length and integers from Security.framework PKCS#1 RSAPrivateKey DER.
std::size_t readDERLen(const std::uint8_t* data, std::size_t size, std::size_t& pos) {
    check(pos < size, "DER length byte");
    std::uint8_t b = data[pos++];
    if ((b & 0x80u) == 0) return b;
    std::size_t count = b & 0x7fu;
    check(count > 0 && count <= 4 && pos + count <= size, "DER long length");
    std::size_t len = 0;
    for (std::size_t i = 0; i < count; ++i) len = (len << 8) | data[pos++];
    return len;
}

std::vector<std::uint8_t> readDERInt(const std::uint8_t* data, std::size_t size, std::size_t& pos) {
    check(pos < size && data[pos++] == 0x02, "DER integer tag");
    std::size_t len = readDERLen(data, size, pos);
    check(pos + len <= size, "DER integer bounds");
    std::vector<std::uint8_t> out(data + pos, data + pos + len);
    pos += len;
    if (!out.empty() && out[0] == 0x00) out.erase(out.begin());
    return out;
}

struct GeneratedRSA {
    SecKeyRef priv = nullptr;
    SecKeyRef pub = nullptr;
    std::vector<std::uint8_t> rsa2Blob;
    ~GeneratedRSA() {
        if (priv) CFRelease(priv);
        if (pub) CFRelease(pub);
    }
};

GeneratedRSA makeRealRSA2048() {
    GeneratedRSA res;
    int bits = 2048;
    CFNumberRef keySize = CFNumberCreate(nullptr, kCFNumberIntType, &bits);
    const void* keys[] = {kSecAttrKeyType, kSecAttrKeySizeInBits};
    const void* vals[] = {kSecAttrKeyTypeRSA, keySize};
    CFDictionaryRef attrs = CFDictionaryCreate(nullptr, keys, vals, 2,
                                               &kCFTypeDictionaryKeyCallBacks,
                                               &kCFTypeDictionaryValueCallBacks);
    CFErrorRef err = nullptr;
    res.priv = SecKeyCreateRandomKey(attrs, &err);
    CFRelease(attrs);
    CFRelease(keySize);
    check(res.priv != nullptr, "SecKeyCreateRandomKey RSA-2048");
    res.pub = SecKeyCopyPublicKey(res.priv);
    check(res.pub != nullptr, "SecKeyCopyPublicKey");

    CFDataRef ext = SecKeyCopyExternalRepresentation(res.priv, &err);
    check(ext != nullptr, "SecKeyCopyExternalRepresentation");
    const auto* bytes = CFDataGetBytePtr(ext);
    const std::size_t len = static_cast<std::size_t>(CFDataGetLength(ext));
    std::size_t pos = 0;
    check(bytes[pos++] == 0x30, "PKCS#1 sequence");
    (void)readDERLen(bytes, len, pos);
    (void)readDERInt(bytes, len, pos);  // version
    auto n = readDERInt(bytes, len, pos);
    auto e = readDERInt(bytes, len, pos);
    (void)readDERInt(bytes, len, pos);  // d
    auto p = readDERInt(bytes, len, pos);
    auto q = readDERInt(bytes, len, pos);
    CFRelease(ext);

    res.rsa2Blob.resize(24 + e.size() + n.size() + p.size() + q.size(), 0);
    writeLE32(res.rsa2Blob.data() + 0, 0x32415352u);  // "RSA2"
    writeLE32(res.rsa2Blob.data() + 4, 2048u);
    writeLE32(res.rsa2Blob.data() + 8, static_cast<std::uint32_t>(e.size()));
    writeLE32(res.rsa2Blob.data() + 12, static_cast<std::uint32_t>(n.size()));
    writeLE32(res.rsa2Blob.data() + 16, static_cast<std::uint32_t>(p.size()));
    writeLE32(res.rsa2Blob.data() + 20, static_cast<std::uint32_t>(q.size()));
    std::size_t off = 24;
    std::memcpy(res.rsa2Blob.data() + off, e.data(), e.size()); off += e.size();
    std::memcpy(res.rsa2Blob.data() + off, n.data(), n.size()); off += n.size();
    std::memcpy(res.rsa2Blob.data() + off, p.data(), p.size()); off += p.size();
    std::memcpy(res.rsa2Blob.data() + off, q.data(), q.size());
    return res;
}

std::string makeSPLicenseBase64(const std::vector<std::uint8_t>& rsaBlob, const std::string& deviceIDBytes) {
    std::array<std::uint8_t, 544> plain{};
    check(rsaBlob.size() <= plain.size(), "RSA2 blob fits in 544 bytes");
    std::memcpy(plain.data(), rsaBlob.data(), rsaBlob.size());
    std::uint32_t ks[58]{};
    for (std::uint32_t i = 0; i < 58; ++i) ks[i] = 0x55aa0001u ^ (i * 2654435761u);
    const auto enc = aes128CBCEncryptZeroIV(ks, plain.data(), plain.size());

    std::array<std::uint8_t, 4096> signState{};
    writeLE32(signState.data(), 4u);
    std::memcpy(signState.data() + 4, enc.data(), enc.size());
    for (std::size_t i = 0; i < 58; ++i) writeLE32(signState.data() + 548 + i * 4, ks[i]);

    std::vector<std::uint8_t> sp;
    sp.resize(8, 0);  // header + offset
    // BlockId::LicenseDeviceId = 0xd2
    std::uint8_t tlv[8]{};
    writeLE32(tlv, 0xd2u);
    writeLE32(tlv + 4, static_cast<std::uint32_t>(deviceIDBytes.size()));
    sp.insert(sp.end(), tlv, tlv + 8);
    sp.insert(sp.end(), deviceIDBytes.begin(), deviceIDBytes.end());
    // BlockId::ClepSignState = 0x12d
    writeLE32(tlv, 0x12du);
    writeLE32(tlv + 4, static_cast<std::uint32_t>(signState.size()));
    sp.insert(sp.end(), tlv, tlv + 8);
    sp.insert(sp.end(), signState.begin(), signState.end());
    return base64(std::string_view(reinterpret_cast<const char*>(sp.data()), sp.size()));
}

void testCLEPRoundTrip() {
    std::array<std::uint8_t, 256> smbios{};
    std::array<std::uint8_t, 64> disk{};
    const std::string sample = "SMBIOS-TEST-DATA";
    std::memcpy(smbios.data(), sample.data(), sample.size());
    disk.fill(7u);

    auto [v2, v4] = buildLicenseChallenge(smbios, disk);
    clepDeobfuscate(v2);
    clepDeobfuscate(v4);

    check(readLE32(v2.data()) == 2u, "CLEPv2 version");
    check(std::memcmp(v2.data() + 4, smbios.data(), smbios.size()) == 0, "CLEPv2 smbios");
    check(std::memcmp(v2.data() + 260, disk.data(), disk.size()) == 0, "CLEPv2 disk");
    check(v2[328] == 1u, "CLEPv2 always_1");

    check(readLE32(v4.data()) == 4u, "CLEPv4 version");
    check(std::memcmp(v4.data() + 4, smbios.data(), smbios.size()) == 0, "CLEPv4 smbios");
    check(std::memcmp(v4.data() + 260, disk.data(), disk.size()) == 0, "CLEPv4 disk");
    check(readLE32(v4.data() + 1231) == 1u, "CLEPv4 debugger_not_present");

    const auto components = probeProvisionComponents();
    check(components.size() == 10, "probeProvisionComponents count");
}

void testSPLicenseAndBCryptRSA() {
    auto rsa = makeRealRSA2048();
    const std::string spB64 = makeSPLicenseBase64(rsa.rsa2Blob, "dev123");
    const SPLicenseData parsed = parseSPLicenseBase64(spB64);
    check(parsed.clepSignState.has_value(), "SPLicense contains ClepSignState");
    check(!parsed.deviceID.empty(), "SPLicense contains deviceID");

    const auto decryptedRSA = decryptClepSignStateRSA(*parsed.clepSignState);
    check(std::memcmp(decryptedRSA.data(), rsa.rsa2Blob.data(), rsa.rsa2Blob.size()) == 0,
          "ClepSignState decrypted RSA blob matches");

    const auto t0 = std::chrono::steady_clock::now();
    const std::string pkcs1 = bcryptRSAPrivateToPKCS1DER(decryptedRSA.data(), decryptedRSA.size());
    const std::string msg = "ready-xbox-rsa-2048-signing-test";
    const std::string sig = signRSASHA256PKCS1DER(pkcs1, msg);
    const auto t1 = std::chrono::steady_clock::now();
    std::cout << "RSA-2048 BCrypt->PKCS1->sign took "
              << std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count() << " ms\n";

    CFDataRef msgData = CFDataCreate(nullptr, reinterpret_cast<const UInt8*>(msg.data()), static_cast<CFIndex>(msg.size()));
    CFDataRef sigData = CFDataCreate(nullptr, reinterpret_cast<const UInt8*>(sig.data()), static_cast<CFIndex>(sig.size()));
    CFErrorRef err = nullptr;
    const Boolean verified = SecKeyVerifySignature(
        rsa.pub, kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256, msgData, sigData, &err);
    CFRelease(msgData);
    CFRelease(sigData);
    check(verified == TRUE, "SecKeyVerifySignature validates BCrypt RSA-2048 signature");

    std::array<std::uint8_t, 32> secret{};
    for (std::size_t i = 0; i < secret.size(); ++i) secret[i] = static_cast<std::uint8_t>(i + 1);
    const std::string hmacStateB64 = makeClepHmacStateBase64(secret);
    const auto recovered = decryptClepHmacSecret(hmacStateB64);
    check(recovered == secret, "ClepHmacState decrypt matches secret");
}

void testAESAndXMLDSig() {
    std::array<std::uint8_t, 32> key{};
    std::array<std::uint8_t, 16> iv{};
    for (std::size_t i = 0; i < 32; ++i) key[i] = static_cast<std::uint8_t>(i * 3 + 1);
    for (std::size_t i = 0; i < 16; ++i) iv[i] = static_cast<std::uint8_t>(i + 9);

    bool threwShort = false;
    try {
        (void)aes256CBCDecrypt(std::string(15, '\0'), key);
    } catch (const Error&) {
        threwShort = true;
    }
    check(threwShort, "rejects AES payload shorter than 16-byte IV");

    const std::string bigPlain(9000, 'x');
    const std::string cipher = aes256CBCEncrypt(bigPlain, key, iv);
    const std::string decoded = aes256CBCDecrypt(cipher, key);
    check(decoded == bigPlain, "AES-256-CBC round-trips plaintext > 8 KiB");

    std::array<std::uint8_t, 32> nonce{};
    nonce.fill(0x42);
    const std::string unsignedXML =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\""
        " xmlns:wsse=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd\""
        " xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\">"
        "<s:Header><wsse:Security>"
        "<wsu:Timestamp wsu:Id=\"Timestamp\"><wsu:Created>2026-01-01T00:00:00Z</wsu:Created></wsu:Timestamp>"
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\">"
        "<SignedInfo>"
        "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>"
        "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>"
        "<Reference URI=\"#Timestamp\"><Transforms><Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/></Transforms>"
        "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><DigestValue/></Reference>"
        "</SignedInfo><SignatureValue/></Signature></wsse:Security></s:Header><s:Body/></s:Envelope>";
    const std::string signedXML = signRSTXML(unsignedXML, false, {}, key, nonce);
    const std::string nonceB64 = base64(std::string_view(reinterpret_cast<const char*>(nonce.data()), nonce.size()));
    check(verifyRSTXMLSignature(signedXML, false, key, nonceB64), "verify signed XML-DSig");
    std::string tampered = signedXML;
    const auto pos = tampered.find("2026-01-01");
    check(pos != std::string::npos, "find timestamp");
    tampered[pos + 3] = '7';
    check(!verifyRSTXMLSignature(tampered, false, key, nonceB64), "reject tampered XML-DSig");

    check(isAllowedInlineAuthURL("https://login.live.com/oauth20_authorize.srf?x=1"), "allow login.live.com");
    check(isAllowedInlineAuthURL("https://account.live.com/proofs/Manage"), "allow account.live.com");
    check(!isAllowedInlineAuthURL("http://login.live.com/a"), "reject http inline URL");
    check(!isAllowedInlineAuthURL("https://evil.example/login.live.com"), "reject evil host");
    check(!isAllowedInlineAuthURL("https://user@login.live.com/a"), "reject userinfo");
}

void testStoreHelpers() {
    const JSON recent = JSON::parse(
        R"([{"siglId":"06323672-b8c8-43cc-b0de-32d5a9834749"},{"id":"9NBLGGH4R315"},{"id":"bad"},{"id":"9NBLGGH4R315"},{"id":"9P4D0K92BM7V"}])");
    const auto ids = parseRecentGamePassIDs(recent);
    check(ids.size() == 2 && ids[0] == "9NBLGGH4R315" && ids[1] == "9P4D0K92BM7V", "recent IDs");
    check(parseXboxXUID(JSON::parse(R"({"profileUsers":[{"id":"2535432109876543"}]})")) == "2535432109876543", "xuid");
    check(parseXboxXUID(JSON::parse(R"({"profileUsers":[{"id":"abc"}]})")).empty(), "invalid xuid");

    const JSON bundle = JSON::parse(R"({"DisplaySkuAvailabilities":[
      {"Sku":{"SkuType":"full","Properties":{"IsTrial":false,"BundledSkus":[{"BigId":"9nblggh4r315"},{"BigId":"x"}]}}},
      {"Sku":{"SkuType":"trial","Properties":{"IsTrial":false,"BundledSkus":[{"BigId":"9P4D0K92BM7V"}]}}},
      {"Sku":{"Properties":{"IsTrial":false,"IsPreOrder":true,"BundledSkus":[{"BigId":"9WZDNCRFJ3TJ"}]}}}
    ]})");
    const auto children = extractBundleChildren(bundle);
    check(children.size() == 1 && children[0] == "9NBLGGH4R315", "bundle children");

    const JSON addonProd = JSON::parse(R"({
      "ProductId":"9nexpansion1","ProductType":"Durable",
      "LocalizedProperties":[{"ProductTitle":" Deep Expansion ","Images":[{"ImagePurpose":"BoxArt","Width":20,"Uri":"//img.test/a.png"}]}],
      "MarketProperties":[{"RelatedProducts":[{"RelationshipType":"addOnParent","RelatedProductId":"9nblggh4r315"}]}],
      "DisplaySkuAvailabilities":[{"Sku":{"Properties":{"IsTrial":false,"Packages":[{"PackageFormat":"MSIXVC","Architectures":["x64"],"PlatformDependencies":[{"PlatformName":"Windows.Desktop"}]}]}}}]
    })");
    std::string parent;
    const JSON addon = describeStoreAddon(addonProd, parent);
    check(parent == "9NBLGGH4R315" && addon["productId"] == "9NEXPANSION1" && addon["content"] == true &&
          addon["image"] == "https://img.test/a.png", "describeStoreAddon");
}

void testTokenBrokerEndToEndAndLibrary() {
    auto rsa = makeRealRSA2048();
    const std::string spB64 = makeSPLicenseBase64(rsa.rsa2Blob, "dev123");
    std::array<std::uint8_t, 32> deviceSecret{};
    deviceSecret.fill(0x33);
    const std::string clepHmacB64 = makeClepHmacStateBase64(deviceSecret);
    auto store = std::make_shared<MemoryStore>();
    std::int64_t now = 1767225600;  // 2026-01-01T00:00:00Z
    auto clock = [&] { return now; };

    int rstCount = 0;
    int collectionsPage = 0;
    bool sawDelegatedXboxTicket = false;
    bool sawRawStoreTickets = false;
    bool sawDeviceAdd = false;

    auto makeEncryptedEnvelope = [&](const std::string& bodyXML, const std::string& ppXML = {}) {
        const std::string nonceRaw(32, '\x55');
        const std::string nonceB64 = base64(nonceRaw);
        const auto derived = sp800108DeriveKey(
            deviceSecret.data(), deviceSecret.size(),
            "WS-SecureConversationWS-SecureConversation",
            reinterpret_cast<const std::uint8_t*>(nonceRaw.data()), nonceRaw.size());
        std::array<std::uint8_t, 16> iv{};
        iv.fill(0x11);
        const std::string bodyEnc = base64(aes256CBCEncrypt(bodyXML, derived, iv));
        std::string ppPart;
        if (!ppXML.empty()) {
            const std::string ppEnc = base64(aes256CBCEncrypt(ppXML, derived, iv));
            ppPart = "<psf:EncryptedPP><EncryptedData>"
                     "<ds:KeyInfo><wsse:SecurityTokenReference><wsse:Reference URI=\"#RespKey\"/></wsse:SecurityTokenReference></ds:KeyInfo>"
                     "<CipherData><CipherValue>" + ppEnc + "</CipherValue></CipherData></EncryptedData></psf:EncryptedPP>";
        }
        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
               "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\""
               " xmlns:wsse=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd\""
               " xmlns:wssc=\"http://schemas.xmlsoap.org/ws/2005/02/sc\""
               " xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\""
               " xmlns:psf=\"http://schemas.microsoft.com/Passport/SoapServices/PPCRL\""
               " xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">"
               "<s:Header><wsse:Security><wssc:DerivedKeyToken wsu:Id=\"RespKey\"><wssc:Nonce>" + nonceB64 +
               "</wssc:Nonce></wssc:DerivedKeyToken></wsse:Security>" + ppPart + "</s:Header>"
               "<s:Body><EncryptedData>"
               "<ds:KeyInfo><wsse:SecurityTokenReference><wsse:Reference URI=\"#RespKey\"/></wsse:SecurityTokenReference></ds:KeyInfo>"
               "<CipherData><CipherValue>" + bodyEnc + "</CipherValue></CipherData></EncryptedData></s:Body></s:Envelope>";
    };

    Transport transport = [&](const HTTPRequest& req) -> HTTPResponse {
        if (req.url == "https://login.live.com/ppsecure/deviceaddcredential.srf") {
            sawDeviceAdd = true;
            return {200,
                "<?xml version=\"1.0\"?><DeviceAddResponse Success=\"true\">"
                "<puid>0003</puid><HWDeviceID>hwid-1</HWDeviceID>"
                "<License><SPLicenseBlock>" + spB64 + "</SPLicenseBlock>"
                "<Binding Binding_Type=\"Device\"><DeviceID>dev-id-1</DeviceID></Binding></License>"
                "</DeviceAddResponse>"};
        }
        if (req.url == "https://login.live.com/RST2.srf") {
            ++rstCount;
            if (rstCount == 1) {
                // Device RSA auth -> returns EncryptedData + ClepHmacState BinarySecret.
                return {200,
                    "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\""
                    " xmlns:wst=\"http://schemas.xmlsoap.org/ws/2005/02/trust\""
                    " xmlns:wsp=\"http://schemas.xmlsoap.org/ws/2004/09/policy\""
                    " xmlns:wsa=\"http://www.w3.org/2005/08/addressing\""
                    " xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\""
                    " xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">"
                    "<s:Header/><s:Body><wst:RequestSecurityTokenResponse>"
                    "<wst:TokenType>urn:passport:legacy</wst:TokenType>"
                    "<wsp:AppliesTo><wsa:EndpointReference><wsa:Address>http://Passport.NET/tb</wsa:Address></wsa:EndpointReference></wsp:AppliesTo>"
                    "<wst:Lifetime><wsu:Created>2026-01-01T00:00:00Z</wsu:Created><wsu:Expires>2026-01-02T00:00:00Z</wsu:Expires></wst:Lifetime>"
                    "<wst:RequestedSecurityToken><EncryptedData Id=\"devicesoftware\" xmlns=\"http://www.w3.org/2001/04/xmlenc#\">"
                    "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#tripledes-cbc\"/>"
                    "<ds:KeyInfo><ds:KeyName>http://Passport.NET/STS</ds:KeyName></ds:KeyInfo>"
                    "<CipherData><CipherValue>DEVTOKEN</CipherValue></CipherData></EncryptedData></wst:RequestedSecurityToken>"
                    "<wst:RequestedProofToken><wst:BinarySecret>" + clepHmacB64 + "</wst:BinarySecret></wst:RequestedProofToken>"
                    "</wst:RequestSecurityTokenResponse></s:Body></s:Envelope>"};
            }
            if (rstCount == 2) {
                // Step 1 of TokenBroker exchange -> Fault with inlineauthurl.
                return {200, makeEncryptedEnvelope(
                    "<s:Fault/>",
                    "<psf:pp xmlns:psf=\"http://schemas.microsoft.com/Passport/SoapServices/PPCRL\">"
                    "<psf:inlineauthurl>https://login.live.com/ppsecure/inline2.srf?step=2</psf:inlineauthurl>"
                    "<psf:reqstatus>0x80048823</psf:reqstatus></psf:pp>")};
            }
            if (rstCount == 3) {
                // Step 2 of TokenBroker exchange -> persistent Passport.NET/tb legacy token.
                check(req.body.find("http://Passport.NET/tb") != std::string::npos, "step 2 requests tb scope");
                return {200, makeEncryptedEnvelope(
                    "<wst:RequestSecurityTokenResponseCollection xmlns:wst=\"http://schemas.xmlsoap.org/ws/2005/02/trust\""
                    " xmlns:wsp=\"http://schemas.xmlsoap.org/ws/2004/09/policy\""
                    " xmlns:wsa=\"http://www.w3.org/2005/08/addressing\""
                    " xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\""
                    " xmlns:wsse=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd\""
                    " xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">"
                    "<wst:RequestSecurityTokenResponse>"
                    "<wst:TokenType>urn:passport:legacy</wst:TokenType>"
                    "<wsp:AppliesTo><wsa:EndpointReference><wsa:Address>http://Passport.NET/tb</wsa:Address></wsa:EndpointReference></wsp:AppliesTo>"
                    "<wst:Lifetime><wsu:Created>2026-01-01T00:00:00Z</wsu:Created><wsu:Expires>2026-02-01T00:00:00Z</wsu:Expires></wst:Lifetime>"
                    "<wst:RequestedSecurityToken><EncryptedData Id=\"BinaryDAToken0\" xmlns=\"http://www.w3.org/2001/04/xmlenc#\">"
                    "<EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#tripledes-cbc\"/>"
                    "<ds:KeyInfo><ds:KeyName>http://Passport.NET/tb</ds:KeyName></ds:KeyInfo>"
                    "<CipherData><CipherValue>USER_TB_TOKEN</CipherValue></CipherData></EncryptedData></wst:RequestedSecurityToken>"
                    "</wst:RequestSecurityTokenResponse></wst:RequestSecurityTokenResponseCollection>")};
            }
            if (rstCount == 4) {
                // Xbox Live ticket (delegationcompact -> must get d= prefix).
                return {200, makeEncryptedEnvelope(
                    "<wst:RequestSecurityTokenResponse xmlns:wst=\"http://schemas.xmlsoap.org/ws/2005/02/trust\""
                    " xmlns:wsp=\"http://schemas.xmlsoap.org/ws/2004/09/policy\""
                    " xmlns:wsa=\"http://www.w3.org/2005/08/addressing\""
                    " xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\""
                    " xmlns:wsse=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd\">"
                    "<wst:TokenType>urn:passport:delegationcompact</wst:TokenType>"
                    "<wsp:AppliesTo><wsa:EndpointReference><wsa:Address>user.auth.xboxlive.com</wsa:Address></wsa:EndpointReference></wsp:AppliesTo>"
                    "<wst:RequestedSecurityToken><wsse:BinarySecurityToken>XBL_TICKET</wsse:BinarySecurityToken></wst:RequestedSecurityToken>"
                    "</wst:RequestSecurityTokenResponse>")};
            }
            // Store device & user tickets (delegationcompact -> must NOT get d= prefix).
            const bool isDevice = (rstCount == 5);
            return {200, makeEncryptedEnvelope(
                "<wst:RequestSecurityTokenResponse xmlns:wst=\"http://schemas.xmlsoap.org/ws/2005/02/trust\""
                " xmlns:wsp=\"http://schemas.xmlsoap.org/ws/2004/09/policy\""
                " xmlns:wsa=\"http://www.w3.org/2005/08/addressing\""
                " xmlns:wsse=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd\">"
                "<wst:TokenType>urn:passport:delegationcompact</wst:TokenType>"
                "<wsp:AppliesTo><wsa:EndpointReference><wsa:Address>www.microsoft.com</wsa:Address></wsa:EndpointReference></wsp:AppliesTo>"
                "<wst:RequestedSecurityToken><wsse:BinarySecurityToken>" +
                std::string(isDevice ? "STORE_DEV" : "STORE_USR") +
                "</wsse:BinarySecurityToken></wst:RequestedSecurityToken></wst:RequestSecurityTokenResponse>")};
        }
        if (req.url == "https://user.auth.xboxlive.com/user/authenticate") {
            const auto body = parseObject(req.body);
            sawDelegatedXboxTicket = (body["Properties"]["RpsTicket"] == "d=XBL_TICKET");
            return {200, R"({"Token":"UTOK","DisplayClaims":{"xui":[{"uhs":"U1"}]}})"};
        }
        if (req.url == "https://xsts.auth.xboxlive.com/xsts/authorize") {
            return {200, R"({"Token":"XTOK","DisplayClaims":{"xui":[{"uhs":"U1","gtg":"ReadyGamer"}]}})"};
        }
        if (req.url.rfind("https://profile.xboxlive.com/", 0) == 0) {
            return {200, R"({"profileUsers":[{"id":"2535999999999999"}]})"};
        }
        if (req.url == "https://collections.mp.microsoft.com/v7.0/collections/query") {
            const auto body = parseObject(req.body);
            for (const auto& [k, v] : req.headers) {
                if (k == "Authorization" && v == "STORE_DEV" &&
                    body["beneficiaries"][0]["identityValue"] == "STORE_USR") {
                    sawRawStoreTickets = true;
                }
            }
            if (collectionsPage++ == 0) {
                return {200, R"({"items":[
                  {"productId":"9BUNDLE00001","productKind":"Game","status":"Active","orderId":"ORD1"},
                  {"productId":"9ADDON000001","productKind":"Durable","status":"Active","orderId":"ORD2"}
                ],"continuationToken":"page2"})"};
            }
            return {200, R"({"items":[
              {"productId":"9EXACTGAME01","productKind":"Game","status":"Active","orderId":"ORD3"}
            ]})"};
        }
        if (req.url.rfind("https://beige.xboxservices.com/", 0) == 0) {
            return {200, R"({"entitlements":{"CFQ7TTC0KGQ8":{"status":"Active"}}})"};
        }
        if (req.url.rfind("https://catalog.gamepass.com/sigls/v3/", 0) == 0 &&
            req.url.find("fdd9e2a7") != std::string::npos) {
            return {200, R"([{"siglId":"fdd9e2a7-0fee-49f6-ad69-4354098401ff"},{"id":"9PASSGAME001"}])"};
        }
        if (req.url.rfind("https://catalog.gamepass.com/sigls/v3/", 0) == 0 &&
            req.url.find("06323672") != std::string::npos) {
            return {200, R"([{"siglId":"06323672-b8c8-43cc-b0de-32d5a9834749"},{"id":"9PASSGAME001"}])"};
        }
        if (req.url.rfind("https://displaycatalog.mp.microsoft.com/v7.0/products", 0) == 0) {
            if (req.url.find("9CHILDGAME01") != std::string::npos) {
                return {200, R"({"Products":[{
                  "ProductId":"9CHILDGAME01","ProductType":"Game",
                  "LocalizedProperties":[{"ProductTitle":"Bundled Game","Images":[{"ImagePurpose":"Poster","Width":600,"Uri":"//img.test/child.jpg"}]}],
                  "MarketProperties":[{"OriginalReleaseDate":"2025-01-01T00:00:00Z"}],
                  "Properties":{"PackageFamilyName":"Studio.Child_abc"},
                  "DisplaySkuAvailabilities":[{"Sku":{"Properties":{"Packages":[{"PackageFormat":"MSIXVC","ContentId":"cid-1","MaxDownloadSizeInBytes":1000,"PlatformDependencies":[{"PlatformName":"Windows.Desktop"}]}]}}}]
                }]})"};
            }
            if (req.url.find("9ADDON000001") != std::string::npos) {
                return {200, R"({"Products":[{
                  "ProductId":"9ADDON000001","ProductType":"Durable",
                  "LocalizedProperties":[{"ProductTitle":"Expansion Pack","Images":[]}],
                  "MarketProperties":[{"RelatedProducts":[{"RelationshipType":"addOnParent","RelatedProductId":"9EXACTGAME01"}]}],
                  "DisplaySkuAvailabilities":[{"Sku":{"Properties":{"IsTrial":false,"Packages":[]}}}]
                }]})"};
            }
            return {200, R"({"Products":[
              {"ProductId":"9BUNDLE00001","ProductType":"Game",
               "DisplaySkuAvailabilities":[{"Sku":{"SkuType":"full","Properties":{"IsTrial":false,"BundledSkus":[{"BigId":"9CHILDGAME01"}]}}}]},
              {"ProductId":"9EXACTGAME01","ProductType":"Game",
               "LocalizedProperties":[{"ProductTitle":"Owned Game","Images":[{"ImagePurpose":"Poster","Width":600,"Uri":"//img.test/owned.jpg"}]}],
               "MarketProperties":[{}],"Properties":{},
               "DisplaySkuAvailabilities":[{"Sku":{"Properties":{"Packages":[{"PackageFormat":"MSIXVC","MaxDownloadSizeInBytes":500,"PlatformDependencies":[{"PlatformName":"Windows.Desktop"}]}]}}}]},
              {"ProductId":"9PASSGAME001","ProductType":"Game",
               "LocalizedProperties":[{"ProductTitle":"Pass Game","Images":[{"ImagePurpose":"BoxArt","Width":600,"Uri":"https://img.test/pass.jpg"}]}],
               "MarketProperties":[{}],"Properties":{},
               "DisplaySkuAvailabilities":[{"Sku":{"Properties":{"Packages":[{"PackageFormat":"MSIXVC","MaxDownloadSizeInBytes":300,"PlatformDependencies":[{"PlatformName":"Windows.Desktop"}]}]}}}]}
            ]})"};
        }
        std::cerr << "Unexpected URL: " << req.url << "\n";
        return {404, {}};
    };

    ClientConfiguration cfg{"", "", true};
    AccountManager manager(cfg, store, transport, clock);
    const std::string profile = "11111111-1111-4111-8111-111111111111";

    const JSON started = manager.begin(profile);
    check(started["mode"] == "token_broker", "begin mode token_broker");
    check(started["callbackScheme"] == "", "begin empty callbackScheme");
    check(started["headers"]["cxh-protocol"] == "TokenBroker", "begin TokenBroker header");
    const std::string attempt = started["attempt"];

    const JSON da = {
        {"sDAToken", "<EncryptedData Id=\"BinaryDAToken0\" xmlns=\"http://www.w3.org/2001/04/xmlenc#\"><CipherData><CipherValue>DA1</CipherValue></CipherData></EncryptedData>"},
        {"sDASessionKey", "sess"},
        {"sDAStartTime", "2026-01-01T00:00:00Z"},
        {"sDAExpires", "2026-01-02T00:00:00Z"},
        {"sSTSInlineFlowToken", "inlineft"},
        {"sSigninName", "player@example.com"},
        {"K", "SECRETPUID123"},
    };
    const JSON step1 = manager.complete(profile, attempt, da.dump());
    check(step1["status"] == "continue", "step 1 returns continue");
    check(step1["url"] == "https://login.live.com/ppsecure/inline2.srf?step=2", "step 1 inlineauthurl");

    const JSON step2 = manager.complete(profile, attempt, da.dump());
    check(sawDeviceAdd, "deviceaddcredential.srf called");
    check(sawDelegatedXboxTicket, "Xbox Live ticket prefixed with d=");
    check(step2["status"] == "connected", "step 2 connected");
    check(step2["displayName"] == "ReadyGamer", "displayName is gamertag");
    check(step2["xbox"]["status"] == "available", "xbox available");
    const std::string step2Text = step2.dump();
    check(step2Text.find("player@example.com") == std::string::npos, "no email leaked");
    check(step2Text.find("SECRETPUID123") == std::string::npos, "no PUID leaked");
    check(step2Text.find("USER_TB_TOKEN") == std::string::npos, "no token leaked");

    const JSON stored = manager.stored(profile);
    check(stored["stored"] == true && stored["mode"] == "token_broker" && stored["displayName"] == "ReadyGamer", "stored v2");
    check(stored.dump().find("player@example.com") == std::string::npos, "stored leaks no email");

    const JSON lib = manager.library(profile, "IT", "it-IT");
    check(sawRawStoreTickets, "Store tickets sent raw without d=");
    check(lib["gamePass"] == "CFQ7TTC0KGQ8", "active PC Game Pass detected");
    check(lib["gamePassRecent"].size() == 1 && lib["gamePassRecent"][0] == "9PASSGAME001", "recent Game Pass IDs");
    check(lib["games"].size() == 3, "3 PC games (bundled + owned + gamepass)");
    bool foundOwned = false, foundChild = false, foundPass = false;
    for (const auto& game : lib["games"]) {
        if (game["storeID"] == "9EXACTGAME01") {
            foundOwned = true;
            check(game["id"] == "xbox:9EXACTGAME01" && game["store"] == "xbox", "Ready Game ID");
            check(game["artworkURL"] == "https://img.test/owned.jpg", "https artworkURL");
            check(game["metadata"]["acquisition"] == "purchased", "owned acquisition");
            check(game["metadata"]["addons"].size() == 1 &&
                  game["metadata"]["addons"][0]["productId"] == "9ADDON000001", "addon attached");
        } else if (game["storeID"] == "9CHILDGAME01") {
            foundChild = true;
            check(game["metadata"]["bundle"] == "9BUNDLE00001", "bundle root recorded");
        } else if (game["storeID"] == "9PASSGAME001") {
            foundPass = true;
            check(game["metadata"]["inGamePass"] == true, "inGamePass flag");
        }
    }
    check(foundOwned && foundChild && foundPass, "all expected games present");

    manager.signOut(profile);
    check(!store->load(profile).has_value(), "signOut deletes profile record");
    check(store->load(std::string(kDeviceCredentialKey)).has_value(), "signOut keeps device credential");
    check(store->load(std::string(kDeviceTokenKey)).has_value(), "signOut keeps device STS token");
}

void testMinecraftServicesAuth() {
    std::int64_t now = 1767225600;
    auto clock = [&] { return now; };
    bool sawMCRelyingParty = false;
    bool profileExists = true;
    bool ownsJava = true;
    int xstsStatus = 200;
    std::uint64_t xstsError = 0;
    int launcherLoginStatus = 200;
    int loginStatus = 200;
    int licenseStatus = 200;
    int profileStatus = 200;
    int legacyLoginCalls = 0;
    int mcstoreCalls = 0;
    bool sawLicenseRequestID = false;

    Transport transport = [&](const HTTPRequest& req) -> HTTPResponse {
        if (req.url == "https://user.auth.xboxlive.com/user/authenticate") {
            return {200, R"({"Token":"UTOK","DisplayClaims":{"xui":[{"uhs":"U1"}]}})"};
        }
        if (req.url == "https://xsts.auth.xboxlive.com/xsts/authorize") {
            const auto body = parseObject(req.body);
            sawMCRelyingParty = (body["RelyingParty"] == "rp://api.minecraftservices.com/");
            if (xstsStatus != 200) {
                return {xstsStatus, R"({"XErr":)" + std::to_string(xstsError) + "}"};
            }
            return {200, R"({"Token":"MC_XSTS","DisplayClaims":{"xui":[{"uhs":"U1","xid":"2535123456"}]}})"};
        }
        if (req.url == "https://api.minecraftservices.com/launcher/login") {
            const auto body = parseObject(req.body);
            check(body["xtoken"] == "XBL3.0 x=U1;MC_XSTS", "launcher/login xtoken");
            check(body["platform"] == "PC_LAUNCHER", "launcher/login platform");
            if (launcherLoginStatus != 200) {
                return {launcherLoginStatus, R"({"errorMessage":"Invalid app registration, see https://aka.ms/AppRegInfo"})"};
            }
            return {200, R"({"access_token":"SECRET_MC_JWT","expires_in":86400})"};
        }
        if (req.url == "https://api.minecraftservices.com/authentication/login_with_xbox") {
            ++legacyLoginCalls;
            const auto body = parseObject(req.body);
            if (loginStatus != 200) return {loginStatus, R"({"errorMessage":"Invalid app registration, see https://aka.ms/AppRegInfo"})"};
            check(body["identityToken"] == "XBL3.0 x=U1;MC_XSTS", "login_with_xbox identityToken");
            return {200, R"({"access_token":"SECRET_MC_JWT","expires_in":86400})"};
        }
        if (req.url.starts_with("https://api.minecraftservices.com/entitlements/license?requestId=")) {
            sawLicenseRequestID = req.url.size() > std::string("https://api.minecraftservices.com/entitlements/license?requestId=").size() + 30;
            if (licenseStatus != 200) return {licenseStatus, "{}"};
            return {200, ownsJava
                ? R"({"items":[{"name":"product_minecraft"},{"name":"game_minecraft"}]})"
                : R"({"items":[]})"};
        }
        if (req.url == "https://api.minecraftservices.com/entitlements/mcstore") {
            ++mcstoreCalls;
            return {200, ownsJava
                ? R"({"items":[{"name":"product_minecraft"},{"name":"game_minecraft"}]})"
                : R"({"items":[]})"};
        }
        if (req.url == "https://api.minecraftservices.com/minecraft/profile") {
            if (profileStatus != 200) return {profileStatus, "{}"};
            return profileExists
                ? HTTPResponse{200, R"({"id":"0123456789abcdef0123456789abcdef","name":"ReadyCrafter"})"}
                : HTTPResponse{404, R"({"error":"NOT_FOUND"})"};
        }
        return {404, {}};
    };

    auto ok = authenticateMinecraftFromTicket("d=TICKET", "2535123456", transport, clock);
    check(sawMCRelyingParty, "XSTS requests rp://api.minecraftservices.com/");
    check(sawLicenseRequestID, "entitlements/license sends requestId UUID");
    check(legacyLoginCalls == 0 && mcstoreCalls == 0, "primary launcher/login and license endpoints used");
    check(ok.available && ok.ownsJava && ok.hasProfile, "Minecraft Java owned with profile");
    check(ok.username == "ReadyCrafter", "Minecraft username");
    const JSON status = ok.statusJSON(now);
    check(status.dump().find("SECRET_MC_JWT") == std::string::npos, "status leaks no MC token");
    const JSON creds = ok.launchCredentialsJSON(now);
    check(creds["accessToken"] == "SECRET_MC_JWT", "launch credentials include accessToken");

    launcherLoginStatus = 403;
    loginStatus = 200;
    auto fallbackOK = authenticateMinecraftFromTicket("d=TICKET", "2535123456", transport, clock);
    check(fallbackOK.available && legacyLoginCalls == 1, "legacy login_with_xbox fallback succeeds when launcher/login returns 403");

    licenseStatus = 404;
    launcherLoginStatus = 200;
    auto mcstoreFallback = authenticateMinecraftFromTicket("d=TICKET", "2535123456", transport, clock);
    check(mcstoreFallback.available && mcstoreFallback.ownsJava && mcstoreCalls == 1, "mcstore fallback when license endpoint fails");
    licenseStatus = 200;

    profileExists = false;
    auto noProfile = authenticateMinecraftFromTicket("d=TICKET", "", transport, clock);
    check(noProfile.ownsJava && !noProfile.hasProfile && noProfile.reason == "minecraft_no_profile",
          "missing Minecraft profile reported");

    ownsJava = false;
    auto unowned = authenticateMinecraftFromTicket("d=TICKET", "", transport, clock);
    check(!unowned.ownsJava && unowned.reason == "minecraft_not_owned", "unowned Minecraft reported");

    xstsStatus = 403;
    auto refused = authenticateMinecraftFromTicket("d=TICKET", "", transport, clock);
    check(!refused.available && refused.reason == "minecraft_xsts_refused", "XSTS refusal reported");
    xstsError = 2148916227;
    auto banned = authenticateMinecraftFromTicket("d=TICKET", "", transport, clock);
    check(!banned.available && banned.reason == "xbox_banned", "Xbox banned XErr reported");
    xstsError = 2148916229;
    auto restricted = authenticateMinecraftFromTicket("d=TICKET", "", transport, clock);
    check(!restricted.available && restricted.reason == "xbox_restricted", "Xbox restricted XErr reported");
    xstsError = 2148916234;
    auto tos = authenticateMinecraftFromTicket("d=TICKET", "", transport, clock);
    check(!tos.available && tos.reason == "xbox_tos_required", "Xbox ToS XErr reported");
    xstsStatus = 200;
    xstsError = 0;

    launcherLoginStatus = 403;
    loginStatus = 403;
    legacyLoginCalls = 0;
    auto registration = authenticateMinecraftFromTicket("d=TICKET", "", transport, clock);
    check(!registration.available && registration.reason == "minecraft_app_registration" && legacyLoginCalls == 1,
          "client approval is distinct from ownership");
    launcherLoginStatus = 429;
    legacyLoginCalls = 0;
    auto limited = authenticateMinecraftFromTicket("d=TICKET", "", transport, clock);
    check(!limited.available && limited.reason == "service_unavailable" && legacyLoginCalls == 0,
          "temporary login refusal skips fallback");
    launcherLoginStatus = 200;
    loginStatus = 200;
    profileStatus = 403;
    auto profileDenied = authenticateMinecraftFromTicket("d=TICKET", "", transport, clock);
    check(!profileDenied.available && profileDenied.reason == "minecraft_profile_refused" &&
          profileDenied.accessToken.empty(), "profile failure must not look like missing ownership");
}

void writeLE16(std::uint8_t* p, std::uint16_t v) {
    p[0] = static_cast<std::uint8_t>(v & 0xffu);
    p[1] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
}

void writeLE64(std::uint8_t* p, std::uint64_t v) {
    writeLE32(p, static_cast<std::uint32_t>(v & 0xffffffffu));
    writeLE32(p + 4, static_cast<std::uint32_t>(v >> 32));
}

void writeBE64(std::uint8_t* p, std::uint64_t v) {
    for (int i = 7; i >= 0; --i) {
        p[i] = static_cast<std::uint8_t>(v & 0xffu);
        v >>= 8;
    }
}

std::uint64_t readBE64(const std::uint8_t* p) {
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

std::array<std::uint8_t, 40> wrapKeyRFC3394(const std::array<std::uint8_t, 32>& key,
                                            const std::array<std::uint8_t, 16>& kek) {
    std::uint64_t a = 0xA6A6A6A6A6A6A6A6ULL;
    std::array<std::uint64_t, 4> r{};
    for (std::size_t i = 0; i < 4; ++i) r[i] = readBE64(key.data() + i * 8);
    CCCryptorRef enc = nullptr;
    check(CCCryptorCreate(kCCEncrypt, kCCAlgorithmAES, kCCOptionECBMode,
                          kek.data(), kek.size(), nullptr, &enc) == kCCSuccess, "key wrap init");
    std::uint8_t in[16]{}, out[16]{};
    for (int j = 0; j < 6; ++j) {
        for (int i = 1; i <= 4; ++i) {
            writeBE64(in, a);
            writeBE64(in + 8, r[static_cast<std::size_t>(i - 1)]);
            std::size_t moved = 0;
            check(CCCryptorUpdate(enc, in, 16, out, 16, &moved) == kCCSuccess && moved == 16, "key wrap block");
            const std::uint64_t t = static_cast<std::uint64_t>(4 * j + i);
            a = readBE64(out) ^ t;
            r[static_cast<std::size_t>(i - 1)] = readBE64(out + 8);
        }
    }
    CCCryptorRelease(enc);
    std::array<std::uint8_t, 40> wrapped{};
    writeBE64(wrapped.data(), a);
    for (std::size_t i = 0; i < 4; ++i) writeBE64(wrapped.data() + 8 + i * 8, r[i]);
    return wrapped;
}

std::string makeDeviceSPLicenseWithEDK(std::array<std::uint8_t, 16>& deviceKeyOut) {
    std::uint32_t ks[58]{};
    for (std::uint32_t i = 0; i < 58; ++i) ks[i] = 0x11223344u ^ (i * 0x9e37u);
    deviceKeyOut = splKeyFromSchedule(ks);
    const auto encDK = aes128CBCEncryptZeroIV(ks, deviceKeyOut.data(), deviceKeyOut.size());

    std::vector<std::uint8_t> edk(4096, 0);
    writeLE16(edk.data(), 4096);
    writeLE32(edk.data() + 2, 4u);
    for (std::size_t i = 0; i < 58; ++i) writeLE32(edk.data() + 6 + i * 4, ks[i]);
    std::memcpy(edk.data() + 518, encDK.data(), encDK.size());

    std::vector<std::uint8_t> sp(8, 0);
    std::uint8_t tlv[8]{};
    writeLE32(tlv, 0x01u);  // EncryptedDeviceKey
    writeLE32(tlv + 4, 4096u);
    sp.insert(sp.end(), tlv, tlv + 8);
    sp.insert(sp.end(), edk.begin(), edk.end());
    return base64(std::string_view(reinterpret_cast<const char*>(sp.data()), sp.size()));
}

std::string makeGameSPLicenseWithKey(const std::array<std::uint8_t, 32>& fullKey,
                                     const std::array<std::uint8_t, 16>& deviceKey) {
    const auto wrapped = wrapKeyRFC3394(fullKey, deviceKey);
    std::vector<std::uint8_t> payload(4 + 16 + 40, 0);
    writeLE16(payload.data(), 16);
    writeLE16(payload.data() + 2, 40);
    std::memcpy(payload.data() + 20, wrapped.data(), wrapped.size());

    std::vector<std::uint8_t> sp(8, 0);
    std::uint8_t tlv[8]{};
    writeLE32(tlv, 0xcau);  // PackedContentKeys
    writeLE32(tlv + 4, static_cast<std::uint32_t>(payload.size()));
    sp.insert(sp.end(), tlv, tlv + 8);
    sp.insert(sp.end(), payload.begin(), payload.end());
    return base64(std::string_view(reinterpret_cast<const char*>(sp.data()), sp.size()));
}

void writeUTF16LE(std::uint8_t* dst, const std::string& ascii) {
    for (std::size_t i = 0; i < ascii.size(); ++i) {
        writeLE16(dst + i * 2, static_cast<std::uint16_t>(static_cast<unsigned char>(ascii[i])));
    }
}

std::vector<std::uint8_t> buildSyntheticMSIXVC(const std::array<std::uint8_t, 32>& fullKey,
                                               const std::string& dataContent,
                                               std::uint8_t hashByte) {
    constexpr std::size_t kPage = 0x1000;
    // Layout:
    //   pages 0..2  header (3 pages)
    //   page  3     hash tree (1 page)
    //   pages 4..5  user data (2 pages: page 4 = header + pkgFiles + entry, page 5 = SegmentMetadata.bin)
    //   page  6     xvc info (1 page: 3496B XvcInfo + 128B XvcRegionHeader)
    //   pages 7..8  encrypted data (2 pages: page 7 = Game\data.bin, page 8 = Game\MyGame.exe keepEncrypted)
    // Hashed pages = user_data(2) + xvc_info(1) + drive(2) = 5 pages -> 1 hash tree page.
    std::vector<std::uint8_t> img(9 * kPage, 0);
    std::memcpy(img.data() + 0x200, "msft-xvd", 8);
    writeLE32(img.data() + 0x208, 0u);          // flags (encrypted, integrity enabled, not resilient)
    writeLE64(img.data() + 0x218, 2 * kPage);   // drive_size
    for (std::size_t i = 0; i < 16; ++i) img[0x220 + i] = static_cast<std::uint8_t>(i + 1);  // vduid
    writeLE32(img.data() + 0x280, 0u);          // Fixed
    writeLE32(img.data() + 0x28c, 2 * kPage);   // user_data_length
    writeLE32(img.data() + 0x290, kPage);       // xvc_data_length

    // Hash tree at page 3: entry for page 7 is rel page 3 (2 user + 1 xvc + 0 drive), entry for page 8 is rel page 4.
    std::uint8_t* ht = img.data() + 3 * kPage;
    std::memset(ht + 3 * 24, hashByte, 20);
    writeLE32(ht + 3 * 24 + 20, 100u);  // data unit for page 7
    std::memset(ht + 4 * 24, 0xbb, 20);
    writeLE32(ht + 4 * 24 + 20, 101u);  // data unit for page 8

    // UserData at page 4
    std::uint8_t* ud = img.data() + 4 * kPage;
    writeLE32(ud, 16u);  // ud header length
    writeLE32(ud + 8, 0u);  // t == 0
    // PackageFilesHeader at ud + 16 (528B)
    writeLE32(ud + 16 + 524, 1u);  // file_count = 1
    // FileEntry at ud + 16 + 528 (528B)
    writeUTF16LE(ud + 16 + 528, "SegmentMetadata.bin");
    writeLE32(ud + 16 + 528 + 520, 512u);       // size
    writeLE32(ud + 16 + 528 + 524, kPage - 16); // offset relative to ud+16 -> lands at page 5!

    // SegmentMetadata.bin at page 5
    std::uint8_t* sm = img.data() + 5 * kPage;
    std::memcpy(sm, " PFX", 4);
    writeLE32(sm + 12, 100u);  // header_length
    writeLE32(sm + 16, 2u);    // segment_count
    const std::string p0 = "Game\\data.bin";
    const std::string p1 = "Game\\MyGame.exe";
    // Segment 0: data.bin (decrypted on disk)
    writeLE16(sm + 100, 0u);
    writeLE16(sm + 102, static_cast<std::uint16_t>(p0.size()));
    writeLE32(sm + 104, 0u);
    writeLE64(sm + 108, dataContent.size());
    // Segment 1: MyGame.exe (KEEP_ENCRYPTED_ON_DISK = 1)
    writeLE16(sm + 116, 1u);
    writeLE16(sm + 118, static_cast<std::uint16_t>(p1.size()));
    writeLE32(sm + 120, static_cast<std::uint32_t>(p0.size() * 2));
    writeLE64(sm + 124, 512u);
    writeUTF16LE(sm + 132, p0);
    writeUTF16LE(sm + 132 + p0.size() * 2, p1);

    // XvcInfo at page 6
    std::uint8_t* xvc = img.data() + 6 * kPage;
    writeLE32(xvc + 0xD10, 1u);  // version
    writeLE32(xvc + 0xD14, 1u);  // region_count
    // RegionHeader 0 at xvc + 3496
    std::uint8_t* reg = xvc + 3496;
    const std::uint32_t regionID = 0x40000010u;
    writeLE32(reg, regionID);
    writeLE16(reg + 4, 0u);  // key_id = 0
    writeLE32(reg + 0x0C, 0u);  // first_segment_index
    writeLE64(reg + 0x50, 7 * kPage);  // offset
    writeLE64(reg + 0x58, 2 * kPage);  // length

    // Encrypt page 7 with XTS-AES-128 using dataUnit 100
    std::array<std::uint8_t, 16> tweakKey{}, dataKey{}, vduid{};
    std::memcpy(tweakKey.data(), fullKey.data(), 16);
    std::memcpy(dataKey.data(), fullKey.data() + 16, 16);
    std::memcpy(vduid.data(), img.data() + 0x220, 16);
    std::array<std::uint8_t, kPage> p7{};
    std::memcpy(p7.data(), dataContent.data(), dataContent.size());
    xtsCryptPage128(p7, regionID, vduid, 100u, tweakKey, dataKey, true);
    std::memcpy(img.data() + 7 * kPage, p7.data(), kPage);

    // Page 8: keepEncrypted raw bytes
    std::memset(img.data() + 8 * kPage, 0xEE, kPage);
    return img;
}

void testXboxStoreInstallEndToEnd() {
    check(isNewerPackageVersion("1.0.2.0", "1.0.10.0") == true, "quad newer");
    check(isNewerPackageVersion("281483566841860", "1.2.3.5") == true, "packed newer");
    check(!isNewerPackageVersion("bad", "1.0.0.0").has_value(), "invalid version");
    check(normalizePackageRelativePath("Game\\sub\\file.bin") == "Game/sub/file.bin", "normalize path");
    bool rejectedTraversal = false;
    try { (void)normalizePackageRelativePath("..\\secret"); } catch (const Error&) { rejectedTraversal = true; }
    check(rejectedTraversal, "reject path traversal");

    std::array<std::uint8_t, 16> deviceKey{};
    const std::string devSP = makeDeviceSPLicenseWithEDK(deviceKey);
    std::array<std::uint8_t, 32> fullKey{};
    for (std::size_t i = 0; i < 32; ++i) fullKey[i] = static_cast<std::uint8_t>(0x10 + i);
    const std::string gameSP = makeGameSPLicenseWithKey(fullKey, deviceKey);
    const std::string gameLicXML = "<License><SPLicenseBlock>" + gameSP + "</SPLicenseBlock></License>";
    const std::string gameLicB64 = base64(gameLicXML);

    // Direct XTS page round-trip check.
    std::array<std::uint8_t, 4096> page{};
    std::memcpy(page.data(), "HELLO-XTS-WORLD", 15);
    std::array<std::uint8_t, 16> tk{}, dk{}, id{};
    std::memcpy(tk.data(), fullKey.data(), 16);
    std::memcpy(dk.data(), fullKey.data() + 16, 16);
    id.fill(0x42);
    xtsCryptPage128(page, 1u, id, 7u, tk, dk, true);
    check(std::memcmp(page.data(), "HELLO-XTS-WORLD", 15) != 0, "XTS encrypts page");
    xtsCryptPage128(page, 1u, id, 7u, tk, dk, false);
    check(std::memcmp(page.data(), "HELLO-XTS-WORLD", 15) == 0, "XTS decrypts page");

    std::string dataPayload = "DECRYPTED-GAME-CONTENT-123456";
    std::vector<std::uint8_t> image = buildSyntheticMSIXVC(fullKey, dataPayload, 0xaa);
    std::string remoteVersion = "1.0.0.0";
    int rangeDownloads = 0;

    Transport transport = [&](const HTTPRequest& req) -> HTTPResponse {
        if (req.url.rfind("https://displaycatalog.mp.microsoft.com/", 0) == 0) {
            return {200, R"({"Products":[{"ProductId":"9GAME0000001","DisplaySkuAvailabilities":[{"Sku":{"Properties":{"Packages":[{"ContentId":"cid-game-1","PlatformDependencies":[{"PlatformName":"Windows.Desktop"}]}]}}}]}]})"};
        }
        if (req.url == "https://user.auth.xboxlive.com/user/authenticate") {
            return {200, R"({"Token":"UTOK","DisplayClaims":{"xui":[{"uhs":"U1"}]}})"};
        }
        if (req.url == "https://xsts.auth.xboxlive.com/xsts/authorize") {
            return {200, R"({"Token":"UPDTOK","DisplayClaims":{"xui":[{"uhs":"U1"}]}})"};
        }
        if (req.url.rfind("https://packagespc.xboxlive.com/GetBasePackage/", 0) == 0) {
            return {200, JSON{
                {"PackageFound", true},
                {"ContentId", "cid-game-1"},
                {"VersionId", "ver-1"},
                {"Version", remoteVersion},
                {"PackageFiles", JSON::array({
                    {
                        {"FileName", "game.msixvc"},
                        {"FileSize", static_cast<std::int64_t>(image.size())},
                        {"FileHash", ""},
                        {"CdnRootPaths", JSON::array({"https://cdn.example.invalid/"})},
                        {"RelativeUrl", "game.msixvc"},
                    }
                })},
            }.dump()};
        }
        if (req.url == "https://licensing.mp.microsoft.com/v7.0/licenses/content") {
            return {200, JSON{{"license", {{"keys", JSON::array({{{"value", gameLicB64}}})}}}}.dump()};
        }
        return {404, {}};
    };

    RangeDownloader downloader = [&](const std::string&, std::uint64_t start, std::uint64_t endInc,
                                     const StreamSink& sink, const Cancelled&) -> int {
        ++rangeDownloads;
        if (start >= image.size()) return 416;
        const std::uint64_t actualEnd = std::min<std::uint64_t>(endInc, image.size() - 1);
        const std::size_t len = static_cast<std::size_t>(actualEnd - start + 1);
        if (!sink(reinterpret_cast<const char*>(image.data() + start), len)) return 500;
        return 206;
    };

    const auto tempDir = std::filesystem::temp_directory_path() / ("ready-msixvc-test-" + randomAlphanumeric(8));
    std::filesystem::remove_all(tempDir);
    std::filesystem::create_directories(tempDir);

    const JSON plan = buildStoreInstallPlan("9GAME0000001", "d=TICKET", "IT", transport);
    check(plan["verified"] == true && plan["status"] == "available" && plan["bytesTotal"] == image.size(),
          "buildStoreInstallPlan");

    StoreTickets tickets{"DEV", "USR", "PUID"};
    auto clock = []() -> std::int64_t { return 1767225600; };
    const JSON first = installStorePackage("9GAME0000001", tempDir.string(), "d=TICKET", tickets,
                                           devSP, "IT", transport, downloader, clock);
    check(first["packageVersion"] == "1.0.0.0", "first install version");
    check(first["installedVariant"]["installed"] == true, "installedVariant marked installed");
    check(std::filesystem::exists(tempDir / "Game" / "data.bin"), "decrypted file exists");
    check(std::filesystem::file_size(tempDir / "Game" / "MyGame.exe") == 4096, "keepEncrypted stays page-aligned");
    std::ifstream in(tempDir / "Game" / "data.bin", std::ios::binary);
    std::string extracted((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    check(extracted == dataPayload, "XTS-decrypted payload matches original");

    // Delta update: unchanged package downloads only metadata prefix, zero file ranges.
    const int beforeSecond = rangeDownloads;
    const JSON unchanged = installStorePackage("9GAME0000001", tempDir.string(), "d=TICKET", tickets,
                                               devSP, "IT", transport, downloader, clock);
    check(unchanged["bytesTotal"] == 0, "delta update skips unchanged files");
    check(rangeDownloads - beforeSecond == 1, "only metadata prefix read on unchanged update");

    // Now bump remote version + change hash byte for data.bin only -> downloads only 1 changed file.
    remoteVersion = "1.0.1.0";
    dataPayload = "UPDATED-GAME-CONTENT-999999";
    image = buildSyntheticMSIXVC(fullKey, dataPayload, 0xcc);
    const JSON updates = checkStoreUpdates("d=TICKET",
        JSON::array({{{"productId", "9GAME0000001"}, {"contentId", "cid-game-1"}, {"packageVersion", "1.0.0.0"}}}),
        transport);
    check(updates["updates"].size() == 1 && updates["updates"][0]["update"] == true, "update detected");

    const JSON delta = installStorePackage("9GAME0000001", tempDir.string(), "d=TICKET", tickets,
                                           devSP, "IT", transport, downloader, clock);
    check(delta["packageVersion"] == "1.0.1.0" && delta["bytesTotal"] == dataPayload.size(),
          "delta downloads only changed file");
    std::ifstream in2(tempDir / "Game" / "data.bin", std::ios::binary);
    std::string extracted2((std::istreambuf_iterator<char>(in2)), std::istreambuf_iterator<char>());
    check(extracted2 == dataPayload, "updated payload matches");

    std::filesystem::remove_all(tempDir);
}

}  // namespace

int main() {
    testCLEPRoundTrip();
    testSPLicenseAndBCryptRSA();
    testAESAndXMLDSig();
    testStoreHelpers();
    testTokenBrokerEndToEndAndLibrary();
    testMinecraftServicesAuth();
    testXboxStoreInstallEndToEnd();
    std::cout << "LiveTests OK\n";
    return 0;
}
