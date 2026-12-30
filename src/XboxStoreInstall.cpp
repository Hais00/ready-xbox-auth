// SPDX-License-Identifier: GPL-3.0-only
// C++ port of Xodus (commit 75c6fe755b245cfdb31086697c0d188e855c969a) msixvc/xvd/crypt/hash_tree
// and licensing/content.rs, plus Launchme (commit 49362d1a5f94a98796514e296e648a20bdc56fda)
// helpers/xbox/src/{install,package,licensing,updates}.rs.
#include <ready/xbox/XboxStoreInstall.hpp>

#include <CommonCrypto/CommonCryptor.h>
#include <libxml/parser.h>
#include <libxml/tree.h>

#include <sys/statvfs.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>

namespace ready::xbox {
namespace {

constexpr std::size_t kPageSize = 0x1000;
constexpr std::size_t kHashEntrySize = 0x18;
constexpr std::uint32_t kHashEntriesPerPage = static_cast<std::uint32_t>(kPageSize / kHashEntrySize);  // 170
constexpr std::uint32_t kMaxHashedPages = 835210000u;
constexpr std::string_view kDisplayCatalogURL = "https://displaycatalog.mp.microsoft.com/v7.0/products";
constexpr std::string_view kPackagesPCURL = "https://packagespc.xboxlive.com/GetBasePackage/";
constexpr std::string_view kLicensingContentURL = "https://licensing.mp.microsoft.com/v7.0/licenses/content";
constexpr std::string_view kXboxUserURL = "https://user.auth.xboxlive.com/user/authenticate";
constexpr std::string_view kXSTSURL = "https://xsts.auth.xboxlive.com/xsts/authorize";
constexpr std::string_view kGamingServicesAgent =
    "XboxLm-PC/Microsoft.GamingServices_32.107.4002.0_x64__8wekyb3d8bbwe";
constexpr std::string_view kClientChallenge =
    "PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0idXRmLTgiID8+PENsaWVudENoYWxsZW5nZSB4bWxuczp4c2k9Imh0dHA6Ly93d3cudzMub3JnLzIwMDEvWE1MU2NoZW1hLWluc3RhbmNlIiB4bWxuczp4c2Q9Imh0dHA6Ly93d3cudzMub3JnLzIwMDEvWE1MU2NoZW1hIiB4bWxucz0iaHR0cDovL3NjaGVtYXMubWljcm9zb2Z0LmNvbS9vbmVzdG9yZS9zZWN1cml0eS9ta21zL0xpY1JlcS92MSIgVmVyc2lvbj0iMiI+PExpY2Vuc2VQcm90b2NvbFZlcnNpb24+NTwvTGljZW5zZVByb3RvY29sVmVyc2lvbj48U2lnbmluZ0tleVZlcnNpb24+MTwvU2lnbmluZ0tleVZlcnNpb24+PENsaWVudFZlcnNpb24+MjwvQ2xpZW50VmVyc2lvbj48L0NsaWVudENoYWxsZW5nZT4=";
constexpr const char* kHeaderFile = ".xodus-streaming.msixvc";
constexpr const char* kHeaderPartFile = ".xodus-streaming-tmp.msixvc";
constexpr const char* kMarkerFile = ".ready-xbox.json";

std::uint16_t readLE16(const std::uint8_t* p) {
    return static_cast<std::uint16_t>(p[0]) | (static_cast<std::uint16_t>(p[1]) << 8);
}

std::uint32_t readLE32(const std::uint8_t* p) {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

std::uint64_t readLE64(const std::uint8_t* p) {
    return static_cast<std::uint64_t>(readLE32(p)) |
           (static_cast<std::uint64_t>(readLE32(p + 4)) << 32);
}

void writeLE32(std::uint8_t* p, std::uint32_t v) {
    p[0] = static_cast<std::uint8_t>(v & 0xffu);
    p[1] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
    p[2] = static_cast<std::uint8_t>((v >> 16) & 0xffu);
    p[3] = static_cast<std::uint8_t>((v >> 24) & 0xffu);
}

std::uint64_t divCeil(std::uint64_t n, std::uint64_t d) {
    return (n + d - 1) / d;
}

std::string formatGUIDFromBytes(const std::uint8_t* b) {
    char buf[37]{};
    std::snprintf(buf, sizeof(buf),
                  "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                  b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6],
                  b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return std::string(buf, 36);
}

std::string utf16LEToUTF8(const std::uint8_t* data, std::size_t codeUnits) {
    std::string out;
    out.reserve(codeUnits);
    for (std::size_t i = 0; i < codeUnits; ++i) {
        const std::uint16_t ch = readLE16(data + i * 2);
        if (ch == 0) break;
        if (ch < 0x80) {
            out.push_back(static_cast<char>(ch));
        } else if (ch < 0x800) {
            out.push_back(static_cast<char>(0xc0u | (ch >> 6)));
            out.push_back(static_cast<char>(0x80u | (ch & 0x3fu)));
        } else if (ch >= 0xd800 && ch <= 0xdbff && i + 1 < codeUnits) {
            const std::uint16_t low = readLE16(data + (i + 1) * 2);
            if (low >= 0xdc00 && low <= 0xdfff) {
                ++i;
                const std::uint32_t cp = 0x10000u + (((ch - 0xd800u) << 10) | (low - 0xdc00u));
                out.push_back(static_cast<char>(0xf0u | (cp >> 18)));
                out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3fu)));
                out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3fu)));
                out.push_back(static_cast<char>(0x80u | (cp & 0x3fu)));
            }
        } else {
            out.push_back(static_cast<char>(0xe0u | (ch >> 12)));
            out.push_back(static_cast<char>(0x80u | ((ch >> 6) & 0x3fu)));
            out.push_back(static_cast<char>(0x80u | (ch & 0x3fu)));
        }
    }
    return out;
}

std::string sanitizeMarketCode(std::string_view market) {
    if (market.size() == 2 && std::isalpha(static_cast<unsigned char>(market[0])) &&
        std::isalpha(static_cast<unsigned char>(market[1]))) {
        std::string out(market);
        std::transform(out.begin(), out.end(), out.begin(), [](unsigned char ch) {
            return static_cast<char>(std::toupper(ch));
        });
        return out;
    }
    return "US";
}

std::string makeCV() {
    return base64(randomBytes(16)).substr(0, 22) + ".0";
}

std::string trimView(std::string_view s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
    return std::string(s);
}

bool endsWithInsensitive(std::string_view text, std::string_view suffix) {
    if (text.size() < suffix.size()) return false;
    const std::size_t off = text.size() - suffix.size();
    for (std::size_t i = 0; i < suffix.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(text[off + i])) !=
            std::tolower(static_cast<unsigned char>(suffix[i]))) return false;
    }
    return true;
}

std::uint32_t hashBlockExponent(std::uint32_t level) {
    std::uint32_t result = 1;
    for (std::uint32_t i = 0; i < level; ++i) result *= kHashEntriesPerPage;
    return result;
}

std::pair<std::uint64_t, std::uint32_t> calculateHashTreePages(std::uint32_t hashedPages, bool resilient) {
    std::uint64_t levels = 1;
    std::uint32_t total = static_cast<std::uint32_t>(divCeil(hashedPages, kHashEntriesPerPage));
    if (total > 1) {
        std::uint32_t count = 2;
        while (count > 1 && levels <= 3) {
            const std::uint32_t denom = hashBlockExponent(static_cast<std::uint32_t>(levels + 1));
            count = static_cast<std::uint32_t>(divCeil(hashedPages, denom));
            ++levels;
            total += count;
        }
    }
    if (resilient) total *= 2;
    return {levels, total};
}

void calculateHashBlockAndRun(std::uint32_t xvdType, std::uint64_t levels, std::uint32_t hashedPages,
                              std::uint32_t blockNum, bool resilient,
                              std::uint32_t& hashBlockOut, std::uint32_t& entryStartOut,
                              std::uint32_t& runLengthOut) {
    if (xvdType > 1) {
        hashBlockOut = 0xffffu;
        entryStartOut = 0;
        runLengthOut = 1;
        return;
    }
    entryStartOut = blockNum % kHashEntriesPerPage;
    runLengthOut = kHashEntriesPerPage - entryStartOut;
    std::uint32_t result = blockNum / kHashEntriesPerPage;
    std::uint64_t remaining = levels > 1 ? levels - 1 : 0;
    if (remaining > 0) {
        result += static_cast<std::uint32_t>(divCeil(hashedPages, hashBlockExponent(2)));
        --remaining;
    }
    if (remaining > 0) {
        result += static_cast<std::uint32_t>(divCeil(hashedPages, hashBlockExponent(3)));
        --remaining;
    }
    if (remaining > 0) {
        result += static_cast<std::uint32_t>(divCeil(hashedPages, hashBlockExponent(4)));
    }
    if (resilient) result *= 2;
    hashBlockOut = result;
}

void gfMulX(std::uint8_t value[16]) {
    const std::uint8_t carry = (value[15] & 0x80u) != 0 ? 0x87u : 0x00u;
    std::uint8_t prev = 0;
    for (int i = 0; i < 16; ++i) {
        const std::uint8_t next = (value[i] >> 7) & 1u;
        value[i] = static_cast<std::uint8_t>((value[i] << 1) | prev);
        prev = next;
    }
    value[0] ^= carry;
}

struct XMLDocDeleter {
    void operator()(xmlDocPtr doc) const { if (doc) xmlFreeDoc(doc); }
};
using XMLDocPtr = std::unique_ptr<xmlDoc, XMLDocDeleter>;

std::string xmlNodeName(xmlNodePtr node) {
    return (node && node->name) ? reinterpret_cast<const char*>(node->name) : std::string{};
}

std::string xmlNodeText(xmlNodePtr node) {
    if (!node) return {};
    xmlChar* c = xmlNodeGetContent(node);
    if (!c) return {};
    std::string out(reinterpret_cast<const char*>(c));
    xmlFree(c);
    return out;
}

xmlNodePtr xmlFindChild(xmlNodePtr parent, std::string_view localName) {
    if (!parent) return nullptr;
    for (xmlNodePtr cur = parent->children; cur; cur = cur->next) {
        if (cur->type == XML_ELEMENT_NODE && xmlNodeName(cur) == localName) return cur;
    }
    return nullptr;
}

std::string extractSPLicenseFromLicenseXML(const std::string& xmlBase64) {
    std::string xml = decodeBase64(trimView(xmlBase64));
    if (xml.size() >= 3 && static_cast<unsigned char>(xml[0]) == 0xef &&
        static_cast<unsigned char>(xml[1]) == 0xbb && static_cast<unsigned char>(xml[2]) == 0xbf) {
        xml.erase(0, 3);
    }
    if (xml.empty() || xml.size() > 4 * 1024 * 1024) {
        throw Error("invalid_response", "Invalid license XML document");
    }
    XMLDocPtr doc(xmlReadMemory(xml.data(), static_cast<int>(xml.size()), nullptr, "UTF-8",
                                XML_PARSE_NONET | XML_PARSE_COMPACT | XML_PARSE_NOBLANKS));
    if (!doc) {
        throw Error("invalid_response", "Malformed license XML");
    }
    xmlNodePtr root = xmlDocGetRootElement(doc.get());
    xmlNodePtr block = xmlFindChild(root, "SPLicenseBlock");
    const std::string value = trimView(xmlNodeText(block));
    if (value.empty()) {
        throw Error("invalid_response", "License XML missing SPLicenseBlock");
    }
    return value;
}

std::string requestUpdateXSTSToken(const std::string& rpsTicket, const Transport& transport,
                                   const Cancelled& cancelled) {
    auto post = [&](std::string_view url, const JSON& body) -> HTTPResponse {
        HTTPRequest req{"POST", std::string(url),
                        {{"Content-Type", "application/json"}, {"x-xbl-contract-version", "1"}},
                        body.dump(), cancelled};
        auto resp = transport(req);
        wipe(req.body);
        return resp;
    };
    auto userResp = post(kXboxUserURL, {
        {"RelyingParty", "http://auth.xboxlive.com"},
        {"TokenType", "JWT"},
        {"Properties", {
            {"AuthMethod", "RPS"},
            {"SiteName", "user.auth.xboxlive.com"},
            {"RpsTicket", rpsTicket},
        }},
    });
    if (userResp.status != 200) {
        throw Error(userResp.status == 401 || userResp.status == 403 ? "session_expired" : "service_unavailable",
                    "Xbox Live user authentication failed", userResp.status);
    }
    const auto userDoc = parseObject(userResp.body);
    wipe(userResp.body);
    std::string userToken = stringField(userDoc, "Token");
    auto xstsResp = post(kXSTSURL, {
        {"RelyingParty", "http://update.xboxlive.com"},
        {"TokenType", "JWT"},
        {"Properties", {
            {"UserTokens", JSON::array({userToken})},
            {"SandboxId", "RETAIL"},
        }},
    });
    wipe(userToken);
    if (xstsResp.status != 200) {
        throw Error(xstsResp.status == 401 || xstsResp.status == 403 ? "not_authorized" : "service_unavailable",
                    "Xbox update token request failed", xstsResp.status);
    }
    const auto xstsDoc = parseObject(xstsResp.body);
    wipe(xstsResp.body);
    const auto users = xstsDoc.value("DisplayClaims", JSON::object()).value("xui", JSON::array());
    const std::string uhs = (users.is_array() && !users.empty()) ? stringField(users.front(), "uhs") : std::string{};
    std::string token = stringField(xstsDoc, "Token");
    if (uhs.empty() || token.empty()) {
        wipe(token);
        throw Error("service_unavailable", "Invalid Xbox update token");
    }
    std::string header = "XBL3.0 x=" + uhs + ";" + token;
    wipe(token);
    return header;
}

class FilePrefixCache {
public:
    FilePrefixCache(std::string url, std::string cachePath, RangeDownloader downloader, Cancelled cancelled)
        : url_(std::move(url)), cachePath_(std::move(cachePath)),
          downloader_(std::move(downloader)), cancelled_(std::move(cancelled)) {
        std::filesystem::create_directories(std::filesystem::path(cachePath_).parent_path());
        std::error_code ec;
        if (std::filesystem::exists(cachePath_, ec)) {
            cachedSize_ = std::filesystem::file_size(cachePath_, ec);
            if (ec) cachedSize_ = 0;
        }
        stream_.open(cachePath_, std::ios::in | std::ios::out | std::ios::binary |
                                     (cachedSize_ > 0 ? std::ios::app : std::ios::trunc));
        if (!stream_.is_open()) {
            stream_.open(cachePath_, std::ios::out | std::ios::binary | std::ios::trunc);
            stream_.close();
            cachedSize_ = 0;
            stream_.open(cachePath_, std::ios::in | std::ios::out | std::ios::binary);
        }
        if (!stream_.is_open()) {
            throw Error("storage", "Cannot open MSIXVC metadata cache");
        }
    }

    void readAt(std::uint64_t offset, std::uint8_t* buffer, std::size_t size) {
        if (size == 0) return;
        const std::uint64_t needed = offset + size;
        if (needed > cachedSize_) {
            const std::uint64_t fetchStart = cachedSize_;
            // Prefetch in 256 KiB minimum windows to minimize HTTP round trips.
            const std::uint64_t fetchEnd = std::max<std::uint64_t>(needed - 1, fetchStart + 256 * 1024 - 1);
            stream_.seekp(static_cast<std::streamoff>(fetchStart));
            std::uint64_t received = 0;
            const int status = downloader_(url_, fetchStart, fetchEnd,
                [&](const char* data, std::size_t len) -> bool {
                    stream_.write(data, static_cast<std::streamsize>(len));
                    received += len;
                    return stream_.good();
                }, cancelled_);
            if (status != 206 && !(status == 200 && fetchStart == 0)) {
                throw Error("service_unavailable", "CDN metadata request failed", status);
            }
            stream_.flush();
            cachedSize_ += received;
            if (needed > cachedSize_) {
                throw Error("invalid_response", "Unexpected end of MSIXVC metadata");
            }
        }
        stream_.clear();
        stream_.seekg(static_cast<std::streamoff>(offset));
        stream_.read(reinterpret_cast<char*>(buffer), static_cast<std::streamsize>(size));
        if (!stream_) {
            throw Error("storage", "Failed reading MSIXVC metadata cache");
        }
    }

    void close() {
        if (stream_.is_open()) stream_.close();
    }

private:
    std::string url_;
    std::string cachePath_;
    RangeDownloader downloader_;
    Cancelled cancelled_;
    std::fstream stream_;
    std::uint64_t cachedSize_ = 0;
};

bool ensureAvailableSpace(const std::string& path, std::uint64_t neededBytes) {
    struct statvfs stat{};
    if (statvfs(path.c_str(), &stat) != 0) return true;  // let actual writes report OS errors
    const std::uint64_t freeBytes = static_cast<std::uint64_t>(stat.f_bavail) *
                                    static_cast<std::uint64_t>(stat.f_frsize);
    return freeBytes >= neededBytes;
}

void writeFileAtomic(const std::filesystem::path& target, const std::string& content) {
    std::filesystem::create_directories(target.parent_path());
    auto part = target;
    part += ".part";
    {
        std::ofstream out(part, std::ios::out | std::ios::binary | std::ios::trunc);
        out.write(content.data(), static_cast<std::streamsize>(content.size()));
        out.flush();
        if (!out) throw Error("storage", "Failed writing file");
    }
    std::error_code ec;
    std::filesystem::rename(part, target, ec);
    if (ec) {
        std::filesystem::remove(part, ec);
        throw Error("storage", "Failed committing file");
    }
}

std::string findFirstExe(const std::filesystem::path& root) {
    std::error_code ec;
    if (!std::filesystem::exists(root, ec)) return {};
    std::string best;
    for (auto it = std::filesystem::recursive_directory_iterator(
             root, std::filesystem::directory_options::skip_permission_denied, ec);
         it != std::filesystem::recursive_directory_iterator(); ++it) {
        if (ec) break;
        if (!it->is_regular_file(ec)) continue;
        const auto name = it->path().filename().string();
        if (!endsWithInsensitive(name, ".exe")) continue;
        std::string lower = name;
        std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        if (lower.find("gamelaunchhelper") != std::string::npos ||
            lower.find("vc_redist") != std::string::npos ||
            lower.find("dxsetup") != std::string::npos) continue;
        const auto rel = std::filesystem::relative(it->path(), root, ec).generic_string();
        if (!ec && (best.empty() || rel.size() < best.size())) best = rel;
    }
    return best;
}

}  // namespace

std::string PackageFileEntry::downloadURL() const {
    if (cdnRootPaths.empty() || relativeURL.empty()) return {};
    for (const auto& root : cdnRootPaths) {
        if (root.rfind("https://", 0) == 0) return root + relativeURL;
    }
    return cdnRootPaths.front() + relativeURL;
}

std::optional<PackageFileEntry> BasePackageInfo::msixvcFile() const {
    for (const auto& f : files) {
        if (endsWithInsensitive(f.fileName, ".msixvc")) return f;
    }
    return std::nullopt;
}

void xtsCryptPage128(std::array<std::uint8_t, 4096>& page,
                     std::uint32_t regionID,
                     const std::array<std::uint8_t, 16>& vduid,
                     std::uint32_t dataUnit,
                     const std::array<std::uint8_t, 16>& tweakKey,
                     const std::array<std::uint8_t, 16>& dataKey,
                     bool encrypt) {
    std::uint8_t tweakInput[16]{};
    writeLE32(tweakInput, dataUnit);
    writeLE32(tweakInput + 4, regionID);
    std::memcpy(tweakInput + 8, vduid.data(), 8);

    std::uint8_t tweak[16]{};
    std::size_t moved = 0;
    if (CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionECBMode,
                tweakKey.data(), tweakKey.size(), nullptr,
                tweakInput, 16, tweak, 16, &moved) != kCCSuccess || moved != 16) {
        throw Error("internal_error", "XTS tweak encryption failed");
    }

    CCCryptorRef dataCryptor = nullptr;
    if (CCCryptorCreate(encrypt ? kCCEncrypt : kCCDecrypt, kCCAlgorithmAES, kCCOptionECBMode,
                        dataKey.data(), dataKey.size(), nullptr, &dataCryptor) != kCCSuccess) {
        throw Error("internal_error", "XTS cipher initialization failed");
    }

    std::uint8_t block[16]{};
    std::uint8_t out[16]{};
    for (std::size_t offset = 0; offset < page.size(); offset += 16) {
        for (std::size_t i = 0; i < 16; ++i) block[i] = page[offset + i] ^ tweak[i];
        moved = 0;
        const auto st = CCCryptorUpdate(dataCryptor, block, 16, out, 16, &moved);
        if (st != kCCSuccess || moved != 16) {
            CCCryptorRelease(dataCryptor);
            throw Error("internal_error", "XTS page transform failed");
        }
        for (std::size_t i = 0; i < 16; ++i) page[offset + i] = out[i] ^ tweak[i];
        gfMulX(tweak);
    }
    CCCryptorRelease(dataCryptor);
}

std::optional<std::array<std::uint64_t, 4>> parsePackageVersionQuad(std::string_view text) {
    if (text.empty()) return std::nullopt;
    std::array<std::uint64_t, 4> quad{};
    if (text.find('.') != text.npos) {
        std::size_t part = 0;
        std::size_t start = 0;
        while (part < 4) {
            const std::size_t dot = text.find('.', start);
            const std::string_view piece = dot == text.npos ? text.substr(start) : text.substr(start, dot - start);
            if (piece.empty() || piece.size() > 5) return std::nullopt;
            std::uint64_t val = 0;
            for (const unsigned char ch : piece) {
                if (!std::isdigit(ch)) return std::nullopt;
                val = val * 10 + static_cast<std::uint64_t>(ch - '0');
            }
            if (val > 65535) return std::nullopt;
            quad[part++] = val;
            if (dot == text.npos) break;
            start = dot + 1;
        }
        if (part != 4 || text.find('.', start) != text.npos) return std::nullopt;
        // Wait: ensure no extra dots after 4th segment.
        if (std::count(text.begin(), text.end(), '.') != 3) return std::nullopt;
        return quad;
    }
    std::uint64_t packed = 0;
    for (const unsigned char ch : text) {
        if (!std::isdigit(ch)) return std::nullopt;
        const std::uint64_t d = static_cast<std::uint64_t>(ch - '0');
        if (packed > (UINT64_MAX - d) / 10) return std::nullopt;
        packed = packed * 10 + d;
    }
    quad[0] = (packed >> 48) & 0xffffu;
    quad[1] = (packed >> 32) & 0xffffu;
    quad[2] = (packed >> 16) & 0xffffu;
    quad[3] = packed & 0xffffu;
    return quad;
}

std::optional<bool> isNewerPackageVersion(std::string_view installed, std::string_view available) {
    const auto lhs = parsePackageVersionQuad(installed);
    const auto rhs = parsePackageVersionQuad(available);
    if (!lhs || !rhs) return std::nullopt;
    return *rhs > *lhs;
}

std::string resolvePCContentID(const std::string& productID, std::string_view market,
                               const Transport& transport, const Cancelled& cancelled, int depth) {
    if (depth > 3) {
        throw Error("not_found", "Bundle nesting too deep");
    }
    const std::string mkt = sanitizeMarketCode(market);
    const std::string url = std::string(kDisplayCatalogURL) + "?bigIds=" + percentEncode(productID) +
                            "&market=" + mkt + "&languages=en,neutral";
    HTTPResponse resp = transport({"GET", url, {{"Accept", "application/json"}}, {}, cancelled});
    if (resp.status != 200) {
        throw Error("service_unavailable", "Catalog lookup failed", resp.status);
    }
    const auto doc = parseObject(resp.body);
    const auto products = doc.find("Products");
    if (products == doc.end() || !products->is_array() || products->empty()) {
        throw Error("not_found", "Product not found");
    }
    std::vector<std::string> subproducts;
    const JSON& product = products->front();
    const auto dsas = product.find("DisplaySkuAvailabilities");
    if (dsas != product.end() && dsas->is_array()) {
        for (const auto& dsa : *dsas) {
            const auto pkgs = dsa.value("Sku", JSON::object())
                                 .value("Properties", JSON::object())
                                 .value("Packages", JSON::array());
            if (pkgs.is_array()) {
                for (const auto& pkg : pkgs) {
                    const auto deps = pkg.value("PlatformDependencies", JSON::array());
                    if (!deps.is_array()) continue;
                    bool isDesktop = false;
                    for (const auto& dep : deps) {
                        if (stringField(dep, "PlatformName") == "Windows.Desktop") {
                            isDesktop = true;
                            break;
                        }
                    }
                    if (isDesktop) {
                        const std::string cid = stringField(pkg, "ContentId");
                        if (!cid.empty()) return cid;
                    }
                }
            }
            const auto avails = dsa.value("Availabilities", JSON::array());
            if (avails.is_array()) {
                for (const auto& avail : avails) {
                    const auto satKeys = avail.value("LicensingData", JSON::object())
                                              .value("SatisfyingEntitlementKeys", JSON::array());
                    if (!satKeys.is_array()) continue;
                    for (const auto& sat : satKeys) {
                        const auto keys = sat.value("EntitlementKeys", JSON::array());
                        if (!keys.is_array()) continue;
                        for (const auto& k : keys) {
                            if (!k.is_string()) continue;
                            const std::string s = k.get<std::string>();
                            const auto first = s.find(':');
                            const auto second = first == s.npos ? s.npos : s.find(':', first + 1);
                            if (first != s.npos && second != s.npos && s.substr(0, first) == "big") {
                                const std::string sub = s.substr(first + 1, second - first - 1);
                                if (!sub.empty() && sub != productID) subproducts.push_back(sub);
                            }
                        }
                    }
                }
            }
        }
    }
    std::sort(subproducts.begin(), subproducts.end());
    subproducts.erase(std::unique(subproducts.begin(), subproducts.end()), subproducts.end());
    for (const auto& sub : subproducts) {
        try {
            return resolvePCContentID(sub, mkt, transport, cancelled, depth + 1);
        } catch (const Error& err) {
            if (err.code == "cancelled") throw;
        }
    }
    throw Error("unsupported_package", "No Windows.Desktop MSIXVC package for this product");
}

BasePackageInfo fetchBasePackage(const std::string& rpsTicket, const std::string& contentID,
                                 const Transport& transport, const Cancelled& cancelled) {
    std::string authHeader = requestUpdateXSTSToken(rpsTicket, transport, cancelled);
    HTTPRequest req{"GET", std::string(kPackagesPCURL) + percentEncode(contentID),
                    {{"x-xbl-contract-version", "3"},
                     {"Authorization", authHeader},
                     {"Accept", "application/json"}},
                    {}, cancelled};
    wipe(authHeader);
    auto resp = transport(req);
    wipe(req.headers[1].second);
    if (resp.status == 401 || resp.status == 403) {
        throw Error("not_entitled", "Microsoft refused access to this package", resp.status);
    }
    if (resp.status != 200) {
        throw Error("service_unavailable", "Package service unavailable", resp.status);
    }
    const auto doc = parseObject(resp.body);
    if (!doc.value("PackageFound", false)) {
        throw Error("not_entitled", "Package not found for this account");
    }
    BasePackageInfo info;
    info.contentID = stringField(doc, "ContentId");
    info.versionID = stringField(doc, "VersionId");
    info.version = stringField(doc, "Version");
    const auto files = doc.find("PackageFiles");
    if (files != doc.end() && files->is_array()) {
        for (const auto& f : *files) {
            PackageFileEntry entry;
            entry.fileName = stringField(f, "FileName");
            entry.fileSize = f.contains("FileSize") && f["FileSize"].is_number_integer()
                ? f["FileSize"].get<std::int64_t>() : 0;
            entry.fileHash = stringField(f, "FileHash");
            entry.relativeURL = stringField(f, "RelativeUrl");
            const auto roots = f.find("CdnRootPaths");
            if (roots != f.end() && roots->is_array()) {
                for (const auto& r : *roots) {
                    if (r.is_string()) entry.cdnRootPaths.push_back(r.get<std::string>());
                }
            }
            info.files.push_back(std::move(entry));
        }
    }
    return info;
}

std::array<std::uint8_t, 32> fetchStoreContentKey(const StoreTickets& tickets,
                                                  const std::string& deviceSPLicenseBase64,
                                                  const std::string& contentID,
                                                  std::string_view market,
                                                  const Transport& transport,
                                                  const Cancelled& cancelled) {
    const std::string suid = randomUUID(false);
    JSON body{
        {"clientChallenge", std::string(kClientChallenge)},
        {"concurrencyMode", "Rude"},
        {"contentId", contentID},
        {"deviceContext", {
            {"hardwareManufacturer", "Public"},
            {"hardwareType", "Public"},
            {"mobileOperator", "Public"},
        }},
        {"licenseVersion", 4},
        {"market", sanitizeMarketCode(market)},
        {"needKey", true},
        {"keyOnly", true},
        {"users", {
            {suid, JSON::array({
                {{"identityType", "Msa"},
                 {"identityValue", tickets.user},
                 {"localTicketReference", tickets.puid}}
            })}
        }},
    };
    HTTPRequest req{"POST", std::string(kLicensingContentURL),
                    {{"from", "XboxLicenseManager"},
                     {"Authorization", tickets.device},
                     {"User-Agent", std::string(kGamingServicesAgent)},
                     {"MS-CV", makeCV()},
                     {"Content-Type", "application/json"},
                     {"Accept", "application/json"}},
                    body.dump(), cancelled};
    auto resp = transport(req);
    wipe(req.body);
    wipe(req.headers[1].second);
    if (resp.status == 401) throw Error("session_expired", "Microsoft licensing refused the session", 401);
    if (resp.status == 403) throw Error("not_entitled", "Microsoft denied the license", 403);
    if (resp.status == 408 || resp.status == 429 || resp.status >= 500) {
        throw Error("service_unavailable", "Microsoft licensing service unavailable", resp.status);
    }
    if (resp.status < 200 || resp.status >= 300) {
        throw Error("service_unavailable", "Microsoft licensing error", resp.status);
    }
    const auto doc = parseObject(resp.body);
    wipe(resp.body);
    const bool hasLic = doc.contains("license") && !doc["license"].is_null();
    const bool hasFail = doc.contains("satisfactionFailure") && !doc["satisfactionFailure"].is_null();
    if (hasLic == hasFail) {
        throw Error("invalid_response", "Unrecognized licensing response");
    }
    if (hasFail) {
        const auto code = doc["satisfactionFailure"].value("code", 0);
        if (code == 501) {
            throw Error("device_limit", "Microsoft Store device limit reached (10 devices)");
        }
        throw Error("not_entitled", "This account does not have a valid license for this game");
    }
    const auto keys = doc["license"].value("keys", JSON::array());
    if (!keys.is_array() || keys.empty() || !keys.front().contains("value")) {
        throw Error("invalid_response", "Missing content license key");
    }
    const std::string gameSPBlock = extractSPLicenseFromLicenseXML(stringField(keys.front(), "value"));
    const SPLicenseData gameSP = parseSPLicenseBase64(gameSPBlock);
    const SPLicenseData devSP = parseSPLicenseBase64(deviceSPLicenseBase64);
    if (!devSP.encryptedDeviceKey) {
        throw Error("invalid_response", "Device license missing encrypted device key");
    }
    if (gameSP.packedContentKeys.size() != 1) {
        throw Error("unsupported_package", "Expected exactly one content key in license");
    }
    const auto deviceKey = deriveDeviceKey(*devSP.encryptedDeviceKey);
    return unwrapContentKeyAES128(gameSP.packedContentKeys.front(), deviceKey);
}

XvdParsedPackage parseXvdSegmentPackage(const PrefixReader& readAt) {
    std::array<std::uint8_t, kPageSize> header{};
    readAt(0, header.data(), header.size());
    if (std::memcmp(header.data() + 0x200, "msft-xvd", 8) != 0) {
        throw Error("unsupported_package", "Invalid XVD/MSIXVC magic");
    }
    XvdParsedPackage pkg;
    const std::uint32_t volumeFlags = readLE32(header.data() + 0x208);
    const bool resilient = (volumeFlags & (1u << 4)) != 0;
    const std::uint64_t driveSize = readLE64(header.data() + 0x218);
    std::memcpy(pkg.vduid.data(), header.data() + 0x220, 16);
    pkg.contentID = formatGUIDFromBytes(pkg.vduid.data());
    pkg.xvdType = readLE32(header.data() + 0x280);
    const std::uint32_t embeddedXvdLen = readLE32(header.data() + 0x288);
    pkg.userDataLength = readLE32(header.data() + 0x28c);
    pkg.xvcInfoLength = readLE32(header.data() + 0x290);
    const std::uint32_t dynamicHeaderLen = readLE32(header.data() + 0x294);
    const std::uint8_t mutablePages = header[0x470];

    const std::uint64_t hashedPages64 =
        divCeil(pkg.userDataLength, kPageSize) +
        divCeil(pkg.xvcInfoLength, kPageSize) +
        divCeil(dynamicHeaderLen, kPageSize) +
        divCeil(driveSize, kPageSize);
    if (hashedPages64 == 0 || hashedPages64 > kMaxHashedPages) {
        throw Error("unsupported_package", "Invalid XVD hashed page count");
    }
    pkg.hashedPages = static_cast<std::uint32_t>(hashedPages64);
    const auto [levels, hashTreePages] = calculateHashTreePages(pkg.hashedPages, resilient);
    pkg.hashTreeLevels = levels;

    std::uint64_t cursor = kPageSize * 3;  // header
    cursor += divCeil(embeddedXvdLen, kPageSize) * kPageSize;
    cursor += static_cast<std::uint64_t>(mutablePages) * kPageSize;
    pkg.hashTreeOffset = cursor;
    cursor += static_cast<std::uint64_t>(hashTreePages) * kPageSize;
    pkg.userDataOffset = cursor;
    cursor += divCeil(pkg.userDataLength, kPageSize) * kPageSize;
    pkg.xvcInfoOffset = cursor;

    const std::uint64_t userDataPageStart = pkg.userDataOffset / kPageSize;
    if (pkg.xvcInfoLength >= 3496) {
        std::vector<std::uint8_t> xvcBuf(3496);
        readAt(pkg.xvcInfoOffset, xvcBuf.data(), xvcBuf.size());
        const std::uint32_t xvcVersion = readLE32(xvcBuf.data() + 0xD10);
        const std::uint32_t regionCount = readLE32(xvcBuf.data() + 0xD14);
        if (xvcVersion >= 1 && regionCount <= 4096) {
            std::vector<std::uint8_t> regBuf(128);
            for (std::uint32_t r = 0; r < regionCount; ++r) {
                readAt(pkg.xvcInfoOffset + 3496 + static_cast<std::uint64_t>(r) * 128, regBuf.data(), 128);
                const std::uint16_t keyID = readLE16(regBuf.data() + 4);
                if (keyID >= 0xC0) continue;  // unencrypted region
                if (keyID != 0) {
                    throw Error("unsupported_package", "Unsupported XVC encryption key index");
                }
                const std::uint64_t offsetBytes = readLE64(regBuf.data() + 0x50);
                const std::uint64_t lengthBytes = readLE64(regBuf.data() + 0x58);
                if (offsetBytes % kPageSize != 0 || lengthBytes % kPageSize != 0) {
                    throw Error("unsupported_package", "Unaligned XVC region");
                }
                const std::uint64_t regionPages = lengthBytes / kPageSize;
                const std::uint64_t startPageRel = (offsetBytes / kPageSize) - userDataPageStart;
                XvdEncryptedSection sec;
                sec.offset = offsetBytes;
                sec.length = lengthBytes;
                sec.regionID = readLE32(regBuf.data());
                sec.vduid = pkg.vduid;
                sec.firstSegmentIndex = readLE32(regBuf.data() + 0x0C);
                sec.dataUnits.reserve(static_cast<std::size_t>(regionPages));
                sec.dataHashes.reserve(static_cast<std::size_t>(regionPages));

                std::uint64_t page = 0;
                while (page < regionPages) {
                    std::uint32_t hashBlock = 0, entryStart = 0, runLen = 0;
                    calculateHashBlockAndRun(pkg.xvdType, pkg.hashTreeLevels, pkg.hashedPages,
                                             static_cast<std::uint32_t>(startPageRel + page), resilient,
                                             hashBlock, entryStart, runLen);
                    const std::uint64_t take = std::min<std::uint64_t>(runLen, regionPages - page);
                    const std::uint64_t readOff = pkg.hashTreeOffset +
                                                  static_cast<std::uint64_t>(hashBlock) * kPageSize +
                                                  static_cast<std::uint64_t>(entryStart) * kHashEntrySize;
                    std::vector<std::uint8_t> entryBuf(static_cast<std::size_t>(take * kHashEntrySize));
                    readAt(readOff, entryBuf.data(), entryBuf.size());
                    for (std::uint64_t k = 0; k < take; ++k) {
                        const auto* ep = entryBuf.data() + k * kHashEntrySize;
                        std::array<std::uint8_t, 20> h{};
                        std::memcpy(h.data(), ep, 20);
                        sec.dataHashes.push_back(h);
                        sec.dataUnits.push_back(readLE32(ep + 20));
                    }
                    page += take;
                }
                pkg.encryptedSections.push_back(std::move(sec));
            }
        }
    }

    // Parse user_data package files to locate SegmentMetadata.bin.
    if (pkg.userDataLength < 16) {
        throw Error("unsupported_package", "Missing XVD user data header");
    }
    std::uint8_t udHdr[16]{};
    readAt(pkg.userDataOffset, udHdr, sizeof(udHdr));
    const std::uint32_t udLen = readLE32(udHdr);
    const std::uint32_t udType = readLE32(udHdr + 8);
    if (udType != 0) {
        throw Error("unsupported_package", "MSIXVC package has no SegmentMetadata.bin");
    }
    const std::uint64_t pkgFilesOff = pkg.userDataOffset + udLen;
    std::vector<std::uint8_t> pfHdr(528);
    readAt(pkgFilesOff, pfHdr.data(), pfHdr.size());
    const std::uint32_t fileCount = readLE32(pfHdr.data() + 524);
    if (fileCount > 4096) {
        throw Error("unsupported_package", "Invalid user data file count");
    }
    std::optional<std::pair<std::uint64_t, std::uint64_t>> segMetaLoc;
    std::vector<std::uint8_t> entryBuf(528);
    for (std::uint32_t i = 0; i < fileCount; ++i) {
        readAt(pkgFilesOff + 528 + static_cast<std::uint64_t>(i) * 528, entryBuf.data(), entryBuf.size());
        const std::string name = utf16LEToUTF8(entryBuf.data(), 260);
        const std::uint32_t fSize = readLE32(entryBuf.data() + 520);
        const std::uint32_t fOff = readLE32(entryBuf.data() + 524);
        if (name == "SegmentMetadata.bin") {
            segMetaLoc = {pkg.userDataOffset + 16 + fOff, fSize};
            break;
        }
    }
    if (!segMetaLoc) {
        throw Error("unsupported_package", "MSIXVC package missing SegmentMetadata.bin");
    }

    const std::uint64_t segBase = segMetaLoc->first;
    std::vector<std::uint8_t> segHdr(100);
    readAt(segBase, segHdr.data(), segHdr.size());
    if (std::memcmp(segHdr.data(), " PFX", 4) != 0) {
        throw Error("unsupported_package", "Invalid SegmentMetadata.bin magic");
    }
    const std::uint32_t segHdrLen = readLE32(segHdr.data() + 12);
    const std::uint32_t segCount = readLE32(segHdr.data() + 16);
    if (segCount > 500000) {
        throw Error("unsupported_package", "Invalid segment count");
    }
    const std::uint64_t pathsBase = segBase + segHdrLen + static_cast<std::uint64_t>(segCount) * 16;
    std::vector<std::uint8_t> allSegs(static_cast<std::size_t>(segCount) * 16);
    if (!allSegs.empty()) {
        readAt(segBase + 100, allSegs.data(), allSegs.size());
    }

    for (const auto& sec : pkg.encryptedSections) {
        const std::uint64_t secPageStart = divCeil(sec.offset, kPageSize);
        std::uint64_t pageOffset = secPageStart;
        for (std::uint32_t idx = sec.firstSegmentIndex; idx < segCount; ++idx) {
            if (pageOffset * kPageSize >= sec.offset + sec.length) break;
            const auto* sp = allSegs.data() + static_cast<std::size_t>(idx) * 16;
            const std::uint16_t flags = readLE16(sp);
            const std::uint16_t pathUnits = readLE16(sp + 2);
            const std::uint32_t pathOff = readLE32(sp + 4);
            const std::uint64_t fileSize = readLE64(sp + 8);
            std::vector<std::uint8_t> pathBytes(static_cast<std::size_t>(pathUnits) * 2);
            if (!pathBytes.empty()) {
                readAt(pathsBase + pathOff, pathBytes.data(), pathBytes.size());
            }
            const std::string name = utf16LEToUTF8(pathBytes.data(), pathUnits);
            const std::uint64_t pageLen = fileSize == 0 ? 1 : divCeil(fileSize, kPageSize);
            const std::size_t hashStart = static_cast<std::size_t>(pageOffset - secPageStart);
            const std::size_t hashEnd = std::min(sec.dataHashes.size(),
                                                 hashStart + static_cast<std::size_t>(fileSize == 0 ? 0 : divCeil(fileSize, kPageSize)));
            XvdSegmentFile sf;
            sf.offset = pageOffset * kPageSize;
            sf.length = fileSize;
            sf.keepEncrypted = (flags & 1u) != 0;
            if (hashEnd > hashStart) {
                sf.dataHashes.assign(sec.dataHashes.begin() + static_cast<std::ptrdiff_t>(hashStart),
                                     sec.dataHashes.begin() + static_cast<std::ptrdiff_t>(hashEnd));
            }
            pkg.files.emplace(name, std::move(sf));
            pageOffset += pageLen;
        }
    }
    return pkg;
}

std::string normalizePackageRelativePath(std::string_view rawPath) {
    std::string out;
    out.reserve(rawPath.size());
    for (const char ch : rawPath) {
        out.push_back(ch == '\\' ? '/' : ch);
    }
    while (!out.empty() && out.front() == '/') out.erase(out.begin());
    std::filesystem::path normalized;
    for (const auto& part : std::filesystem::path(out)) {
        const std::string s = part.string();
        if (s.empty() || s == ".") continue;
        if (s == ".." || s.find(':') != std::string::npos) {
            throw Error("invalid_response", "Unsafe path inside MSIXVC package");
        }
        normalized /= s;
    }
    if (normalized.empty()) {
        throw Error("invalid_response", "Empty path inside MSIXVC package");
    }
    return normalized.generic_string();
}

std::string findGameExecutableInDirectory(const std::string& installDir) {
    const std::filesystem::path root(installDir);
    const std::filesystem::path configPath = root / "MicrosoftGame.config";
    std::error_code ec;
    if (std::filesystem::exists(configPath, ec)) {
        std::ifstream in(configPath, std::ios::binary);
        std::string xml((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        if (!xml.empty() && xml.size() <= 1024 * 1024) {
            XMLDocPtr doc(xmlReadMemory(xml.data(), static_cast<int>(xml.size()), nullptr, "UTF-8",
                                        XML_PARSE_NONET | XML_PARSE_COMPACT | XML_PARSE_NOBLANKS));
            if (doc) {
                xmlNodePtr gameNode = xmlDocGetRootElement(doc.get());
                xmlNodePtr list = xmlFindChild(gameNode, "ExecutableList");
                for (xmlNodePtr cur = list ? list->children : nullptr; cur; cur = cur->next) {
                    if (cur->type != XML_ELEMENT_NODE || xmlNodeName(cur) != "Executable") continue;
                    xmlChar* attr = xmlGetProp(cur, BAD_CAST "Name");
                    if (!attr) continue;
                    std::string exe(reinterpret_cast<const char*>(attr));
                    xmlFree(attr);
                    try {
                        const std::string rel = normalizePackageRelativePath(exe);
                        if (std::filesystem::exists(root / rel, ec)) return rel;
                    } catch (...) {}
                }
            }
        }
    }
    return findFirstExe(root);
}

JSON buildStoreInstallPlan(const std::string& productID, const std::string& rpsTicket,
                           std::string_view market, const Transport& transport,
                           const Cancelled& cancelled) {
    const std::string contentID = resolvePCContentID(productID, market, transport, cancelled);
    const BasePackageInfo pkg = fetchBasePackage(rpsTicket, contentID, transport, cancelled);
    const auto msixvc = pkg.msixvcFile();
    if (!msixvc) {
        return {
            {"verified", true},
            {"status", "unavailable"},
            {"reason", "unsupported_package"},
            {"productId", productID},
            {"platform", "windows"},
        };
    }
    return {
        {"verified", true},
        {"status", "available"},
        {"productId", productID},
        {"contentId", contentID},
        {"packageVersion", pkg.version},
        {"packageFormat", "MSIXVC"},
        {"platform", "windows"},
        {"bytesTotal", msixvc->fileSize},
        {"downloadTotal", msixvc->fileSize},
        {"fingerprint", contentID + "@" + pkg.version},
    };
}

JSON installStorePackage(const std::string& productID, const std::string& installDir,
                         const std::string& rpsTicket, const StoreTickets& tickets,
                         const std::string& deviceSPLicenseBase64, std::string_view market,
                         const Transport& transport, const RangeDownloader& downloader,
                         const Clock& clock, const Cancelled& cancelled,
                         const InstallProgress& progress) {
    if (installDir.empty() || installDir.front() != '/') {
        throw Error("invalid_request", "Install directory must be absolute");
    }
    auto emit = [&](std::string_view phase, std::uint64_t done, std::uint64_t total) {
        if (progress) {
            progress({
                {"phase", phase},
                {"bytesCompleted", done},
                {"bytesTotal", total},
                {"networkBytesReceived", done},
            });
        }
    };

    emit("resolving", 0, 0);
    const std::string contentID = resolvePCContentID(productID, market, transport, cancelled);
    const BasePackageInfo pkg = fetchBasePackage(rpsTicket, contentID, transport, cancelled);
    const auto msixvc = pkg.msixvcFile();
    if (!msixvc) {
        throw Error("unsupported_package", "No MSIXVC package available for this game");
    }
    const std::string cdnURL = msixvc->downloadURL();
    if (cdnURL.empty()) {
        throw Error("service_unavailable", "Package has no CDN URL");
    }

    const std::filesystem::path dest(installDir);
    std::filesystem::create_directories(dest);
    const std::filesystem::path headerPath = dest / kHeaderFile;
    const std::filesystem::path headerPart = dest / kHeaderPartFile;

    emit("metadata", 0, 0);
    FilePrefixCache remoteCache(cdnURL, headerPart.string(), downloader, cancelled);
    const XvdParsedPackage remoteXvd = parseXvdSegmentPackage(
        [&](std::uint64_t off, std::uint8_t* buf, std::size_t sz) { remoteCache.readAt(off, buf, sz); });

    // Load local header cache for delta updates.
    std::map<std::string, XvdSegmentFile> localFiles;
    std::error_code ec;
    if (std::filesystem::exists(headerPath, ec)) {
        try {
            std::ifstream localIn(headerPath, std::ios::binary);
            localFiles = parseXvdSegmentPackage([&](std::uint64_t off, std::uint8_t* buf, std::size_t sz) {
                localIn.clear();
                localIn.seekg(static_cast<std::streamoff>(off));
                localIn.read(reinterpret_cast<char*>(buf), static_cast<std::streamsize>(sz));
                if (!localIn) throw Error("storage", "Truncated local MSIXVC cache");
            }).files;
        } catch (...) {}
    }

    auto fullKey = fetchStoreContentKey(tickets, deviceSPLicenseBase64, remoteXvd.contentID, market, transport, cancelled);
    std::array<std::uint8_t, 16> tweakKey{};
    std::array<std::uint8_t, 16> dataKey{};
    std::memcpy(tweakKey.data(), fullKey.data(), 16);
    std::memcpy(dataKey.data(), fullKey.data() + 16, 16);

    std::vector<std::pair<std::string, XvdSegmentFile>> jobs;
    std::uint64_t totalBytes = 0;
    for (const auto& [name, entry] : remoteXvd.files) {
        const auto it = localFiles.find(name);
        const bool unchanged = (it != localFiles.end() && !entry.dataHashes.empty() &&
                                it->second.dataHashes == entry.dataHashes);
        if (unchanged) {
            const std::string rel = normalizePackageRelativePath(name);
            if (std::filesystem::exists(dest / rel, ec)) continue;
        }
        jobs.emplace_back(name, entry);
        totalBytes += entry.length;
    }

    if (!ensureAvailableSpace(installDir, totalBytes)) {
        throw Error("disk_full", "Not enough free disk space for this game");
    }

    std::uint64_t completed = 0;
    emit("downloading", 0, totalBytes);
    for (const auto& [rawName, sf] : jobs) {
        if (cancelled && cancelled()) throw Error("cancelled", "The request was cancelled");
        const std::string rel = normalizePackageRelativePath(rawName);
        const std::filesystem::path target = dest / rel;
        std::filesystem::create_directories(target.parent_path());
        if (sf.length == 0) {
            std::ofstream empty(target, std::ios::binary | std::ios::trunc);
            continue;
        }
        const XvdEncryptedSection* sec = nullptr;
        for (const auto& candidate : remoteXvd.encryptedSections) {
            if (sf.offset >= candidate.offset && sf.offset < candidate.offset + candidate.length) {
                sec = &candidate;
                break;
            }
        }
        const bool decrypt = (sec != nullptr && !sf.keepEncrypted);
        const std::uint64_t pageCount = divCeil(sf.length, kPageSize);
        const std::uint64_t alignedLen = pageCount * kPageSize;
        const std::uint64_t basePageInSection = sec ? (sf.offset - sec->offset) / kPageSize : 0;

        auto part = target;
        part += ".part";
        std::ofstream out(part, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) throw Error("storage", "Cannot create destination file");

        std::array<std::uint8_t, kPageSize> page{};
        std::size_t pageFill = 0;
        std::uint64_t pageIndex = 0;
        std::uint64_t written = 0;
        auto flushPage = [&]() {
            if (pageFill != kPageSize) return;
            if (decrypt) {
                const std::uint64_t secIdx = basePageInSection + pageIndex;
                const std::uint32_t dataUnit = secIdx < sec->dataUnits.size()
                    ? sec->dataUnits[static_cast<std::size_t>(secIdx)]
                    : static_cast<std::uint32_t>(secIdx);
                xtsCryptPage128(page, sec->regionID, sec->vduid, dataUnit, tweakKey, dataKey, false);
            }
            const std::uint64_t rem = sf.length - written;
            const std::size_t toWrite = sf.keepEncrypted ? kPageSize : static_cast<std::size_t>(std::min<std::uint64_t>(kPageSize, rem));
            out.write(reinterpret_cast<const char*>(page.data()), static_cast<std::streamsize>(toWrite));
            if (!out) throw Error("storage", "Failed writing game file");
            written += sf.keepEncrypted ? kPageSize : toWrite;
            completed += std::min<std::uint64_t>(kPageSize, sf.length - std::min(sf.length, pageIndex * kPageSize));
            ++pageIndex;
            pageFill = 0;
        };

        const int status = downloader(cdnURL, sf.offset, sf.offset + alignedLen - 1,
            [&](const char* data, std::size_t len) -> bool {
                std::size_t pos = 0;
                while (pos < len) {
                    const std::size_t take = std::min(kPageSize - pageFill, len - pos);
                    std::memcpy(page.data() + pageFill, data + pos, take);
                    pageFill += take;
                    pos += take;
                    if (pageFill == kPageSize) {
                        flushPage();
                        emit("downloading", std::min(completed, totalBytes), totalBytes);
                    }
                }
                return true;
            }, cancelled);
        out.close();
        if (status != 206 && !(status == 200 && sf.offset == 0)) {
            std::filesystem::remove(part, ec);
            throw Error("service_unavailable", "CDN file download failed", status);
        }
        std::filesystem::rename(part, target, ec);
        if (ec) throw Error("storage", "Failed committing downloaded game file");
    }

    // Wipe keys immediately after extraction.
    volatile std::uint8_t* p1 = fullKey.data();
    volatile std::uint8_t* p2 = tweakKey.data();
    volatile std::uint8_t* p3 = dataKey.data();
    for (std::size_t i = 0; i < 32; ++i) p1[i] = 0;
    for (std::size_t i = 0; i < 16; ++i) { p2[i] = 0; p3[i] = 0; }

    remoteCache.close();
    std::filesystem::remove(headerPath, ec);
    std::filesystem::rename(headerPart, headerPath, ec);

    const std::string relExe = findGameExecutableInDirectory(installDir);
    const std::string absExe = relExe.empty() ? std::string{} : (dest / relExe).string();
    const JSON marker{
        {"version", 1},
        {"productId", productID},
        {"contentId", contentID},
        {"packageVersion", pkg.version},
        {"executable", relExe},
        {"installedAt", clock()},
    };
    writeFileAtomic(dest / kMarkerFile, marker.dump(2));

    JSON variant{
        {"id", "windows"},
        {"platform", "windows"},
        {"architecture", "x86_64"},
        {"arguments", JSON::array()},
        {"installed", true},
        {"installationRoot", installDir},
        {"verification", relExe.empty() ? "Pacchetto MSIXVC estratto" : "Eseguibile Microsoft Store verificato"},
    };
    if (!absExe.empty()) {
        variant["executable"] = absExe;
        variant["workingDirectory"] = (dest / relExe).parent_path().string();
    }

    emit("completed", totalBytes, totalBytes);
    return {
        {"productId", productID},
        {"contentId", contentID},
        {"packageVersion", pkg.version},
        {"installDir", installDir},
        {"bytesCompleted", totalBytes},
        {"bytesTotal", totalBytes},
        {"installedVariant", std::move(variant)},
    };
}

JSON checkStoreUpdates(const std::string& rpsTicket, const JSON& installs,
                       const Transport& transport, const Cancelled& cancelled) {
    JSON updates = JSON::array();
    if (!installs.is_array()) return {{"updates", updates}};
    for (const auto& item : installs) {
        const std::string productID = stringField(item, "productId");
        const std::string contentID = stringField(item, "contentId");
        const std::string installed = stringField(item, "packageVersion");
        if (productID.empty() || contentID.empty() || installed.empty()) continue;
        try {
            const BasePackageInfo pkg = fetchBasePackage(rpsTicket, contentID, transport, cancelled);
            const bool newer = isNewerPackageVersion(installed, pkg.version).value_or(installed != pkg.version);
            updates.push_back({
                {"productId", productID},
                {"contentId", contentID},
                {"installed", installed},
                {"available", pkg.version},
                {"update", newer},
            });
        } catch (const Error& err) {
            if (err.code == "cancelled") throw;
        }
    }
    return {{"updates", std::move(updates)}};
}

}  // namespace ready::xbox
