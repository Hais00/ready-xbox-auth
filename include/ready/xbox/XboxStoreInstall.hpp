// SPDX-License-Identifier: GPL-3.0-only
// C++ port of Xodus (commit 75c6fe755b245cfdb31086697c0d188e855c969a) msixvc/xvd/crypt/hash_tree
// and licensing/content.rs, plus Launchme (commit 49362d1a5f94a98796514e296e648a20bdc56fda)
// helpers/xbox/src/{install,package,licensing,updates}.rs.
#pragma once

#include "Common.hpp"
#include "LiveAuth.hpp"

#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ready::xbox {

using InstallProgress = std::function<void(const JSON& event)>;

struct PackageFileEntry {
    std::string fileName{};
    std::int64_t fileSize = 0;
    std::string fileHash{};
    std::vector<std::string> cdnRootPaths{};
    std::string relativeURL{};
    std::string downloadURL() const;
};

struct BasePackageInfo {
    std::string contentID{};
    std::string versionID{};
    std::string version{};
    std::vector<PackageFileEntry> files{};
    std::optional<PackageFileEntry> msixvcFile() const;
};

struct XvdEncryptedSection {
    std::uint64_t offset = 0;
    std::uint64_t length = 0;
    std::uint32_t regionID = 0;
    std::array<std::uint8_t, 16> vduid{};
    std::uint32_t firstSegmentIndex = 0;
    std::vector<std::uint32_t> dataUnits{};
    std::vector<std::array<std::uint8_t, 20>> dataHashes{};
};

struct XvdSegmentFile {
    std::uint64_t offset = 0;
    std::uint64_t length = 0;
    std::vector<std::array<std::uint8_t, 20>> dataHashes{};
    bool keepEncrypted = false;
};

struct XvdParsedPackage {
    std::array<std::uint8_t, 16> vduid{};
    std::string contentID{};
    std::uint32_t xvdType = 0;
    std::uint64_t userDataOffset = 0;
    std::uint64_t userDataLength = 0;
    std::uint64_t hashTreeOffset = 0;
    std::uint64_t hashTreeLevels = 0;
    std::uint32_t hashedPages = 0;
    std::uint64_t xvcInfoOffset = 0;
    std::uint64_t xvcInfoLength = 0;
    std::vector<XvdEncryptedSection> encryptedSections{};
    std::map<std::string, XvdSegmentFile> files{};
};

// --- Crypto primitives exposed for unit tests ---
void xtsCryptPage128(std::array<std::uint8_t, 4096>& page,
                     std::uint32_t regionID,
                     const std::array<std::uint8_t, 16>& vduid,
                     std::uint32_t dataUnit,
                     const std::array<std::uint8_t, 16>& tweakKey,
                     const std::array<std::uint8_t, 16>& dataKey,
                     bool encrypt);

// --- Version comparison (Launchme updates.rs) ---
std::optional<std::array<std::uint64_t, 4>> parsePackageVersionQuad(std::string_view text);
std::optional<bool> isNewerPackageVersion(std::string_view installed, std::string_view available);

// --- Content ID, packagespc, licensing ---
std::string resolvePCContentID(const std::string& productID, std::string_view market,
                               const Transport& transport, const Cancelled& cancelled = {},
                               int depth = 0);
BasePackageInfo fetchBasePackage(const std::string& rpsTicket, const std::string& contentID,
                                 const Transport& transport, const Cancelled& cancelled = {});
std::array<std::uint8_t, 32> fetchStoreContentKey(const StoreTickets& tickets,
                                                  const std::string& deviceSPLicenseBase64,
                                                  const std::string& contentID,
                                                  std::string_view market,
                                                  const Transport& transport,
                                                  const Cancelled& cancelled = {});

// --- XVD / SegmentMetadata parsing ---
using PrefixReader = std::function<void(std::uint64_t offset, std::uint8_t* buffer, std::size_t size)>;
XvdParsedPackage parseXvdSegmentPackage(const PrefixReader& readAt);

// --- Safe path normalization + MicrosoftGame.config executable discovery ---
std::string normalizePackageRelativePath(std::string_view rawPath);
std::string findGameExecutableInDirectory(const std::string& installDir);

// --- High-level plan / install / update check ---
JSON buildStoreInstallPlan(const std::string& productID, const std::string& rpsTicket,
                           std::string_view market, const Transport& transport,
                           const Cancelled& cancelled = {});
JSON installStorePackage(const std::string& productID, const std::string& installDir,
                         const std::string& rpsTicket, const StoreTickets& tickets,
                         const std::string& deviceSPLicenseBase64, std::string_view market,
                         const Transport& transport, const RangeDownloader& downloader,
                         const Clock& clock, const Cancelled& cancelled = {},
                         const InstallProgress& progress = {});
JSON checkStoreUpdates(const std::string& rpsTicket, const JSON& installs,
                       const Transport& transport, const Cancelled& cancelled = {});

}  // namespace ready::xbox
