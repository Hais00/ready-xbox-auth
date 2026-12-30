// SPDX-License-Identifier: GPL-3.0-only
// C++ port of Launchme helpers/xbox/src/library.rs, commit 49362d1a5f94a98796514e296e648a20bdc56fda.
// Copyright (C) the Launchme authors (GPL-3.0). Adapted for Ready: outputs Ready Game JSON records.

#include <ready/xbox/StoreLibrary.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <map>
#include <set>
#include <unordered_map>

namespace ready::xbox {
namespace {

constexpr std::string_view kCollectionsURL = "https://collections.mp.microsoft.com/v7.0/collections/query";
constexpr std::string_view kSubscriptionsURL = "https://beige.xboxservices.com/PCGAFD/entitlements/subscriptions";
constexpr std::string_view kSiglsV3URL = "https://catalog.gamepass.com/sigls/v3/";
constexpr std::string_view kSiglsV2URL = "https://catalog.gamepass.com/sigls/v2";
constexpr std::string_view kDisplayCatalogURL = "https://displaycatalog.mp.microsoft.com/v7.0/products";
constexpr std::string_view kAllPCGamesID = "fdd9e2a7-0fee-49f6-ad69-4354098401ff";
constexpr std::string_view kAllPCGamesEAID = "609d944c-d395-4c0a-9ea4-e9f39b52c1ad";
constexpr std::string_view kRecentlyAddedPCID = "06323672-b8c8-43cc-b0de-32d5a9834749";
constexpr std::string_view kPCGamePassID = "CFQ7TTC0KGQ8";
constexpr std::string_view kUltimateID = "CFQ7TTC0KHS0";
constexpr std::array<std::string_view, 7> kSubscriptionIDs = {
    "CFQ7TTC0K6L8", "CFQ7TTC0K5DJ", "CFQ7TTC0KGQ8", "CFQ7TTC0P85B",
    "CFQ7TTC0KHS0", "CFQ7TTC10QFD", "CFQ7TTC0HXBN",
};
constexpr std::size_t kBatchSize = 20;
constexpr std::size_t kMaxPages = 100;
constexpr std::size_t kMaxAddons = 1000;
constexpr std::size_t kMaxGameAddons = 200;
constexpr std::size_t kMaxBundleChildren = 64;
constexpr std::size_t kRecentLimit = 40;

enum class Acquisition : int {
    gamePass = 1,
    other = 2,
    purchased = 3,
};

std::string acquisitionName(Acquisition value) {
    switch (value) {
    case Acquisition::purchased: return "purchased";
    case Acquisition::gamePass: return "gamepass";
    case Acquisition::other: return "other";
    }
    return "other";
}

bool validProductID(std::string_view id) {
    if (id.size() != 12) return false;
    return std::all_of(id.begin(), id.end(), [](unsigned char ch) {
        return std::isalnum(ch) != 0;
    });
}

std::string toUpperASCII(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::toupper(ch));
    });
    return value;
}

std::string toLowerASCII(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    return value;
}

std::string trimString(std::string_view text) {
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.front()))) text.remove_prefix(1);
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back()))) text.remove_suffix(1);
    return std::string(text);
}

std::string appendQuery(std::string_view base, const Fields& params) {
    std::string url(base);
    if (!params.empty()) {
        url += '?';
        url += formEncode(params);
    }
    return url;
}

std::string normalizeHTTPS(std::string_view uri) {
    if (uri.rfind("//", 0) == 0) {
        return "https://" + std::string(uri.substr(2));
    }
    return std::string(uri);
}

std::string pickImage(const JSON& images, std::initializer_list<std::string_view> purposes) {
    if (!images.is_array()) return {};
    for (const auto purpose : purposes) {
        std::uint64_t bestWidth = 0;
        std::string bestURI;
        bool found = false;
        for (const auto& img : images) {
            if (stringField(img, "ImagePurpose") != purpose) continue;
            const auto uri = stringField(img, "Uri");
            if (uri.empty()) continue;
            const std::uint64_t width = img.contains("Width") && img["Width"].is_number_unsigned()
                ? img["Width"].get<std::uint64_t>() : 0;
            if (!found || width > bestWidth) {
                found = true;
                bestWidth = width;
                bestURI = normalizeHTTPS(uri);
            }
        }
        if (found) return bestURI;
    }
    return {};
}

bool isDecimalXUID(std::string_view value) {
    if (value.empty() || value.size() > 20) return false;
    bool nonZero = false;
    for (const unsigned char ch : value) {
        if (ch < '0' || ch > '9') return false;
        if (ch != '0') nonZero = true;
    }
    return nonZero;
}

std::string sanitizeMarket(std::string_view market) {
    if (market.size() == 2 && std::isalpha(static_cast<unsigned char>(market[0])) &&
        std::isalpha(static_cast<unsigned char>(market[1]))) {
        return toUpperASCII(std::string(market));
    }
    return "US";
}

std::string sanitizeLanguage(std::string_view language) {
    if (language.size() >= 2 && language.size() <= 10) {
        const bool ok = std::all_of(language.begin(), language.end(), [](unsigned char ch) {
            return std::isalpha(ch) != 0 || ch == '-';
        });
        if (ok) return std::string(language);
    }
    return "en-US";
}

std::string makeCorrelationVector() {
    return base64(randomBytes(16)).substr(0, 22) + ".0";
}

bool notAGame(const JSON& product) {
    const std::string type = stringField(product, "ProductType");
    return type == "Durable" || type == "Consumable" || type == "UnmanagedConsumable" || type == "Pass";
}

struct PCPackage {
    std::string format;
    std::string contentID;
    std::uint64_t downloadSize = 0;
};

std::optional<PCPackage> findPCPackage(const JSON& product) {
    const auto dsas = product.find("DisplaySkuAvailabilities");
    if (dsas == product.end() || !dsas->is_array()) return std::nullopt;
    std::optional<PCPackage> best;
    for (const auto& dsa : *dsas) {
        if (!dsa.is_object()) continue;
        const auto sku = dsa.find("Sku");
        if (sku == dsa.end() || !sku->is_object()) continue;
        const auto props = sku->find("Properties");
        if (props == sku->end() || !props->is_object()) continue;
        const auto pkgs = props->find("Packages");
        if (pkgs == props->end() || !pkgs->is_array()) continue;
        for (const auto& pkg : *pkgs) {
            const auto deps = pkg.find("PlatformDependencies");
            if (deps == pkg.end() || !deps->is_array()) continue;
            bool isDesktop = false;
            for (const auto& dep : *deps) {
                if (stringField(dep, "PlatformName") == "Windows.Desktop") {
                    isDesktop = true;
                    break;
                }
            }
            if (!isDesktop) continue;
            const std::uint64_t size = pkg.contains("MaxDownloadSizeInBytes") && pkg["MaxDownloadSizeInBytes"].is_number_unsigned()
                ? pkg["MaxDownloadSizeInBytes"].get<std::uint64_t>() : 0;
            if (!best || size > best->downloadSize) {
                best = PCPackage{stringField(pkg, "PackageFormat"), stringField(pkg, "ContentId"), size};
            }
        }
    }
    return best;
}

JSON nullableString(const std::string& value) {
    return value.empty() ? JSON(nullptr) : JSON(value);
}

std::pair<std::map<std::string, Acquisition>, std::set<std::string>>
fetchOwned(const StoreTickets& tickets, const std::string& market,
           const Transport& transport, const Cancelled& cancelled) {
    std::map<std::string, Acquisition> games;
    std::set<std::string> addons;
    std::string continuation;

    for (std::size_t page = 0; page < kMaxPages; ++page) {
        JSON body{
            {"beneficiaries", JSON::array({
                {{"identityType", "Msa"}, {"identityValue", tickets.user}, {"localTicketReference", tickets.puid}}
            })},
            {"market", market},
            {"maxPageSize", 100},
            {"validityType", "Valid"},
            {"productKinds", JSON::array({"Game", "Durable"})},
        };
        if (!continuation.empty()) {
            body["continuationToken"] = continuation;
        }
        HTTPRequest request{
            "POST", std::string(kCollectionsURL),
            {{"Authorization", tickets.device}, {"Content-Type", "application/json"}, {"Accept", "application/json"}},
            body.dump(), cancelled,
        };
        auto response = transport(request);
        wipe(request.body);
        wipe(request.headers.front().second);
        if (response.status == 401 || response.status == 403) {
            throw Error("session_expired", "The Microsoft Store session expired", response.status);
        }
        if (response.status != 200) {
            throw Error("service_unavailable", "Microsoft Store collections request failed", response.status);
        }
        const auto doc = parseObject(response.body);
        const auto items = doc.find("items");
        if (items != doc.end() && items->is_array()) {
            for (const auto& item : *items) {
                if (stringField(item, "status") != "Active") continue;
                const std::string productID = stringField(item, "productId");
                const std::string kind = stringField(item, "productKind");
                if (kind == "Durable") {
                    if (addons.size() < kMaxAddons && validProductID(productID)) {
                        addons.insert(toUpperASCII(productID));
                    }
                    continue;
                }
                if (kind != "Game" || productID.empty()) continue;
                Acquisition acq = Acquisition::other;
                if (!stringField(item, "orderId").empty()) {
                    acq = Acquisition::purchased;
                } else if (!stringField(item, "recurrenceId").empty()) {
                    acq = Acquisition::gamePass;
                }
                auto [it, inserted] = games.emplace(productID, acq);
                if (!inserted && static_cast<int>(acq) > static_cast<int>(it->second)) {
                    it->second = acq;
                }
            }
        }
        continuation = stringField(doc, "continuationToken");
        if (continuation.empty()) break;
    }
    return {std::move(games), std::move(addons)};
}

std::vector<std::string> fetchSubscriptions(const StoreTickets& tickets, const std::string& market,
                                            const std::string& language, const Transport& transport,
                                            const Cancelled& cancelled) {
    try {
        JSON ids = JSON::array();
        for (const auto id : kSubscriptionIDs) ids.push_back(id);
        HTTPRequest request{
            "POST", appendQuery(kSubscriptionsURL, {{"market", market}, {"language", language}}),
            {{"x-ms-api-version", "1.1"},
             {"authorization", tickets.user},
             {"ms-cv", makeCorrelationVector()},
             {"Content-Type", "application/json"},
             {"Accept", "application/json"}},
            JSON{{"productIds", ids}}.dump(), cancelled,
        };
        auto response = transport(request);
        wipe(request.headers[1].second);
        if (response.status != 200) return {};
        const auto doc = JSON::parse(response.body, nullptr, false);
        const auto ent = doc.is_object() ? doc.find("entitlements") : doc.end();
        if (!doc.is_object() || ent == doc.end() || !ent->is_object()) return {};
        std::vector<std::string> active;
        for (const auto& [id, value] : ent->items()) {
            if (stringField(value, "status") == "Active") {
                active.push_back(id);
            }
        }
        std::sort(active.begin(), active.end());
        return active;
    } catch (const Error& err) {
        if (err.code == "cancelled") throw;
        return {};
    } catch (...) {
        return {};
    }
}

std::vector<std::string> extractSiglIDs(const JSON& value) {
    std::vector<std::string> out;
    if (!value.is_array()) return out;
    for (const auto& row : value) {
        auto id = stringField(row, "id");
        if (!id.empty()) out.push_back(std::move(id));
    }
    return out;
}

std::vector<std::string> fetchGamePassCatalog(const std::string& subscription, const std::string& market,
                                              const std::string& language, const Transport& transport,
                                              const Cancelled& cancelled) {
    try {
        HTTPRequest v3{
            "GET", appendQuery(kSiglsV3URL, {
                {"language", language}, {"market", market}, {"id", std::string(kAllPCGamesID)},
                {"platformContext", "pc"}, {"subscriptionContext", subscription},
            }),
            {{"Accept", "application/json"}}, {}, cancelled,
        };
        auto resp = transport(v3);
        if (resp.status == 200) {
            const auto ids = extractSiglIDs(JSON::parse(resp.body, nullptr, false));
            if (!ids.empty()) return ids;
        }
    } catch (const Error& err) {
        if (err.code == "cancelled") throw;
    } catch (...) {}

    try {
        HTTPRequest v2{
            "GET", appendQuery(kSiglsV2URL, {
                {"id", std::string(kAllPCGamesEAID)}, {"language", language}, {"market", market},
            }),
            {{"Accept", "application/json"}}, {}, cancelled,
        };
        auto resp = transport(v2);
        if (resp.status == 200) {
            return extractSiglIDs(JSON::parse(resp.body, nullptr, false));
        }
    } catch (const Error& err) {
        if (err.code == "cancelled") throw;
    } catch (...) {}
    return {};
}

std::vector<std::string> fetchRecentlyAdded(const std::string& subscription, const std::string& market,
                                            const std::string& language, const Transport& transport,
                                            const Cancelled& cancelled) {
    try {
        HTTPRequest request{
            "GET", appendQuery(kSiglsV3URL, {
                {"id", std::string(kRecentlyAddedPCID)}, {"language", language}, {"market", market},
                {"platformContext", "pc"}, {"subscriptionContext", toLowerASCII(subscription)},
            }),
            {{"Accept", "application/json"}}, {}, cancelled,
        };
        auto resp = transport(request);
        if (resp.status != 200) return {};
        return parseRecentGamePassIDs(JSON::parse(resp.body, nullptr, false));
    } catch (const Error& err) {
        if (err.code == "cancelled") throw;
        return {};
    } catch (...) {
        return {};
    }
}

std::pair<std::unordered_map<std::string, JSON>, std::unordered_map<std::string, std::vector<std::string>>>
fetchDetails(const std::vector<std::string>& ids, const std::string& market, const std::string& language,
             const Transport& transport, const Cancelled& cancelled) {
    std::unordered_map<std::string, JSON> games;
    std::unordered_map<std::string, std::vector<std::string>> bundles;
    const std::string languages = language + ",neutral";

    for (std::size_t i = 0; i < ids.size(); i += kBatchSize) {
        const std::size_t end = std::min(ids.size(), i + kBatchSize);
        std::string joined;
        for (std::size_t j = i; j < end; ++j) {
            if (!joined.empty()) joined += ',';
            joined += ids[j];
        }
        HTTPRequest request{
            "GET", appendQuery(kDisplayCatalogURL, {
                {"bigIds", joined}, {"market", market}, {"languages", languages},
            }),
            {{"Accept", "application/json"}}, {}, cancelled,
        };
        auto response = transport(request);
        if (response.status != 200) {
            throw Error("service_unavailable", "Microsoft Store catalog request failed", response.status);
        }
        const auto doc = parseObject(response.body);
        const auto products = doc.find("Products");
        if (products == doc.end() || !products->is_array()) continue;
        for (const auto& product : *products) {
            std::string productID;
            JSON described = describeStoreProduct(product, productID);
            if (!described.is_null() && !productID.empty()) {
                games.emplace(std::move(productID), std::move(described));
            } else {
                const std::string id = stringField(product, "ProductId");
                auto children = extractBundleChildren(product);
                if (!id.empty() && !children.empty()) {
                    bundles.emplace(id, std::move(children));
                }
            }
        }
    }
    return {std::move(games), std::move(bundles)};
}

std::unordered_map<std::string, std::vector<JSON>>
fetchAddons(const std::vector<std::string>& ids, const std::string& market, const std::string& language,
            const Transport& transport, const Cancelled& cancelled) {
    std::unordered_map<std::string, std::vector<JSON>> result;
    if (ids.empty()) return result;
    const std::string languages = language + ",neutral";
    try {
        for (std::size_t i = 0; i < ids.size(); i += kBatchSize) {
            const std::size_t end = std::min(ids.size(), i + kBatchSize);
            std::string joined;
            for (std::size_t j = i; j < end; ++j) {
                if (!joined.empty()) joined += ',';
                joined += ids[j];
            }
            HTTPRequest request{
                "GET", appendQuery(kDisplayCatalogURL, {
                    {"bigIds", joined}, {"market", market}, {"languages", languages},
                }),
                {{"Accept", "application/json"}}, {}, cancelled,
            };
            auto response = transport(request);
            if (response.status != 200) return result;
            const auto doc = JSON::parse(response.body, nullptr, false);
            const auto products = doc.is_object() ? doc.find("Products") : doc.end();
            if (!doc.is_object() || products == doc.end() || !products->is_array()) continue;
            for (const auto& product : *products) {
                std::string parent;
                JSON entry = describeStoreAddon(product, parent);
                if (!entry.is_null() && !parent.empty()) {
                    auto& list = result[parent];
                    if (list.size() < kMaxGameAddons) {
                        list.push_back(std::move(entry));
                    }
                }
            }
        }
    } catch (const Error& err) {
        if (err.code == "cancelled") throw;
    } catch (...) {}
    return result;
}

JSON projectReadyGame(const std::string& id, const JSON& meta, const std::string& acquisition,
                      bool inGamePass, const std::string& bundleRoot, const JSON& addons) {
    JSON fullMeta = meta;
    fullMeta["acquisition"] = acquisition;
    fullMeta["inGamePass"] = inGamePass;
    if (!bundleRoot.empty()) {
        fullMeta["bundle"] = bundleRoot;
    }
    if (addons.is_array() && !addons.empty()) {
        fullMeta["addons"] = addons;
    }
    const JSON images = meta.value("images", JSON::object());
    std::string artwork = stringField(images, "poster");
    if (artwork.empty()) artwork = stringField(images, "box");
    if (artwork.empty()) artwork = stringField(images, "hero");
    if (artwork.empty()) artwork = stringField(images, "logo");

    JSON game{
        {"id", "xbox:" + id},
        {"store", "xbox"},
        {"storeID", id},
        {"title", stringField(meta, "title")},
        {"variants", JSON::array({
            {
                {"id", "windows"},
                {"platform", "windows"},
                {"architecture", "unknown"},
                {"arguments", JSON::array()},
                {"installed", false},
                {"verification", "Architettura da verificare dopo l’installazione"},
            }
        })},
        {"selectedVariant", nullptr},
        {"engine", "automatic"},
        {"saveRules", JSON::array()},
        {"metadata", std::move(fullMeta)},
    };
    if (!artwork.empty()) {
        game["artworkURL"] = artwork;
    }
    return game;
}

}  // namespace

std::vector<std::string> parseRecentGamePassIDs(const JSON& value) {
    if (!value.is_array() || value.empty() || value.size() > 1001) {
        return {};
    }
    if (stringField(value.front(), "siglId") != kRecentlyAddedPCID) {
        return {};
    }
    std::vector<std::string> ids;
    for (std::size_t i = 1; i < value.size(); ++i) {
        auto id = stringField(value[i], "id");
        if (validProductID(id) && std::find(ids.begin(), ids.end(), id) == ids.end()) {
            ids.push_back(std::move(id));
        }
    }
    return ids;
}

std::vector<std::string> extractBundleChildren(const JSON& product) {
    std::vector<std::string> children;
    const auto dsas = product.find("DisplaySkuAvailabilities");
    if (dsas == product.end() || !dsas->is_array()) return children;
    for (const auto& dsa : *dsas) {
        const auto skuIt = dsa.find("Sku");
        if (skuIt == dsa.end() || !skuIt->is_object()) continue;
        const auto propsIt = skuIt->find("Properties");
        if (propsIt == skuIt->end() || !propsIt->is_object()) continue;
        if (!propsIt->contains("IsTrial") || (*propsIt)["IsTrial"] != false) continue;
        if (propsIt->contains("IsPreOrder") && (*propsIt)["IsPreOrder"] == true) continue;
        const std::string skuType = toLowerASCII(stringField(*skuIt, "SkuType"));
        if (skuType == "trial" || skuType == "demo") continue;
        const auto bundled = propsIt->find("BundledSkus");
        if (bundled == propsIt->end() || !bundled->is_array()) continue;
        for (const auto& entry : *bundled) {
            const std::string raw = stringField(entry, "BigId");
            if (!validProductID(raw)) continue;
            const std::string upper = toUpperASCII(raw);
            if (std::find(children.begin(), children.end(), upper) == children.end() &&
                children.size() < kMaxBundleChildren) {
                children.push_back(upper);
            }
        }
    }
    return children;
}

JSON describeStoreAddon(const JSON& product, std::string& parentOut) {
    parentOut.clear();
    const std::string rawID = stringField(product, "ProductId");
    if (!validProductID(rawID)) return nullptr;
    const std::string id = toUpperASCII(rawID);
    if (stringField(product, "ProductType") != "Durable" || !extractBundleChildren(product).empty()) {
        return nullptr;
    }
    std::vector<std::string> parents;
    const auto markets = product.find("MarketProperties");
    if (markets != product.end() && markets->is_array()) {
        for (const auto& market : *markets) {
            const auto related = market.find("RelatedProducts");
            if (related == market.end() || !related->is_array()) continue;
            for (const auto& rel : *related) {
                if (stringField(rel, "RelationshipType") != "addOnParent") continue;
                const std::string p = stringField(rel, "RelatedProductId");
                if (!validProductID(p)) continue;
                const std::string upper = toUpperASCII(p);
                if (std::find(parents.begin(), parents.end(), upper) == parents.end()) {
                    parents.push_back(upper);
                }
            }
        }
    }
    if (parents.size() != 1 || parents.front() == id) return nullptr;

    const auto locals = product.find("LocalizedProperties");
    if (locals == product.end() || !locals->is_array() || locals->empty()) return nullptr;
    const JSON& local = locals->front();
    const std::string title = trimString(stringField(local, "ProductTitle"));
    if (title.empty() || title.size() > 256) return nullptr;

    bool hasContent = false;
    const auto dsas = product.find("DisplaySkuAvailabilities");
    if (dsas != product.end() && dsas->is_array()) {
        for (const auto& dsa : *dsas) {
            const auto sku = dsa.find("Sku");
            if (sku == dsa.end() || !sku->is_object()) continue;
            const auto props = sku->find("Properties");
            if (props == sku->end() || !props->is_object()) continue;
            if (props->contains("IsTrial") && (*props)["IsTrial"] == true) continue;
            const auto pkgs = props->find("Packages");
            if (pkgs == props->end() || !pkgs->is_array()) continue;
            for (const auto& pkg : *pkgs) {
                if (stringField(pkg, "PackageFormat") != "MSIXVC") continue;
                bool isX64 = false;
                if (pkg.contains("Architectures") && pkg["Architectures"].is_array()) {
                    for (const auto& arch : pkg["Architectures"]) {
                        if (arch.is_string() && arch.get<std::string>() == "x64") {
                            isX64 = true;
                            break;
                        }
                    }
                }
                if (!isX64) continue;
                if (pkg.contains("PlatformDependencies") && pkg["PlatformDependencies"].is_array()) {
                    for (const auto& dep : pkg["PlatformDependencies"]) {
                        if (stringField(dep, "PlatformName") == "Windows.Desktop") {
                            hasContent = true;
                            break;
                        }
                    }
                }
                if (hasContent) break;
            }
            if (hasContent) break;
        }
    }

    std::string image = pickImage(local.value("Images", JSON::array()), {"BoxArt", "Poster", "Tile", "SuperHeroArt"});
    if (image.rfind("https://", 0) != 0 || image.size() >= 2048) {
        image.clear();
    }
    parentOut = parents.front();
    return {
        {"productId", id},
        {"title", title},
        {"content", hasContent},
        {"image", nullableString(image)},
    };
}

JSON describeStoreProduct(const JSON& product, std::string& idOut) {
    idOut.clear();
    if (!product.is_object() || notAGame(product)) return nullptr;
    const std::string id = stringField(product, "ProductId");
    if (id.empty()) return nullptr;
    const auto pkg = findPCPackage(product);
    if (!pkg) return nullptr;

    const auto locals = product.find("LocalizedProperties");
    const JSON local = (locals != product.end() && locals->is_array() && !locals->empty())
        ? locals->front() : JSON::object();
    const JSON images = local.value("Images", JSON::array());

    std::string titleID;
    const auto altIDs = product.find("AlternateIds");
    if (altIDs != product.end() && altIDs->is_array()) {
        for (const auto& alt : *altIDs) {
            if (stringField(alt, "IdType") == "XboxTitleId") {
                titleID = stringField(alt, "Value");
                break;
            }
        }
    }
    std::string releaseDate;
    const auto markets = product.find("MarketProperties");
    if (markets != product.end() && markets->is_array() && !markets->empty()) {
        releaseDate = stringField(markets->front(), "OriginalReleaseDate");
    }
    std::string ownInstall = "not_gdk";
    if (pkg->format == "MSIXVC") ownInstall = "supported";
    else if (pkg->format == "MSIXVC2") ownInstall = "unsupported";

    const JSON props = product.value("Properties", JSON::object());
    idOut = id;
    return {
        {"productId", id},
        {"title", stringField(local, "ProductTitle")},
        {"publisher", nullableString(stringField(local, "PublisherName"))},
        {"developer", nullableString(stringField(local, "DeveloperName"))},
        {"description", nullableString(stringField(local, "ShortDescription"))},
        {"releaseDate", nullableString(releaseDate)},
        {"pfn", nullableString(stringField(props, "PackageFamilyName"))},
        {"xboxTitleId", nullableString(titleID)},
        {"contentId", nullableString(pkg->contentID)},
        {"packageFormat", pkg->format},
        {"downloadSize", pkg->downloadSize},
        {"ownInstall", ownInstall},
        {"images", {
            {"poster", nullableString(pickImage(images, {"Poster"}))},
            {"box", nullableString(pickImage(images, {"BoxArt", "Tile"}))},
            {"hero", nullableString(pickImage(images, {"SuperHeroArt", "TitledHeroArt"}))},
            {"logo", nullableString(pickImage(images, {"Logo"}))},
        }},
    };
}

std::string parseXboxXUID(const JSON& profile) {
    if (!profile.is_object()) return {};
    const auto users = profile.find("profileUsers");
    if (users == profile.end() || !users->is_array() || users->size() != 1) return {};
    const std::string id = stringField(users->front(), "id");
    return isDecimalXUID(id) ? id : std::string{};
}

JSON syncXboxLibrary(const StoreTickets& tickets, std::string_view rawMarket, std::string_view rawLanguage,
                     const Transport& transport, const Clock& clock, const Cancelled& cancelled) {
    const std::string market = sanitizeMarket(rawMarket);
    const std::string language = sanitizeLanguage(rawLanguage);

    auto [owned, ownedAddons] = fetchOwned(tickets, market, transport, cancelled);
    const auto subscriptions = fetchSubscriptions(tickets, market, language, transport, cancelled);
    std::string pass;
    for (const auto candidate : {kPCGamePassID, kUltimateID}) {
        if (std::find(subscriptions.begin(), subscriptions.end(), candidate) != subscriptions.end()) {
            pass = std::string(candidate);
            break;
        }
    }
    const auto catalog = pass.empty() ? std::vector<std::string>{}
                                      : fetchGamePassCatalog(pass, market, language, transport, cancelled);
    std::set<std::string> catalogSet(catalog.begin(), catalog.end());

    std::map<std::string, Acquisition> acquisitions = std::move(owned);
    for (const auto& id : catalog) {
        acquisitions.emplace(id, Acquisition::gamePass);
    }

    std::vector<std::string> allIDs;
    allIDs.reserve(acquisitions.size());
    for (const auto& [id, _] : acquisitions) allIDs.push_back(id);

    auto [details, bundles] = fetchDetails(allIDs, market, language, transport, cancelled);

    std::map<std::string, std::pair<Acquisition, std::string>> bundled;
    for (const auto& [root, children] : bundles) {
        const auto rootIt = acquisitions.find(root);
        if (rootIt == acquisitions.end() || rootIt->second == Acquisition::gamePass) continue;
        const Acquisition acq = rootIt->second;
        for (const auto& child : children) {
            const auto known = acquisitions.find(child);
            const bool better = (known == acquisitions.end()) || (static_cast<int>(known->second) < static_cast<int>(acq));
            const auto prev = bundled.find(child);
            if (better && (prev == bundled.end() || static_cast<int>(prev->second.first) < static_cast<int>(acq))) {
                bundled[child] = {acq, root};
            }
        }
    }

    std::vector<std::string> missing;
    for (const auto& [child, _] : bundled) {
        if (details.find(child) == details.end()) missing.push_back(child);
    }
    if (!missing.empty()) {
        auto [more, _] = fetchDetails(missing, market, language, transport, cancelled);
        for (auto& [id, meta] : more) details.emplace(id, std::move(meta));
    }
    for (const auto& [child, _] : bundled) {
        if (details.find(child) == details.end() && ownedAddons.size() < kMaxAddons) {
            ownedAddons.insert(child);
        }
    }

    std::unordered_map<std::string, std::string> bundleOf;
    for (const auto& [child, info] : bundled) {
        acquisitions[child] = info.first;
        bundleOf[child] = info.second;
    }

    std::vector<std::string> addonIDs(ownedAddons.begin(), ownedAddons.end());
    auto addonsByGame = fetchAddons(addonIDs, market, language, transport, cancelled);
    const auto recentRaw = pass.empty() ? std::vector<std::string>{}
                                        : fetchRecentlyAdded(pass, market, language, transport, cancelled);

    JSON games = JSON::array();
    std::set<std::string> includedIDs;
    for (const auto& [id, acq] : acquisitions) {
        auto metaIt = details.find(id);
        if (metaIt == details.end()) continue;
        std::string bundleRoot;
        if (auto bIt = bundleOf.find(id); bIt != bundleOf.end()) bundleRoot = bIt->second;
        JSON addonList = JSON::array();
        if (auto aIt = addonsByGame.find(id); aIt != addonsByGame.end()) {
            std::sort(aIt->second.begin(), aIt->second.end(), [](const JSON& a, const JSON& b) {
                return stringField(a, "title") < stringField(b, "title");
            });
            for (auto& item : aIt->second) addonList.push_back(std::move(item));
        }
        games.push_back(projectReadyGame(
            id, metaIt->second, acquisitionName(acq), catalogSet.count(id) > 0, bundleRoot, addonList));
        includedIDs.insert(id);
    }

    JSON recent = JSON::array();
    for (const auto& id : recentRaw) {
        if (recent.size() >= kRecentLimit) break;
        if (includedIDs.count(id) > 0) recent.push_back(id);
    }

    return {
        {"version", 1},
        {"syncedAt", clock()},
        {"market", market},
        {"subscriptions", subscriptions},
        {"gamePass", nullableString(pass)},
        {"gamePassRecent", std::move(recent)},
        {"games", std::move(games)},
    };
}

}  // namespace ready::xbox
