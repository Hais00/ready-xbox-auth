// SPDX-License-Identifier: GPL-3.0-only
// C++ port of Xodus crates/xodus/src/api/xbox/auth.rs and of the user and XSTS models in
// crates/xodus/src/models/xbox.rs, commit 75c6fe755b245cfdb31086697c0d188e855c969a.
// Copyright (C) the Xodus contributors. Modified in 2026 for Ready: the RPS ticket is the access token
// issued to the launcher's own client ID, and a refusal is reported instead of ending the process.
#include <ready/xbox/XboxLive.hpp>
#include <ready/xbox/StoreLibrary.hpp>

namespace ready::xbox {
namespace {
constexpr std::string_view userURL = "https://user.auth.xboxlive.com/user/authenticate";
constexpr std::string_view serviceURL = "https://xsts.auth.xboxlive.com/xsts/authorize";
constexpr std::string_view profileURL =
    "https://profile.xboxlive.com/users/me/profile/settings?settings=Gamertag";

HTTPResponse post(std::string_view url, const JSON& body, const Transport& transport, const Cancelled& cancelled) {
    HTTPRequest request{"POST", std::string(url),
                        {{"Content-Type", "application/json"}, {"x-xbl-contract-version", "1"}},
                        body.dump(), cancelled};
    auto response = transport(request);
    wipe(request.body);
    return response;
}

/// First "xui" claim of a user or XSTS token.
JSON userClaim(const JSON& document) {
    const auto users = document.value("DisplayClaims", JSON::object()).value("xui", JSON::array());
    return users.is_array() && !users.empty() ? users.front() : JSON();
}

std::string refusal(const HTTPResponse& response) {
    if (response.status == 429 || response.status >= 500) {
        return "service_unavailable";
    }
    const auto document = JSON::parse(response.body, nullptr, false);
    const auto code = document.is_object() ? document.find("XErr") : document.end();
    if (document.is_object() && code != document.end() && code->is_number_integer()) {
        switch (code->get<std::int64_t>()) {
        case 2148916233: return "no_xbox_account";
        case 2148916235: return "region_unavailable";
        case 2148916236:
        case 2148916237: return "adult_verification_required";
        case 2148916238: return "child_account";
        default: break;
        }
    }
    return "not_authorized";
}

std::string extractGamertagFromProfile(const JSON& profile) {
    const auto users = profile.find("profileUsers");
    if (users == profile.end() || !users->is_array() || users->size() != 1) {
        return {};
    }
    const auto settings = users->front().find("settings");
    if (settings == users->front().end() || !settings->is_array()) {
        return {};
    }
    for (const auto& setting : *settings) {
        if (stringField(setting, "id") == "Gamertag") {
            auto value = stringField(setting, "value");
            if (!value.empty() && value.size() <= 64) {
                return value;
            }
        }
    }
    return {};
}
}

XboxAccess requestXboxAccessFromTicket(const std::string& rpsTicket, const Transport& transport,
                                       const Cancelled& cancelled) {
    try {
        auto user = post(userURL, {
            {"RelyingParty", "http://auth.xboxlive.com"},
            {"TokenType", "JWT"},
            {"Properties", {
                {"AuthMethod", "RPS"},
                {"SiteName", "user.auth.xboxlive.com"},
                {"RpsTicket", rpsTicket},
            }},
        }, transport, cancelled);
        if (user.status != 200) {
            return {false, refusal(user), {}, {}};
        }
        const auto userDocument = parseObject(user.body);
        wipe(user.body);
        auto service = post(serviceURL, {
            {"RelyingParty", "http://xboxlive.com"},
            {"TokenType", "JWT"},
            {"Properties", {
                {"UserTokens", JSON::array({stringField(userDocument, "Token")})},
                {"SandboxId", "RETAIL"},
            }},
        }, transport, cancelled);
        if (service.status != 200) {
            return {false, refusal(service), {}, {}};
        }
        const auto document = parseObject(service.body);
        wipe(service.body);
        const auto claim = userClaim(document);
        auto gamertag = stringField(claim, "gtg");
        const auto uhs = stringField(claim, "uhs");
        auto token = stringField(document, "Token");
        auto xuid = stringField(claim, "xid");
        if (token.empty() || uhs.empty() || uhs != stringField(userClaim(userDocument), "uhs")) {
            wipe(token);
            return {false, "service_unavailable", {}, {}};
        }
        // Best-effort profile lookup for canonical XUID (Launchme xboxlive.rs) and gamertag fallback.
        if (xuid.empty() || gamertag.empty()) {
            HTTPRequest profileRequest{"GET", std::string(profileURL),
                                       {{"Authorization", "XBL3.0 x=" + uhs + ";" + token},
                                        {"x-xbl-contract-version", "2"},
                                        {"Accept-Language", "en-US"}},
                                       {}, cancelled};
            auto profileResp = transport(profileRequest);
            wipe(profileRequest.headers.front().second);
            if (profileResp.status == 200) {
                const auto profile = JSON::parse(profileResp.body, nullptr, false);
                if (xuid.empty()) {
                    xuid = parseXboxXUID(profile);
                }
                if (gamertag.empty()) {
                    gamertag = extractGamertagFromProfile(profile);
                }
            }
            wipe(profileResp.body);
        }
        wipe(token);
        if (gamertag.empty() || gamertag.size() > 64) {
            return {false, "service_unavailable", {}, {}};
        }
        return {true, {}, std::move(gamertag), std::move(xuid)};
    } catch (const Error& error) {
        if (error.code == "cancelled") {
            throw;
        }
        return {false, "service_unavailable", {}, {}};
    } catch (const JSON::exception&) {
        return {false, "service_unavailable", {}, {}};
    }
}

XboxAccess requestXboxAccess(const std::string& accessToken, const Transport& transport, const Cancelled& cancelled) {
    return requestXboxAccessFromTicket("d=" + accessToken, transport, cancelled);
}
}
