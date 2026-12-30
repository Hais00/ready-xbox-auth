// SPDX-License-Identifier: GPL-3.0-only
// C++ port of Xodus crates/xodus/src/api/xbox/auth.rs and of the user and XSTS models in
// crates/xodus/src/models/xbox.rs, commit 75c6fe755b245cfdb31086697c0d188e855c969a.
// Copyright (C) the Xodus contributors. Modified in 2026 for Ready: the RPS ticket is the access token
// issued to the launcher's own client ID, and a refusal is reported instead of ending the process.
#include <ready/xbox/XboxLive.hpp>

namespace ready::xbox {
namespace {
constexpr std::string_view userURL = "https://user.auth.xboxlive.com/user/authenticate";
constexpr std::string_view serviceURL = "https://xsts.auth.xboxlive.com/xsts/authorize";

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
}

XboxAccess requestXboxAccess(const std::string& accessToken, const Transport& transport, const Cancelled& cancelled) {
    try {
        auto user = post(userURL, {
            {"RelyingParty", "http://auth.xboxlive.com"},
            {"TokenType", "JWT"},
            {"Properties", {
                {"AuthMethod", "RPS"},
                {"SiteName", "user.auth.xboxlive.com"},
                {"RpsTicket", "d=" + accessToken},
            }},
        }, transport, cancelled);
        if (user.status != 200) {
            return {false, refusal(user), {}};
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
            return {false, refusal(service), {}};
        }
        const auto document = parseObject(service.body);
        wipe(service.body);
        const auto claim = userClaim(document);
        auto gamertag = stringField(claim, "gtg");
        if (stringField(document, "Token").empty() || gamertag.empty() || gamertag.size() > 64 ||
            stringField(claim, "uhs") != stringField(userClaim(userDocument), "uhs")) {
            return {false, "service_unavailable", {}};
        }
        return {true, {}, std::move(gamertag)};
    } catch (const Error& error) {
        if (error.code == "cancelled") {
            throw;
        }
        return {false, "service_unavailable", {}};
    } catch (const JSON::exception&) {
        return {false, "service_unavailable", {}};
    }
}
}
