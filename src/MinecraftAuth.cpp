// SPDX-License-Identifier: GPL-3.0-only
#include <ready/xbox/MinecraftAuth.hpp>

#include <algorithm>

namespace ready::xbox {
namespace {

constexpr std::string_view kXboxUserURL = "https://user.auth.xboxlive.com/user/authenticate";
constexpr std::string_view kXSTSURL = "https://xsts.auth.xboxlive.com/xsts/authorize";
constexpr std::string_view kMCLoginURL = "https://api.minecraftservices.com/authentication/login_with_xbox";
constexpr std::string_view kMCEntitlementsURL = "https://api.minecraftservices.com/entitlements/mcstore";
constexpr std::string_view kMCProfileURL = "https://api.minecraftservices.com/minecraft/profile";

JSON userClaim(const JSON& doc) {
    const auto users = doc.value("DisplayClaims", JSON::object()).value("xui", JSON::array());
    return users.is_array() && !users.empty() ? users.front() : JSON::object();
}

std::string refusalReason(const HTTPResponse& response) {
    if (response.status == 429 || response.status >= 500) {
        return "service_unavailable";
    }
    const auto doc = JSON::parse(response.body, nullptr, false);
    const auto xerr = doc.is_object() ? doc.find("XErr") : doc.end();
    if (doc.is_object() && xerr != doc.end() && xerr->is_number_integer()) {
        switch (xerr->get<std::int64_t>()) {
        case 2148916233: return "no_xbox_account";
        case 2148916235: return "region_unavailable";
        case 2148916236:
        case 2148916237: return "adult_verification_required";
        case 2148916238: return "child_account";
        default: break;
        }
    }
    return "minecraft_auth_refused";
}

HTTPResponse postJSON(std::string_view url, const JSON& body, const Fields& extraHeaders,
                      const Transport& transport, const Cancelled& cancelled) {
    Fields headers{{"Content-Type", "application/json"}, {"Accept", "application/json"}};
    headers.insert(headers.end(), extraHeaders.begin(), extraHeaders.end());
    HTTPRequest req{"POST", std::string(url), std::move(headers), body.dump(), cancelled};
    auto resp = transport(req);
    wipe(req.body);
    return resp;
}

HTTPResponse getBearer(std::string_view url, const std::string& accessToken,
                       const Transport& transport, const Cancelled& cancelled) {
    HTTPRequest req{"GET", std::string(url),
                    {{"Authorization", "Bearer " + accessToken}, {"Accept", "application/json"}},
                    {}, cancelled};
    auto resp = transport(req);
    wipe(req.headers.front().second);
    return resp;
}

}  // namespace

JSON MinecraftSession::statusJSON(std::int64_t now) const {
    return {
        {"available", available},
        {"ownsJava", ownsJava},
        {"hasProfile", hasProfile},
        {"uuid", uuid},
        {"username", username},
        {"reason", reason},
        {"expiresIn", std::max<std::int64_t>(0, expiresAt - now)},
    };
}

JSON MinecraftSession::launchCredentialsJSON(std::int64_t now) const {
    return {
        {"accessToken", accessToken},
        {"uuid", uuid},
        {"username", username},
        {"xuid", xuid},
        {"expiresIn", std::max<std::int64_t>(0, expiresAt - now)},
    };
}

void MinecraftSession::clearSecret() {
    wipe(accessToken);
}

MinecraftSession authenticateMinecraftFromTicket(const std::string& rpsTicket,
                                                 const std::string& xuidHint,
                                                 const Transport& transport,
                                                 const Clock& clock,
                                                 const Cancelled& cancelled) {
    MinecraftSession session;
    session.xuid = xuidHint;
    try {
        auto userResp = postJSON(kXboxUserURL, {
            {"RelyingParty", "http://auth.xboxlive.com"},
            {"TokenType", "JWT"},
            {"Properties", {
                {"AuthMethod", "RPS"},
                {"SiteName", "user.auth.xboxlive.com"},
                {"RpsTicket", rpsTicket},
            }},
        }, {{"x-xbl-contract-version", "1"}}, transport, cancelled);
        if (userResp.status != 200) {
            session.reason = refusalReason(userResp);
            return session;
        }
        const auto userDoc = parseObject(userResp.body);
        wipe(userResp.body);
        std::string userToken = stringField(userDoc, "Token");
        const std::string userUHS = stringField(userClaim(userDoc), "uhs");
        if (userToken.empty() || userUHS.empty()) {
            wipe(userToken);
            session.reason = "service_unavailable";
            return session;
        }

        auto xstsResp = postJSON(kXSTSURL, {
            {"RelyingParty", "rp://api.minecraftservices.com/"},
            {"TokenType", "JWT"},
            {"Properties", {
                {"UserTokens", JSON::array({userToken})},
                {"SandboxId", "RETAIL"},
            }},
        }, {{"x-xbl-contract-version", "1"}}, transport, cancelled);
        wipe(userToken);
        if (xstsResp.status != 200) {
            session.reason = refusalReason(xstsResp);
            return session;
        }
        const auto xstsDoc = parseObject(xstsResp.body);
        wipe(xstsResp.body);
        std::string xstsToken = stringField(xstsDoc, "Token");
        const auto claim = userClaim(xstsDoc);
        const std::string xstsUHS = stringField(claim, "uhs");
        if (session.xuid.empty()) {
            session.xuid = stringField(claim, "xid");
        }
        if (xstsToken.empty() || xstsUHS.empty() || xstsUHS != userUHS) {
            wipe(xstsToken);
            session.reason = "service_unavailable";
            return session;
        }

        auto mcResp = postJSON(kMCLoginURL, {
            {"identityToken", "XBL3.0 x=" + xstsUHS + ";" + xstsToken},
        }, {}, transport, cancelled);
        wipe(xstsToken);
        if (mcResp.status != 200) {
            session.reason = (mcResp.status == 429 || mcResp.status >= 500)
                ? "service_unavailable" : "minecraft_auth_refused";
            return session;
        }
        const auto mcDoc = parseObject(mcResp.body);
        wipe(mcResp.body);
        session.accessToken = stringField(mcDoc, "access_token");
        std::int64_t expiresIn = 86400;
        if (mcDoc.contains("expires_in") && mcDoc["expires_in"].is_number_integer()) {
            expiresIn = std::max<std::int64_t>(0, mcDoc["expires_in"].get<std::int64_t>());
        }
        if (session.accessToken.empty()) {
            session.reason = "service_unavailable";
            return session;
        }
        session.expiresAt = clock() + expiresIn;
        session.available = true;

        auto entResp = getBearer(kMCEntitlementsURL, session.accessToken, transport, cancelled);
        if (entResp.status == 200) {
            const auto entDoc = JSON::parse(entResp.body, nullptr, false);
            const auto items = entDoc.is_object() ? entDoc.find("items") : entDoc.end();
            if (entDoc.is_object() && items != entDoc.end() && items->is_array()) {
                for (const auto& item : *items) {
                    const std::string name = stringField(item, "name");
                    if (name == "product_minecraft" || name == "game_minecraft") {
                        session.ownsJava = true;
                        break;
                    }
                }
            }
        }
        wipe(entResp.body);

        auto profResp = getBearer(kMCProfileURL, session.accessToken, transport, cancelled);
        if (profResp.status == 200) {
            const auto profDoc = JSON::parse(profResp.body, nullptr, false);
            if (profDoc.is_object()) {
                session.uuid = stringField(profDoc, "id");
                session.username = stringField(profDoc, "name");
                session.hasProfile = !session.uuid.empty() && !session.username.empty();
                if (session.hasProfile) {
                    session.ownsJava = true;
                }
            }
        } else if (profResp.status == 404) {
            session.hasProfile = false;
            session.reason = session.ownsJava ? "minecraft_no_profile" : "minecraft_not_owned";
        } else if (profResp.status == 401 || profResp.status == 403) {
            session.reason = "minecraft_auth_refused";
        }
        wipe(profResp.body);
        if (session.reason.empty() && !session.ownsJava) {
            session.reason = "minecraft_not_owned";
        }
        return session;
    } catch (const Error& err) {
        if (err.code == "cancelled") {
            session.clearSecret();
            throw;
        }
        session.clearSecret();
        session.available = false;
        session.reason = "service_unavailable";
        return session;
    } catch (...) {
        session.clearSecret();
        session.available = false;
        session.reason = "service_unavailable";
        return session;
    }
}

}  // namespace ready::xbox
