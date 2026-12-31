// SPDX-License-Identifier: GPL-3.0-only
#include <ready/xbox/MinecraftAuth.hpp>

#include <algorithm>
#include <cstdio>

namespace ready::xbox {
namespace {

constexpr std::string_view kXboxUserURL = "https://user.auth.xboxlive.com/user/authenticate";
constexpr std::string_view kXSTSURL = "https://xsts.auth.xboxlive.com/xsts/authorize";
constexpr std::string_view kMCLauncherLoginURL = "https://api.minecraftservices.com/launcher/login";
constexpr std::string_view kMCLoginURL = "https://api.minecraftservices.com/authentication/login_with_xbox";
constexpr std::string_view kMCLicenseURL = "https://api.minecraftservices.com/entitlements/license";
constexpr std::string_view kMCEntitlementsURL = "https://api.minecraftservices.com/entitlements/mcstore";
constexpr std::string_view kMCProfileURL = "https://api.minecraftservices.com/minecraft/profile";

JSON userClaim(const JSON& doc) {
    const auto users = doc.value("DisplayClaims", JSON::object()).value("xui", JSON::array());
    return users.is_array() && !users.empty() ? users.front() : JSON::object();
}

std::string refusalReason(const HTTPResponse& response, const char* fallback) {
    if (response.status == 429 || response.status >= 500) {
        return "service_unavailable";
    }
    const auto doc = JSON::parse(response.body, nullptr, false);
    const auto xerr = doc.is_object() ? doc.find("XErr") : doc.end();
    if (doc.is_object() && xerr != doc.end() && (xerr->is_number_unsigned() || xerr->is_number_integer())) {
        const std::uint64_t code = xerr->is_number_unsigned()
            ? xerr->get<std::uint64_t>()
            : (xerr->get<std::int64_t>() > 0 ? static_cast<std::uint64_t>(xerr->get<std::int64_t>()) : 0);
        switch (code) {
        case 2148916227: return "xbox_banned";
        case 2148916229: return "xbox_restricted";
        case 2148916233: return "no_xbox_account";
        case 2148916234: return "xbox_tos_required";
        case 2148916235: return "region_unavailable";
        case 2148916236:
        case 2148916237: return "adult_verification_required";
        case 2148916238: return "child_account";
        default: break;
        }
    }
    if (response.status == 403 && doc.is_object()) {
        const auto text = stringField(doc, "errorMessage");
        if (text.find("Invalid app registration") != std::string::npos ||
            text.find("aka.ms/AppRegInfo") != std::string::npos) {
            return "minecraft_app_registration";
        }
    }
    return fallback;
}

// Report only the local phase, HTTP status, numeric Xbox error and a fixed
// reason code. Never publish response text, user claims or request data.
std::string refused(HTTPResponse& response, const char* phase, const char* fallback) {
    const auto code = refusalReason(response, fallback);
    std::uint64_t number = 0;
    if (const auto doc = JSON::parse(response.body, nullptr, false); doc.is_object()) {
        auto error = doc.find("XErr");
        if (error != doc.end()) {
            if (error->is_number_unsigned()) {
                number = error->get<std::uint64_t>();
            } else if (error->is_number_integer() && error->get<std::int64_t>() > 0) {
                number = static_cast<std::uint64_t>(error->get<std::int64_t>());
            }
        }
    }
    std::fprintf(stderr, "READY_MINECRAFT_AUTH phase=%s http=%d xbox_error=%llu code=%s\n",
                 phase, response.status, static_cast<unsigned long long>(number), code.c_str());
    wipe(response.body);
    return code;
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
            session.reason = refused(userResp, "xbox_user", "minecraft_xbox_refused");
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
            session.reason = refused(xstsResp, "xsts", "minecraft_xsts_refused");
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

        // Match PrismLauncher, MultiMC, ATLauncher, and Modrinth by calling /launcher/login first,
        // falling back once to /authentication/login_with_xbox on 404/405 or app-registration 403.
        std::string identityToken = "XBL3.0 x=" + xstsUHS + ";" + xstsToken;
        wipe(xstsToken);
        auto mcResp = postJSON(kMCLauncherLoginURL, {
            {"xtoken", identityToken},
            {"platform", "PC_LAUNCHER"},
        }, {}, transport, cancelled);
        if (mcResp.status != 200) {
            const int primaryStatus = mcResp.status;
            const std::string primaryReason = refused(mcResp, "launcher_login", "minecraft_login_refused");
            const bool tryLegacy = primaryStatus == 404 || primaryStatus == 405 ||
                                   primaryReason == "minecraft_app_registration";
            if (!tryLegacy) {
                wipe(identityToken);
                session.reason = primaryReason;
                return session;
            }
            mcResp = postJSON(kMCLoginURL, {
                {"identityToken", identityToken},
            }, {}, transport, cancelled);
            wipe(identityToken);
            if (mcResp.status != 200) {
                session.reason = refused(mcResp, "login_with_xbox", "minecraft_login_refused");
                return session;
            }
        } else {
            wipe(identityToken);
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

        const auto checkEntitlements = [&](std::string_view url) {
            auto entResp = getBearer(url, session.accessToken, transport, cancelled);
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
            const int status = entResp.status;
            wipe(entResp.body);
            return status;
        };
        const int licenseStatus = checkEntitlements(
            std::string(kMCLicenseURL) + "?requestId=" + randomUUID());
        if (!session.ownsJava || licenseStatus != 200) {
            checkEntitlements(kMCEntitlementsURL);
        }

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
        } else {
            session.reason = refused(profResp, "profile", "minecraft_profile_refused");
            session.available = false;
            session.clearSecret();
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
