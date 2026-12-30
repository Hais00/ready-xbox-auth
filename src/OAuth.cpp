// SPDX-License-Identifier: GPL-3.0-only
// Microsoft identity platform, authorization code flow with PKCE for public clients:
// https://learn.microsoft.com/entra/identity-platform/v2-oauth2-auth-code-flow
#include <ready/xbox/OAuth.hpp>

#include <algorithm>
#include <cctype>
#include <optional>

namespace ready::xbox {
namespace {
// Personal Microsoft accounts are the ones with an Xbox profile.
constexpr std::string_view authority = "https://login.microsoftonline.com/consumers/oauth2/v2.0/";

[[noreturn]] void rejectConfiguration() {
    throw Error("oauth_configuration_invalid", "The Microsoft client configuration is not valid");
}

[[noreturn]] void rejectCallback() {
    throw Error("invalid_callback", "The sign-in page returned an unexpected address");
}

int hexadecimal(char digit) {
    if (digit >= '0' && digit <= '9') return digit - '0';
    if (digit >= 'a' && digit <= 'f') return digit - 'a' + 10;
    if (digit >= 'A' && digit <= 'F') return digit - 'A' + 10;
    return -1;
}

std::optional<std::string> decodeFormValue(std::string_view text) {
    std::string value;
    for (std::size_t index = 0; index < text.size(); ++index) {
        if (text[index] == '+') {
            value += ' ';
        } else if (text[index] != '%') {
            value += text[index];
        } else {
            const bool complete = text.size() - index > 2;
            const int high = complete ? hexadecimal(text[index + 1]) : -1;
            const int low = complete ? hexadecimal(text[index + 2]) : -1;
            if (high < 0 || low < 0) {
                return std::nullopt;
            }
            value += static_cast<char>(high << 4 | low);
            index += 2;
        }
    }
    return value;
}

/// The one value of a parameter. Repeating it makes the answer ambiguous.
std::string parameter(std::string_view query, std::string_view name) {
    std::string value;
    bool found = false;
    while (!query.empty()) {
        const auto item = query.substr(0, query.find('&'));
        query.remove_prefix(std::min(query.size(), item.size() + 1));
        const auto separator = item.find('=');
        if (item.substr(0, separator) != name) {
            continue;
        }
        const auto decoded = decodeFormValue(separator == item.npos ? std::string_view{} : item.substr(separator + 1));
        if (found || !decoded) {
            rejectCallback();
        }
        found = true;
        value = *decoded;
    }
    return value;
}

bool isClientFault(std::string_view error) {
    return error == "invalid_client" || error == "unauthorized_client" || error == "invalid_scope" ||
        error == "invalid_request" || error == "unsupported_grant_type" || error == "unsupported_response_type" ||
        error == "invalid_resource";
}

bool isTemporary(std::string_view error) {
    return error == "temporarily_unavailable" || error == "server_error";
}

[[noreturn]] void throwConfiguration(int status = 0) {
    throw Error("oauth_configuration_invalid", "Microsoft did not accept this client configuration", status);
}

TokenSet requestTokens(Fields values, bool renewal, const Transport& transport, const Clock& clock,
                       const Cancelled& cancelled) {
    HTTPRequest request{"POST", std::string(authority) + "token",
                        {{"Content-Type", "application/x-www-form-urlencoded"}}, formEncode(values), cancelled};
    for (auto& [key, value] : values) {
        wipe(value);
    }
    const auto asked = clock();
    HTTPResponse response;
    try {
        response = transport(request);
    } catch (...) {
        wipe(request.body);
        throw;
    }
    wipe(request.body);
    if (response.status == 429) {
        throw Error("rate_limited", "Microsoft asks to wait before another request", response.status);
    }
    if (response.status >= 500 || response.status < 200) {
        throw Error("service_unavailable", "Microsoft sign-in is not available", response.status);
    }
    auto document = parseObject(response.body);
    wipe(response.body);
    if (response.status != 200) {
        const auto error = stringField(document, "error");
        if (isTemporary(error)) {
            throw Error("service_unavailable", "Microsoft sign-in is not available", response.status);
        }
        if (isClientFault(error)) {
            throwConfiguration(response.status);
        }
        if (!renewal) {
            throw Error("authorization_rejected", "Microsoft rejected the sign-in", response.status);
        }
        // invalid_grant and the *_required codes all ask for a new interactive sign-in.
        if (error == "invalid_grant" || error.ends_with("_required")) {
            throw Error("session_expired", "The Microsoft session has ended", response.status);
        }
        throw Error("service_unavailable", "Microsoft did not renew the session", response.status);
    }

    TokenSet tokens{stringField(document, "access_token"), stringField(document, "refresh_token"),
                    stringField(document, "id_token"), 0};
    auto type = stringField(document, "token_type");
    std::transform(type.begin(), type.end(), type.begin(), [](unsigned char c) { return std::tolower(c); });
    const auto lifetime = document.find("expires_in");
    if (type != "bearer" || !isVisible(tokens.accessToken, 16384) || lifetime == document.end() ||
        !lifetime->is_number_integer() || lifetime->get<std::int64_t>() <= 0 ||
        lifetime->get<std::int64_t>() > 7 * 86400 ||
        (!tokens.refreshToken.empty() && !isVisible(tokens.refreshToken, 16384)) ||
        (!tokens.identityToken.empty() && !isVisible(tokens.identityToken, 16384))) {
        throw Error("invalid_response", "Microsoft returned an invalid session");
    }
    tokens.expiresAt = asked + lifetime->get<std::int64_t>();
    return tokens;
}
}

void ClientConfiguration::validate() const {
    if (clientID.empty()) {
        throw Error("oauth_configuration_required", "This build has no Microsoft client ID");
    }
    const bool guid = clientID.size() == 36 && std::all_of(clientID.begin(), clientID.end(), [&](const char& c) {
        const auto index = &c - clientID.data();
        return index == 8 || index == 13 || index == 18 || index == 23 ? c == '-' : hexadecimal(c) >= 0;
    });
    // A reverse-domain scheme, as RFC 8252 asks for, or the msal<client ID> form. Web addresses would
    // need a listener or an associated domain, which this client does not have.
    const auto separator = redirectURI.find("://");
    const auto scheme = redirectURI.substr(0, separator == redirectURI.npos ? 0 : separator);
    const bool privateScheme = !scheme.empty() && scheme.front() >= 'a' && scheme.front() <= 'z' &&
        std::all_of(scheme.begin(), scheme.end(), [](char c) {
            return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '+';
        }) && (scheme.find('.') != scheme.npos || scheme == "msal" + clientID);
    if (!guid || !privateScheme || !isVisible(redirectURI, 256) || redirectURI.size() == separator + 3 ||
        redirectURI.find_first_of("?#") != redirectURI.npos) {
        rejectConfiguration();
    }
}

std::string ClientConfiguration::scopes() const {
    std::string scopes = "openid profile offline_access";
    if (xboxLive) {
        scopes += " XboxLive.signin XboxLive.offline_access";
    }
    return scopes;
}

std::string ClientConfiguration::callbackScheme() const {
    return redirectURI.substr(0, redirectURI.find("://"));
}

Challenge Challenge::make() {
    return {randomToken(), randomToken(), randomToken()};
}

std::string authorizationURL(const ClientConfiguration& client, const Challenge& challenge) {
    client.validate();
    return std::string(authority) + "authorize?" + formEncode({
        {"client_id", client.clientID},
        {"response_type", "code"},
        {"redirect_uri", client.redirectURI},
        {"response_mode", "query"},
        {"scope", client.scopes()},
        {"state", challenge.state},
        {"nonce", challenge.nonce},
        {"code_challenge", base64URL(sha256(challenge.verifier))},
        {"code_challenge_method", "S256"},
        // Every profile chooses its own account, also when the browser already knows one.
        {"prompt", "select_account"},
    });
}

std::string authorizationCode(const ClientConfiguration& client, const Challenge& challenge,
                              std::string_view callback) {
    if (!isVisible(callback, 16384) || !callback.starts_with(client.redirectURI)) {
        rejectCallback();
    }
    callback.remove_prefix(client.redirectURI.size());
    if (callback.starts_with('/')) {
        callback.remove_prefix(1);
    }
    if (!callback.starts_with('?')) {
        rejectCallback();
    }
    callback.remove_prefix(1);
    callback = callback.substr(0, callback.find('#'));
    if (!equalSecrets(parameter(callback, "state"), challenge.state)) {
        rejectCallback();
    }
    const auto error = parameter(callback, "error");
    if (!error.empty()) {
        if (error == "access_denied") {
            throw Error("access_denied", "The sign-in was not authorized");
        }
        if (isClientFault(error)) {
            throwConfiguration();
        }
        if (isTemporary(error)) {
            throw Error("service_unavailable", "Microsoft sign-in is not available");
        }
        throw Error("authorization_rejected", "Microsoft rejected the sign-in");
    }
    auto code = parameter(callback, "code");
    if (!isVisible(code, 8192)) {
        rejectCallback();
    }
    return code;
}

TokenSet redeemCode(const ClientConfiguration& client, const Challenge& challenge, const std::string& code,
                    const Transport& transport, const Clock& clock, const Cancelled& cancelled) {
    client.validate();
    return requestTokens({
        {"client_id", client.clientID},
        {"grant_type", "authorization_code"},
        {"code", code},
        {"redirect_uri", client.redirectURI},
        {"code_verifier", challenge.verifier},
        {"scope", client.scopes()},
    }, false, transport, clock, cancelled);
}

TokenSet renewTokens(const ClientConfiguration& client, const std::string& refreshToken,
                     const Transport& transport, const Clock& clock, const Cancelled& cancelled) {
    client.validate();
    return requestTokens({
        {"client_id", client.clientID},
        {"grant_type", "refresh_token"},
        {"refresh_token", refreshToken},
        {"scope", client.scopes()},
    }, true, transport, clock, cancelled);
}
}
