// SPDX-License-Identifier: GPL-3.0-only
#include <ready/xbox/Common.hpp>

#include <curl/curl.h>

#include <algorithm>
#include <array>
#include <memory>

namespace ready::xbox {
namespace {
constexpr std::array<std::string_view, 10> hosts = {
    "https://login.microsoftonline.com/",
    "https://login.live.com/",
    "https://user.auth.xboxlive.com/",
    "https://xsts.auth.xboxlive.com/",
    "https://profile.xboxlive.com/",
    "https://collections.mp.microsoft.com/",
    "https://beige.xboxservices.com/",
    "https://catalog.gamepass.com/",
    "https://displaycatalog.mp.microsoft.com/",
    "https://api.minecraftservices.com/",
};
constexpr std::size_t maxBody = 8 * 1024 * 1024;

bool equalInsensitive(std::string_view left, std::string_view right) {
    if (left.size() != right.size()) {
        return false;
    }
    for (std::size_t i = 0; i < left.size(); ++i) {
        const unsigned char a = static_cast<unsigned char>(left[i]);
        const unsigned char b = static_cast<unsigned char>(right[i]);
        if ((a >= 'A' && a <= 'Z' ? a + ('a' - 'A') : a) !=
            (b >= 'A' && b <= 'Z' ? b + ('a' - 'A') : b)) {
            return false;
        }
    }
    return true;
}

std::size_t append(char* data, std::size_t size, std::size_t count, void* context) noexcept {
    auto& body = *static_cast<std::string*>(context);
    const auto bytes = size * count;
    if (bytes > maxBody - body.size()) {
        return 0;
    }
    try {
        body.append(data, bytes);
    } catch (...) {
        return 0;
    }
    return bytes;
}

int checkCancellation(void* data, curl_off_t, curl_off_t, curl_off_t, curl_off_t) noexcept {
    try {
        return (*static_cast<const Cancelled*>(data))() ? 1 : 0;
    } catch (...) {
        return 1;
    }
}
}

HTTPResponse systemHTTPS(const HTTPRequest& request) {
    const bool allowed = std::any_of(hosts.begin(), hosts.end(), [&](auto host) {
        return request.url.starts_with(host);
    });
    if (!allowed || !isVisible(request.url, 8192) || (request.method != "GET" && request.method != "POST") ||
        request.body.size() > maxBody) {
        throw Error("invalid_request", "Invalid sign-in request");
    }
    if (request.cancelled && request.cancelled()) {
        throw Error("cancelled", "The request was cancelled");
    }
    static const auto initialized = curl_global_init(CURL_GLOBAL_DEFAULT);
    std::unique_ptr<CURL, decltype(&curl_easy_cleanup)> handle(
        initialized == CURLE_OK ? curl_easy_init() : nullptr, curl_easy_cleanup);
    if (!handle) {
        throw Error("network_error", "Could not start a secure connection");
    }
    std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> headers(nullptr, curl_slist_free_all);
    const auto addHeader = [&](const std::string& line) {
        auto* next = curl_slist_append(headers.get(), line.c_str());
        if (!next) {
            throw Error("network_error", "Could not prepare the request");
        }
        headers.release();
        headers.reset(next);
    };
    bool hasAccept = false;
    bool hasUserAgent = false;
    for (const auto& [key, value] : request.headers) {
        if (!isVisible(key, 128) || value.find_first_of("\r\n") != value.npos) {
            throw Error("invalid_request", "Invalid sign-in request");
        }
        if (equalInsensitive(key, "accept")) hasAccept = true;
        if (equalInsensitive(key, "user-agent")) hasUserAgent = true;
        addHeader(key + ": " + value);
    }
    if (!hasAccept) {
        addHeader("Accept: application/json");
    }

    HTTPResponse response;
    const auto set = [&](CURLoption option, auto value) {
        if (curl_easy_setopt(handle.get(), option, value) != CURLE_OK) {
            throw Error("network_error", "Could not prepare the request");
        }
    };
    set(CURLOPT_URL, request.url.c_str());
    set(CURLOPT_HTTPHEADER, headers.get());
    if (!hasUserAgent) {
        set(CURLOPT_USERAGENT, "Ready/1 (ReadyXbox)");
    }
    set(CURLOPT_PROTOCOLS_STR, "https");
    set(CURLOPT_FOLLOWLOCATION, 0L);
    set(CURLOPT_PROXY, "");
    set(CURLOPT_SSL_VERIFYPEER, 1L);
    set(CURLOPT_SSL_VERIFYHOST, 2L);
    set(CURLOPT_SSLVERSION, static_cast<long>(CURL_SSLVERSION_TLSv1_2));
    set(CURLOPT_CONNECTTIMEOUT, 10L);
    set(CURLOPT_TIMEOUT, 30L);
    set(CURLOPT_NOSIGNAL, 1L);
    set(CURLOPT_ACCEPT_ENCODING, "");
    if (request.cancelled) {
        set(CURLOPT_NOPROGRESS, 0L);
        set(CURLOPT_XFERINFOFUNCTION, checkCancellation);
        set(CURLOPT_XFERINFODATA, &request.cancelled);
    }
    set(CURLOPT_WRITEFUNCTION, append);
    set(CURLOPT_WRITEDATA, &response.body);
    if (request.method == "POST") {
        set(CURLOPT_POST, 1L);
        set(CURLOPT_POSTFIELDS, request.body.data());
        set(CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(request.body.size()));
    }
    const auto result = curl_easy_perform(handle.get());
    if (result == CURLE_ABORTED_BY_CALLBACK) {
        throw Error("cancelled", "The request was cancelled");
    }
    long status = 0;
    if (result != CURLE_OK || curl_easy_getinfo(handle.get(), CURLINFO_RESPONSE_CODE, &status) != CURLE_OK) {
        throw Error("network_error", "The service could not be reached");
    }
    response.status = static_cast<int>(status);
    return response;
}
}
