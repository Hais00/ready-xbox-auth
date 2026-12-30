// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

namespace ready::xbox {
using JSON = nlohmann::json;
using Fields = std::vector<std::pair<std::string, std::string>>;
using Cancelled = std::function<bool()>;
/// Seconds since the Unix epoch.
using Clock = std::function<std::int64_t()>;

/// `code` is stable and safe to show or log. Server texts never reach an Error.
struct Error : std::runtime_error {
    std::string code;
    int status;

    Error(std::string code, const std::string& message, int status = 0)
        : std::runtime_error(message), code(std::move(code)), status(status) {}
};

struct HTTPRequest {
    std::string method;
    std::string url;
    Fields headers{};
    std::string body{};
    Cancelled cancelled{};
};

struct HTTPResponse {
    int status = 0;
    std::string body{};
};

using Transport = std::function<HTTPResponse(const HTTPRequest&)>;

/// HTTPS to the Microsoft and Xbox Live sign-in hosts only. No redirects, no proxy.
HTTPResponse systemHTTPS(const HTTPRequest& request);
/// Streams an HTTPS byte range (`bytes=start-end`) from an arbitrary verified HTTPS CDN URL (no
/// userinfo, no non-HTTPS redirects). Invokes `sink` with each chunk; throws `cancelled` on abort.
using StreamSink = std::function<bool(const char* data, std::size_t size)>;
using RangeDownloader = std::function<int(const std::string& url, std::uint64_t start,
                                          std::uint64_t endInclusive, const StreamSink& sink,
                                          const Cancelled& cancelled)>;
int systemHTTPSRange(const std::string& url, std::uint64_t start, std::uint64_t endInclusive,
                     const StreamSink& sink, const Cancelled& cancelled = {});
std::int64_t systemClock();

/// Throws `invalid_response` unless the text is a JSON object.
JSON parseObject(std::string_view text);
/// The member as a string, or empty.
std::string stringField(const JSON& object, std::string_view key);

std::string base64(std::string_view bytes);
/// Empty when the text is not valid standard base64.
std::string decodeBase64(std::string_view text);
std::string base64URL(std::string_view bytes);
/// Empty when the text is not unpadded base64url.
std::string decodeBase64URL(std::string_view text);
std::string percentEncode(std::string_view value);
std::string formEncode(const Fields& values);
std::string sha256(std::string_view bytes);
std::string hmacSHA256(std::string_view key, std::string_view data);
std::string randomBytes(std::size_t count);
std::string randomAlphanumeric(std::size_t count);
std::string randomUUID(bool uppercase = false);
std::string randomToken();
std::string formatISO8601(std::int64_t epoch);
/// Returns 0 on invalid date text.
std::int64_t parseISO8601(std::string_view text);
std::string xmlEscape(std::string_view text);
bool equalSecrets(std::string_view left, std::string_view right);
/// Printable ASCII without spaces, 1...maximum bytes.
bool isVisible(std::string_view value, std::size_t maximum);
void wipe(std::string& secret);
}
