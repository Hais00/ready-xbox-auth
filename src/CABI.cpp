// SPDX-License-Identifier: GPL-3.0-only
#include <ReadyXbox/ReadyXbox.h>

#include <ready/xbox/AccountManager.hpp>

#include <cstdlib>
#include <cstring>

using namespace ready::xbox;

struct ready_xbox_client {
    AccountManager accounts;
};

namespace {
constexpr std::size_t maxInput = 128 * 1024;

JSON inputObject(const uint8_t* input, std::size_t size) {
    auto value = input && size > 0 && size <= maxInput ? JSON::parse(input, input + size, nullptr, false) : JSON();
    if (!value.is_object()) {
        throw Error("invalid_request", "Invalid request");
    }
    return value;
}

std::string completePayload(const JSON& options) {
    const auto data = options.find("data");
    if (data != options.end()) {
        if (data->is_string()) {
            return data->get<std::string>();
        }
        if (data->is_object()) {
            return data->dump();
        }
        throw Error("invalid_request", "Invalid sign-in payload");
    }
    return stringField(options, "callback");
}

JSON run(AccountManager& accounts, std::string_view operation, const JSON& options,
         const Cancelled& cancelled, const InstallProgress& progress) {
    const auto profile = stringField(options, "profile");
    if (operation == "sign_in_begin") {
        return accounts.begin(profile);
    }
    if (operation == "sign_in_complete") {
        auto payload = completePayload(options);
        auto result = accounts.complete(profile, stringField(options, "attempt"), payload, cancelled);
        wipe(payload);
        return result;
    }
    if (operation == "session_restore") {
        const auto renew = options.find("renew");
        return accounts.restore(profile, renew != options.end() && *renew == true, cancelled);
    }
    if (operation == "library") {
        const auto market = stringField(options, "market");
        const auto language = stringField(options, "language");
        return accounts.library(profile, market.empty() ? "US" : market,
                                language.empty() ? "en-US" : language, cancelled);
    }
    if (operation == "install_plan") {
        const auto market = stringField(options, "market");
        return accounts.installPlan(profile, stringField(options, "productId"),
                                    market.empty() ? "US" : market, cancelled);
    }
    if (operation == "package_install") {
        const auto market = stringField(options, "market");
        return accounts.installPackage(profile, stringField(options, "productId"),
                                       stringField(options, "installDir"),
                                       market.empty() ? "US" : market, cancelled, progress);
    }
    if (operation == "check_updates") {
        const auto installs = options.find("installs");
        return accounts.checkUpdates(profile, installs != options.end() ? *installs : JSON::array(), cancelled);
    }
    if (operation == "minecraft_status") {
        const auto renew = options.find("renew");
        return accounts.minecraftStatus(profile, renew != options.end() && *renew == true, cancelled);
    }
    if (operation == "minecraft_launch_credentials") {
        return accounts.minecraftLaunchCredentials(profile, cancelled);
    }
    if (operation == "session_stored") {
        return accounts.stored(profile);
    }
    if (operation == "sign_in_cancel") {
        accounts.cancel(profile, stringField(options, "attempt"));
    } else if (operation == "sign_out") {
        accounts.signOut(profile);
    } else {
        throw Error("unsupported_operation", "Unknown operation");
    }
    return JSON::object();
}

int exportJSON(const JSON& value, uint8_t** output, std::size_t* size) {
    const auto text = value.dump(-1, ' ', false, JSON::error_handler_t::replace);
    auto* buffer = static_cast<uint8_t*>(std::malloc(text.size()));
    if (!buffer) {
        return -1;
    }
    std::memcpy(buffer, text.data(), text.size());
    *output = buffer;
    *size = text.size();
    return 0;
}
}

uint32_t ready_xbox_abi_version(void) {
    return READY_XBOX_ABI_VERSION;
}

ready_xbox_client* ready_xbox_client_create(const uint8_t* configuration, std::size_t size) {
    try {
        const auto value = inputObject(configuration, size);
        const auto xboxLive = value.find("xboxLive");
        ClientConfiguration client{stringField(value, "clientID"), stringField(value, "redirectURI"),
                                   xboxLive == value.end() || *xboxLive != false};
        auto store = std::make_shared<KeychainStore>(stringField(value, "keychainService"));
        return new ready_xbox_client{{std::move(client), std::move(store)}};
    } catch (...) {
        return nullptr;
    }
}

void ready_xbox_client_destroy(ready_xbox_client* client) {
    delete client;
}

int ready_xbox_execute_progress(ready_xbox_client* client, const char* operation, const uint8_t* options,
                                std::size_t optionsSize, ready_xbox_cancel_callback cancelled,
                                ready_xbox_progress_callback progress, void* context,
                                uint8_t** output, std::size_t* outputSize) {
    if (!output || !outputSize) {
        return -1;
    }
    *output = nullptr;
    *outputSize = 0;
    try {
        JSON result;
        try {
            if (!client || !operation || strnlen(operation, 65) > 64) {
                throw Error("invalid_request", "Invalid request");
            }
            Cancelled isCancelled;
            if (cancelled) {
                isCancelled = [=] { return cancelled(context) != 0; };
            }
            InstallProgress onProgress;
            if (progress) {
                onProgress = [=](const JSON& event) {
                    const std::string text = event.dump(-1, ' ', false, JSON::error_handler_t::replace);
                    progress(context, reinterpret_cast<const uint8_t*>(text.data()), text.size());
                };
            }
            result = run(client->accounts, operation, inputObject(options, optionsSize), isCancelled, onProgress);
            result["type"] = "result";
        } catch (const Error& error) {
            result = {{"type", "error"}, {"code", error.code}, {"message", error.what()}, {"status", error.status}};
        } catch (...) {
            result = {{"type", "error"}, {"code", "internal_error"}, {"message", "The operation failed"}};
        }
        return exportJSON(result, output, outputSize);
    } catch (...) {
        return -1;
    }
}

int ready_xbox_execute(ready_xbox_client* client, const char* operation, const uint8_t* options,
                       std::size_t optionsSize, ready_xbox_cancel_callback cancelled, void* context,
                       uint8_t** output, std::size_t* outputSize) {
    return ready_xbox_execute_progress(client, operation, options, optionsSize, cancelled,
                                       nullptr, context, output, outputSize);
}

void ready_xbox_free(uint8_t* output, std::size_t) {
    std::free(output);
}
