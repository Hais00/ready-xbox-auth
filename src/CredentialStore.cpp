// SPDX-License-Identifier: GPL-3.0-only
// The storage interface follows Xodus crates/xodus/src/tokens/store.rs and tokens/backend/{keychain,memory}.rs,
// commit 75c6fe755b245cfdb31086697c0d188e855c969a. Copyright (C) the Xodus contributors.
// Modified in 2026 for Ready: written against Security.framework, without the keyring crate.
#include <ready/xbox/CredentialStore.hpp>

#include "CoreFoundation.hpp"

#include <Security/Security.h>

#include <mutex>

namespace ready::xbox {
std::optional<std::string> MemoryStore::load(const std::string& account) {
    const auto value = values_.find(account);
    return value == values_.end() ? std::nullopt : std::optional(value->second);
}

void MemoryStore::save(const std::string& account, const std::string& secret) {
    values_[account] = secret;
}

void MemoryStore::remove(const std::string& account) {
    values_.erase(account);
}

namespace {
enum class Keychain { dataProtection, login };

/// The login keychain can ask for a password or for the user's consent. A launcher that restores a
/// session at startup must not.
class WithoutDialogs {
public:
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    WithoutDialogs() : lock_(mutex()) {
        SecKeychainGetUserInteractionAllowed(&previous_);
        SecKeychainSetUserInteractionAllowed(false);
    }
    ~WithoutDialogs() { SecKeychainSetUserInteractionAllowed(previous_); }
#pragma clang diagnostic pop

private:
    static std::mutex& mutex() {
        static std::mutex value;
        return value;
    }
    std::lock_guard<std::mutex> lock_;
    Boolean previous_ = true;
};

CFRef<CFMutableDictionaryRef> item(Keychain keychain, const std::string& service, const std::string& account) {
    auto query = cfDictionary({
        {kSecClass, kSecClassGenericPassword},
        {kSecAttrService, cfString(service).get()},
        {kSecAttrAccount, cfString(account).get()},
    });
    if (keychain == Keychain::dataProtection) {
        CFDictionarySetValue(query.get(), kSecUseDataProtectionKeychain, kCFBooleanTrue);
    }
    return query;
}

[[noreturn]] void fail(OSStatus status) {
    switch (status) {
    case errSecInteractionNotAllowed:
    case errSecInteractionRequired:
    case errSecAuthFailed:
    case errSecInvalidOwnerEdit:  // The login keychain item belongs to a differently signed build.
        throw Error("credential_storage_locked", "The keychain does not let this app use the item", status);
    default:
        throw Error("credential_storage_unavailable", "The keychain is not available", status);
    }
}

OSStatus read(Keychain keychain, const std::string& service, const std::string& account, CFRef<CFTypeRef>& data) {
    const auto query = item(keychain, service, account);
    CFDictionarySetValue(query.get(), kSecReturnData, kCFBooleanTrue);
    const auto status = SecItemCopyMatching(query.get(), data.put());
    return status == errSecSuccess && (!data || CFGetTypeID(data.get()) != CFDataGetTypeID()) ? errSecDecode : status;
}
}

KeychainStore::KeychainStore(std::string service) : service_(std::move(service)) {
    if (!isVisible(service_, 256)) {
        throw Error("invalid_request", "Invalid keychain service");
    }
}

std::optional<std::string> KeychainStore::load(const std::string& account) {
    WithoutDialogs quiet;
    for (const auto keychain : {Keychain::dataProtection, Keychain::login}) {
        CFRef<CFTypeRef> data;
        const auto status = read(keychain, service_, account, data);
        if (status == errSecSuccess) {
            return bytes(static_cast<CFDataRef>(data.get()));
        }
        if (status != errSecItemNotFound && status != errSecMissingEntitlement) {
            fail(status);
        }
    }
    return std::nullopt;
}

void KeychainStore::save(const std::string& account, const std::string& secret) {
    WithoutDialogs quiet;
    const auto data = cfData(secret);
    for (const auto keychain : {Keychain::dataProtection, Keychain::login}) {
        const auto query = item(keychain, service_, account);
        // The login keychain also lets an app write into an item that it cannot read back.
        CFRef<CFTypeRef> previous;
        auto status = read(keychain, service_, account, previous);
        if (status == errSecSuccess) {
            status = SecItemUpdate(query.get(), cfDictionary({{kSecValueData, data.get()}}).get());
        } else {
            if (status != errSecItemNotFound && status != errSecMissingEntitlement) {
                status = SecItemDelete(query.get());
            }
            if (status == errSecSuccess || status == errSecItemNotFound) {
                CFDictionarySetValue(query.get(), kSecValueData, data.get());
                CFDictionarySetValue(query.get(), kSecAttrLabel, cfString("Ready · Xbox").get());
                if (keychain == Keychain::dataProtection) {
                    CFDictionarySetValue(query.get(), kSecAttrAccessible,
                                         kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
                }
                status = SecItemAdd(query.get(), nullptr);
            }
        }
        // Reported by the first call or only when the item is added.
        if (status == errSecMissingEntitlement && keychain == Keychain::dataProtection) {
            continue;
        }
        if (status != errSecSuccess) {
            fail(status);
        }
        return;
    }
}

void KeychainStore::remove(const std::string& account) {
    WithoutDialogs quiet;
    OSStatus failure = errSecSuccess;
    for (const auto keychain : {Keychain::dataProtection, Keychain::login}) {
        const auto status = SecItemDelete(item(keychain, service_, account).get());
        if (status != errSecSuccess && status != errSecItemNotFound && status != errSecMissingEntitlement) {
            failure = status;
        }
    }
    if (failure != errSecSuccess) {
        fail(failure);
    }
}
}
