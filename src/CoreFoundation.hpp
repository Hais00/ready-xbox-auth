// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <CoreFoundation/CoreFoundation.h>

#include <initializer_list>
#include <string>
#include <string_view>
#include <utility>

namespace ready::xbox {
/// Owns one Core Foundation reference.
template<class T>
class CFRef {
public:
    explicit CFRef(T value = nullptr) : value_(value) {}
    ~CFRef() { if (value_) CFRelease(value_); }
    CFRef(CFRef&& other) noexcept : value_(std::exchange(other.value_, nullptr)) {}
    CFRef(const CFRef&) = delete;
    CFRef& operator=(const CFRef&) = delete;
    CFRef& operator=(CFRef&&) = delete;
    explicit operator bool() const { return value_ != nullptr; }
    T get() const { return value_; }
    T* put() { return &value_; }

private:
    T value_;
};

inline CFRef<CFStringRef> cfString(std::string_view text) {
    return CFRef<CFStringRef>(CFStringCreateWithBytes(nullptr, reinterpret_cast<const UInt8*>(text.data()),
        static_cast<CFIndex>(text.size()), kCFStringEncodingUTF8, false));
}

inline CFRef<CFDataRef> cfData(std::string_view bytes) {
    return CFRef<CFDataRef>(CFDataCreate(nullptr, reinterpret_cast<const UInt8*>(bytes.data()),
        static_cast<CFIndex>(bytes.size())));
}

inline std::string bytes(CFDataRef data) {
    return {reinterpret_cast<const char*>(CFDataGetBytePtr(data)), static_cast<std::size_t>(CFDataGetLength(data))};
}

inline CFRef<CFMutableDictionaryRef> cfDictionary(
    std::initializer_list<std::pair<const void*, const void*>> values) {
    CFRef<CFMutableDictionaryRef> dictionary(CFDictionaryCreateMutable(nullptr, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks));
    for (const auto& [key, value] : values) {
        CFDictionarySetValue(dictionary.get(), key, value);
    }
    return dictionary;
}
}
