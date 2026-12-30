// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <ready/xbox/Common.hpp>

#include <cstdlib>
#include <iostream>

inline void require(bool condition, std::string_view message) {
    if (!condition) {
        std::cerr << "failed: " << message << '\n';
        std::exit(1);
    }
}

template<class Action>
void expectError(std::string_view code, std::string_view what, Action action) {
    try {
        action();
    } catch (const ready::xbox::Error& error) {
        if (error.code != code) {
            std::cerr << "failed: " << what << ": expected " << code << ", got " << error.code << '\n';
            std::exit(1);
        }
        return;
    }
    std::cerr << "failed: " << what << ": no error, expected " << code << '\n';
    std::exit(1);
}
