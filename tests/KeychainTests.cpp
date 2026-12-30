// SPDX-License-Identifier: GPL-3.0-only
// Uses the real keychain, with a service name of its own that it removes again.
#include "Check.hpp"

#include <ready/xbox/CredentialStore.hpp>

using namespace ready::xbox;

int main() {
    const auto service = "app.ready.xbox.test." + randomToken();
    KeychainStore store(service), other(service + ".other");
    struct Cleanup {
        KeychainStore& store;
        ~Cleanup() { store.remove("one"); store.remove("two"); }
    } cleanup{store};
    require(!store.load("one"), "an empty keychain");
    store.remove("one");
    const auto first = randomToken(), second = randomToken() + std::string(4000, 'x');
    store.save("one", first);
    store.save("two", second);
    require(store.load("one") == first && store.load("two") == second, "two accounts");
    require(!other.load("one"), "another service");
    store.save("one", second);
    require(store.load("one") == second, "a replaced secret");
    store.remove("one");
    require(!store.load("one") && store.load("two") == second, "removal of one account");
    store.remove("two");
    require(!store.load("two"), "removal");
    expectError("invalid_request", "no service", [] { KeychainStore(""); });
    std::cout << "KeychainTests passed\n";
}
