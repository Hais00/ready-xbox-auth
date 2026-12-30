// SPDX-License-Identifier: GPL-3.0-only
// C++ port of Launchme helpers/xbox/src/library.rs, commit 49362d1a5f94a98796514e296e648a20bdc56fda.
// Copyright (C) the Launchme authors (GPL-3.0). Adapted for Ready: outputs Ready Game records.
#pragma once

#include "Common.hpp"
#include "LiveAuth.hpp"

#include <string>
#include <vector>

namespace ready::xbox {

std::vector<std::string> parseRecentGamePassIDs(const JSON& value);
std::vector<std::string> extractBundleChildren(const JSON& product);
JSON describeStoreAddon(const JSON& product, std::string& parentOut);
JSON describeStoreProduct(const JSON& product, std::string& idOut);
std::string parseXboxXUID(const JSON& profile);

/// Queries Microsoft Store collections, active Game Pass subscriptions, Game Pass PC catalog,
/// and DisplayCatalog details, projecting PC games into Ready's Game JSON shape.
/// Throws `session_expired` when collections refuses the tickets with 401/403.
JSON syncXboxLibrary(const StoreTickets& tickets, std::string_view market, std::string_view language,
                     const Transport& transport, const Clock& clock, const Cancelled& cancelled = {});

}  // namespace ready::xbox
