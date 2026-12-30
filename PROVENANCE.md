# Provenance

This branch, `ready/xbox-auth`, is a fork of [Xodus](https://github.com/xodus-gaming/xodus) at commit
[`75c6fe755b245cfdb31086697c0d188e855c969a`](https://github.com/xodus-gaming/xodus/tree/75c6fe755b245cfdb31086697c0d188e855c969a)
(27 December 2026). The upstream history is kept below it. Xodus is distributed under the GNU GPL
version 3, in [LICENSE](LICENSE), which is unchanged.

It also ports the TokenBroker sign-in flow, Store ticket exchanges, XUID lookup, and Microsoft Store /
Game Pass library synchronization from [Launchme](https://github.com/uxandai/launchme) (`helpers/xbox`)
at commit [`49362d1a5f94a98796514e296e648a20bdc56fda`](https://github.com/uxandai/launchme/tree/49362d1a5f94a98796514e296e648a20bdc56fda/helpers/xbox),
also distributed under GNU GPL version 3.

## Ported to C++

| File | Source | Changes |
| --- | --- | --- |
| `src/CLEP.cpp` | Xodus `crates/xodus/src/clep/challenge.rs`, `models/clep.rs`, `hardware.rs` | Pure C++20 CLEPv2/CLEPv4 Feistel cipher and hardware component fallback for Apple Silicon |
| `src/SPLicense.cpp` | Xodus `crates/xodus/src/licensing/splicense.rs` (MIT, Copyright (c) 2022 LukeFZ / CikExtractor) | CommonCrypto AES-128-CBC zero-IV decryption of `ClepSignState` and `ClepHmacState` |
| `src/BCryptRSA.cpp` | Xodus `crates/xodus/src/bcrypt.rs` | Unsigned BigInt CRT reconstruction and PKCS#1 DER encoding for `Security.framework` |
| `src/LiveSOAP.cpp` | Xodus `tokens/device.rs`, `api/live/{mod,utils,rst/*}.rs`, `models/{devicecredential,live,soap/*}.rs`; Launchme `helpers/xbox/src/{login,tokens}.rs` | `libxml2` Exclusive C14N 1.0 XML-DSig (XXE-safe `XML_PARSE_NONET`), CommonCrypto SP800-108 / AES-256-CBC, device provisioning, 2-step TokenBroker exchange, Xbox Live (`d=`) and Store (raw) ticket requests |
| `src/StoreLibrary.cpp` | Launchme `helpers/xbox/src/library.rs` | Collections pagination, active subscriptions, Game Pass PC catalog & recently added, DisplayCatalog bundles and add-ons, projected directly into Ready `Game` JSON objects |
| `src/XboxLive.cpp` | Xodus `crates/xodus/src/api/xbox/auth.rs`, `models/xbox.rs`; Launchme `helpers/xbox/src/xboxlive.rs` | Supports both Entra OAuth tokens and TokenBroker RPS tickets; fetches XUID + gamertag from `profile.xboxlive.com` |
| `src/CredentialStore.cpp` | Xodus `tokens/store.rs`, `tokens/backend/{keychain,memory}.rs` | `Security.framework` instead of the keyring crate, data protection keychain, no dialogs |
| `src/AccountManager.cpp` | Xodus `tokens/manager.rs`, `xodus-cli/src/commands/{login,logout}.rs` | Dual mode per profile: public Entra OAuth (non-empty `clientID`) or TokenBroker + Store library sync (empty `clientID`); keeps device registration across `signOut` |

`src/OAuth.cpp`, `src/Identity.cpp`, `src/HTTP.cpp`, `src/CABI.cpp`, the Swift binding and the tests are
maintained for Ready.

## Left out

- `xgameruntime`, MSIXVC/MSIXVC2 package downloads, content licenses, and launching games stay outside
  this authentication and library-sync engine.