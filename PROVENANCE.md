# Provenance

This branch, `ready/xbox-auth`, is a fork of [Xodus](https://github.com/xodus-gaming/xodus) at commit
[`75c6fe755b245cfdb31086697c0d188e855c969a`](https://github.com/xodus-gaming/xodus/tree/75c6fe755b245cfdb31086697c0d188e855c969a)
(27 December 2026). The upstream history is kept below it. Xodus is distributed under the GNU GPL
version 3, in [LICENSE](LICENSE), which is unchanged. Its sources have no per-file notices.

## Ported to C++

| File | Xodus source | Changes |
| --- | --- | --- |
| `src/XboxLive.cpp` | `crates/xodus/src/api/xbox/auth.rs`, `crates/xodus/src/models/xbox.rs` | The RPS ticket is the access token of the launcher's own client ID. Refusals become reasons. The service token is not kept |
| `src/CredentialStore.cpp` | `crates/xodus/src/tokens/store.rs`, `crates/xodus/src/tokens/backend/{keychain,memory}.rs` | Security.framework instead of the keyring crate, data protection keychain, no dialogs |
| `src/AccountManager.cpp` | `crates/xodus/src/tokens/manager.rs`, `crates/xodus-cli/src/commands/{login,logout}.rs` | One session per launcher profile, cancellation, renewal and sign-out rules |

`src/OAuth.cpp`, `src/Identity.cpp`, `src/HTTP.cpp`, `src/CABI.cpp`, the Swift binding and the tests are
new. The OAuth flow follows Microsoft's public documentation, listed in the [README](README.md).

## Left out

- Xodus signs in with a client ID of Microsoft's own and registers the computer as a Windows device.
  ReadyXbox does neither. It is a public OAuth client with the ID that its distributor registered.
- `xgameruntime`, licenses, MSIXVC packages, downloads and the command line belong to running games.

[The Xbox module of Launchme](https://github.com/uxandai/launchme/blob/49362d1a5f94a98796514e296e648a20bdc56fda/docs/XBOX.md)
was read to separate the sign-in, the session and the launcher. None of its code is used.
