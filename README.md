# ReadyXbox

The Microsoft and Xbox sign-in and Store library engine of the Ready launcher: C++20 for macOS 14 and
later on Apple Silicon, with a C API and a Swift binding. It supports both:

- **TokenBroker mode** (when `clientID` is empty): single sign-in matching Windows/Xodus/Launchme
  (device provisioning, CLEP challenge, WS-Trust `RST2.srf`, 2-step `inlineauthurl`), Xbox Live
  gamertag/XUID, and Microsoft Store / Play Anywhere / Game Pass PC library synchronization projected
  into Ready `Game` JSON records.
- **Public Entra OAuth mode** (when `clientID` is non-empty): authorization code flow with PKCE (S256)
  for personal accounts.

It is a fork of [Xodus](https://github.com/xodus-gaming/xodus) on branch `ready/xbox-auth`, with the
TokenBroker login, Store tickets, XUID lookup and Store library sync ported from
[Launchme](https://github.com/uxandai/launchme) (`helpers/xbox`). [PROVENANCE.md](PROVENANCE.md) lists
every ported file and revision. This project is unofficial and is not affiliated with Microsoft or Xbox.

## Sign-in

1. `sign_in_begin` makes the address of Microsoft's page: authorization code flow with PKCE (S256), a
   random `state` and `nonce`, personal accounts only. There is no client secret.
2. The app shows it, on macOS with `ASWebAuthenticationSession`, and receives the redirect.
3. `sign_in_complete` checks the redirect, exchanges the code and verifies the ID token: RS256 signature
   with Microsoft's published keys, issuer, tenant, audience, lifetime and nonce.
4. It then asks Xbox Live for the gamertag. A refusal does not undo the Microsoft sign-in. It is reported
   on its own, as `xbox.status` and `xbox.reason`.

| `xbox.reason` | Meaning |
| --- | --- |
| `not_requested` | The client is configured without the Xbox Live scopes |
| `not_authorized` | Xbox Live does not accept this client or account |
| `no_xbox_account` | The Microsoft account has no Xbox profile yet |
| `region_unavailable`, `adult_verification_required`, `child_account` | Xbox Live asks for something else |
| `service_unavailable` | Temporary. The next `session_restore` asks again |

A connected Entra OAuth account does not give access to the store or partner APIs. Use TokenBroker mode
(empty `clientID`) for single sign-in and `library` synchronization (`collections.mp.microsoft.com`,
`beige.xboxservices.com`, `catalog.gamepass.com`, `displaycatalog.mp.microsoft.com`). `sign_out` deletes
only the profile session and keeps the device registration (`ready-xbox-device` / `ready-xbox-device-sts`).

## Session

- The keychain item of a profile has the refresh token, the client ID, the profile and the verified
  Microsoft identity. A record of another profile or client ID is not used, and stays until a sign-in or
  a sign-out of that profile.
- Access tokens stay in memory. Xbox Live tokens are dropped after the check.
- `session_restore` renews the session five minutes before the access token expires, when `renew` is
  true and at the first use after a start. Renewals of a profile are never simultaneous.
- `session_expired` and `account_changed` delete the stored session. A network failure, an outage or a
  wrong client configuration keeps it.
- `sign_out` deletes it at once. A renewal that is still running cannot store it again. Microsoft has no
  address where a public client can revoke a refresh token. The person can do it from their account page.
- An app signed with an application identifier uses the data protection keychain, only on this Mac.
  Other builds use the login keychain. No call opens a keychain dialog.
- The login keychain ties an item to the signature of the build that made it. An ad hoc build that was
  compiled again reports `credential_storage_locked` until its old item, **Ready · Xbox**, is deleted in
  Keychain Access. Sign with a certificate to avoid it.
- Results and errors never contain tokens, e-mail addresses, Microsoft identifiers or server messages.

## Client ID

Register an application in the [Microsoft Entra admin center](https://entra.microsoft.com):

1. **Supported account types**: personal Microsoft accounts.
2. **Authentication → Add a platform → iOS / macOS** with the app's bundle ID. The redirect is
   `msauth.<bundle ID>://auth`. Other reverse-domain schemes also work, web addresses do not.
3. **Allow public client flows**: yes. Do not create a secret.

Pass the application (client) ID and the redirect as `clientID` and `redirectURI`. The ID is public.
Set `xboxLive` to false for a client that may only identify the account.

References: [authorization code flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow),
[desktop redirects](https://learn.microsoft.com/en-us/entra/identity-platform/scenario-desktop-app-registration),
[ID token claims](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference),
[Xbox services authentication](https://learn.microsoft.com/en-us/gaming/gdk/docs/services/fundamentals/s2s-auth-calls/service-authentication/live-website-authentication).

## Build and test

```sh
cmake -S . -B build
cmake --build build --parallel 4
ctest --test-dir build --output-on-failure
swift test --package-path Bindings/Swift
```

CMake downloads the pinned nlohmann JSON 3.11.3. `-DREADY_XBOX_JSON_INCLUDE=<include>` and
`-DREADY_XBOX_JSON_LICENSE=<LICENSE.MIT>` use a local copy. The result is `build/ReadyXbox.framework`,
with its licenses. Set `READY_XBOX_FRAMEWORK_DIR` to test the binding against another directory.

`AccountTests` runs the whole flow against an in-memory Microsoft and Xbox Live, with a signing key made
at each run. `KeychainTests` uses the real keychain under a name of its own. No test needs an account.

## License

GPL-3.0-only. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
