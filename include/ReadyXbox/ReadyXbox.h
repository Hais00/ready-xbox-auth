// SPDX-License-Identifier: GPL-3.0-only
#ifndef READY_XBOX_H
#define READY_XBOX_H

#include <stddef.h>
#include <stdint.h>

#if defined(__GNUC__)
#define READY_XBOX_API __attribute__((visibility("default")))
#else
#define READY_XBOX_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define READY_XBOX_ABI_VERSION 1u

READY_XBOX_API uint32_t ready_xbox_abi_version(void);

// Microsoft sessions of the launcher's profiles. Use one client for all of them: it orders the
// renewals and the sign-outs of a profile. Every call may come from any thread.
typedef struct ready_xbox_client ready_xbox_client;

// configuration is a UTF-8 JSON object, borrowed during the call:
//   clientID         public client registered with Microsoft. Empty: TokenBroker mode (single sign-in
//                    and Microsoft Store / Game Pass library sync; can also remove stored OAuth sessions)
//   redirectURI      private-use address registered for that client, such as msauth.<bundle ID>://auth
//   keychainService  service of the keychain items, one per data folder of the launcher
//   xboxLive         false to leave out the Xbox Live scopes (optional, default true)
// Returns NULL when it is malformed.
READY_XBOX_API ready_xbox_client* ready_xbox_client_create(const uint8_t* configuration, size_t configuration_size);

// No call on the client may be running.
READY_XBOX_API void ready_xbox_client_destroy(ready_xbox_client* client);

// A nonzero result ends the request where that is safe. Called on the thread of the request.
typedef int (*ready_xbox_cancel_callback)(void* context);
// Optional UTF-8 JSON progress event, borrowed for the duration of the call.
typedef void (*ready_xbox_progress_callback)(void* context, const uint8_t* event, size_t event_size);

// Blocking. options is a UTF-8 JSON object with "profile", the identifier of a launcher profile, and:
//   sign_in_begin                                -> attempt, url, callbackScheme, expiresIn
//                                                   (TokenBroker also returns mode, headers, userAgent)
//   sign_in_complete   attempt, callback | data  -> account (+ status: "connected")
//                                                   (TokenBroker may return status: "continue", attempt, mode, url, expiresIn)
//   sign_in_cancel     attempt (optional)        -> nothing. With the attempt, also undoes its completion
//   session_restore    renew (optional)          -> account
//   session_stored                               -> stored, accountID, displayName. Never uses the network
//   library            market, language (opt.)   -> version, syncedAt, market, subscriptions, gamePass,
//                                                   gamePassRecent, games (Ready Game JSON objects)
//   install_plan       productId, market (opt.)  -> verified, status, contentId, packageVersion, bytesTotal, downloadTotal
//   package_install    productId, installDir,    -> streams & XTS-decrypts MSIXVC; emits progress events
//                      market (opt.)
//   check_updates      installs                  -> updates [{productId, installed, available, update}]
//   minecraft_status   renew (optional)          -> available, ownsJava, hasProfile, uuid, username, reason, expiresIn
//   minecraft_launch_credentials                 -> accessToken, uuid, username, xuid, expiresIn
//                                                   (strictly for spawning the local Minecraft Java JVM; do not log)
//   sign_out                                     -> nothing (keeps device registration)
// account is accountID, displayName, expiresIn and xbox { status, reason or gamertag }. The Microsoft
// sign-in and the access to Xbox Live are separate: an account can be connected without the second.
//
// On return 0, output is a UTF-8 JSON object with type "result", or type "error" with a stable code.
// Neither contains tokens, PUIDs, e-mail addresses or Microsoft identifiers. Release it with ready_xbox_free.
// The callback address or sign-in data carries sensitive values: do not log options. A nonzero return means no response.
READY_XBOX_API int ready_xbox_execute(ready_xbox_client* client, const char* operation,
    const uint8_t* options, size_t options_size, ready_xbox_cancel_callback cancelled, void* context,
    uint8_t** output, size_t* output_size);

READY_XBOX_API int ready_xbox_execute_progress(ready_xbox_client* client, const char* operation,
    const uint8_t* options, size_t options_size, ready_xbox_cancel_callback cancelled,
    ready_xbox_progress_callback progress, void* context, uint8_t** output, size_t* output_size);

READY_XBOX_API void ready_xbox_free(uint8_t* output, size_t output_size);

#ifdef __cplusplus
}
#endif
#endif
