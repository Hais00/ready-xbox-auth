// SPDX-License-Identifier: GPL-3.0-only
import Foundation
import ReadyXbox

public struct ReadyXboxError: Error, LocalizedError, Equatable, Sendable {
  public let code: String
  public let message: String

  public init(code: String, message: String = "") {
    self.code = code
    self.message = message
  }

  public var errorDescription: String? { message }
}

/// One Microsoft sign-in page. For Entra OAuth its answer arrives at `callbackScheme`.
/// For TokenBroker mode `mode == "token_broker"` and the page must open in WKWebView with `headers` and `userAgent`.
public struct ReadyXboxSignIn: Equatable, Sendable {
  public let attempt: String
  public let url: URL
  public let callbackScheme: String
  public let expiresIn: TimeInterval
  public let mode: String
  public let headers: [String: String]
  public let userAgent: String?

  public init(attempt: String, url: URL, callbackScheme: String, expiresIn: TimeInterval,
              mode: String = "oauth", headers: [String: String] = [:], userAgent: String? = nil) {
    self.attempt = attempt
    self.url = url
    self.callbackScheme = callbackScheme
    self.expiresIn = expiresIn
    self.mode = mode
    self.headers = headers
    self.userAgent = userAgent
  }
}

/// A verified Microsoft account. `xbox` says separately whether Xbox Live accepts it from this client.
public struct ReadyXboxAccount: Equatable, Sendable {
  public enum Access: Equatable, Sendable {
    case available(gamertag: String)
    case unavailable(reason: String)
  }

  /// Opaque and stable for one account and client ID.
  public let id: String
  public let displayName: String
  public let expiresIn: TimeInterval
  public let xbox: Access

  public init(id: String, displayName: String, expiresIn: TimeInterval, xbox: Access) {
    self.id = id
    self.displayName = displayName
    self.expiresIn = expiresIn
    self.xbox = xbox
  }
}

public enum ReadyXboxCompleteOutcome: Equatable, Sendable {
  case connected(ReadyXboxAccount)
  case continueSignIn(attempt: String, url: URL, expiresIn: TimeInterval)
}

public struct ReadyXboxMinecraftStatus: Equatable, Sendable {
  public let available: Bool
  public let ownsJava: Bool
  public let hasProfile: Bool
  public let uuid: String
  public let username: String
  public let reason: String
  public let expiresIn: TimeInterval

  public init(available: Bool, ownsJava: Bool, hasProfile: Bool, uuid: String, username: String,
              reason: String, expiresIn: TimeInterval) {
    self.available = available
    self.ownsJava = ownsJava
    self.hasProfile = hasProfile
    self.uuid = uuid
    self.username = username
    self.reason = reason
    self.expiresIn = expiresIn
  }
}

public struct ReadyXboxMinecraftCredentials: Equatable, Sendable {
  public let accessToken: String
  public let uuid: String
  public let username: String
  public let xuid: String
  public let expiresIn: TimeInterval

  public init(accessToken: String, uuid: String, username: String, xuid: String, expiresIn: TimeInterval) {
    self.accessToken = accessToken
    self.uuid = uuid
    self.username = username
    self.xuid = xuid
    self.expiresIn = expiresIn
  }
}

/// Requests block: use a background thread. Tokens stay in the framework and in the keychain.
public final class ReadyXboxClient: @unchecked Sendable {
  public typealias Cancelled = @Sendable () -> Bool
  public typealias Progress = @Sendable ([String: Any]) -> Void

  private final class CallContext {
    let requested: Cancelled
    let progress: Progress?
    init(_ requested: @escaping Cancelled, progress: Progress? = nil) {
      self.requested = requested
      self.progress = progress
    }
  }

  private let client: OpaquePointer

  public static var isCompatible: Bool { ready_xbox_abi_version() == READY_XBOX_ABI_VERSION }

  public init(clientID: String, redirectURI: String, keychainService: String, xboxLive: Bool = true) throws {
    guard Self.isCompatible else {
      throw ReadyXboxError(code: "abi_mismatch", message: "ReadyXbox ABI version mismatch")
    }
    let configuration = try JSONSerialization.data(withJSONObject: [
      "clientID": clientID, "redirectURI": redirectURI, "keychainService": keychainService, "xboxLive": xboxLive,
    ])
    guard let client = configuration.withUnsafeBytes({
      ready_xbox_client_create($0.bindMemory(to: UInt8.self).baseAddress, $0.count)
    }) else { throw ReadyXboxError(code: "invalid_request", message: "Invalid ReadyXbox configuration") }
    self.client = client
  }

  deinit { ready_xbox_client_destroy(client) }

  public func beginSignIn(profile: UUID) throws -> ReadyXboxSignIn {
    let value = try request("sign_in_begin", profile: profile)
    guard let attempt = value["attempt"] as? String, let url = (value["url"] as? String).flatMap(URL.init(string:)),
          let scheme = value["callbackScheme"] as? String, let expiry = value["expiresIn"] as? Double
    else { throw Self.invalidResponse }
    let mode = value["mode"] as? String ?? "oauth"
    let headers = value["headers"] as? [String: String] ?? [:]
    let userAgent = value["userAgent"] as? String
    return ReadyXboxSignIn(attempt: attempt, url: url, callbackScheme: scheme, expiresIn: expiry,
                           mode: mode, headers: headers, userAgent: userAgent)
  }

  public func completeSignIn(profile: UUID, attempt: String, callback: URL,
                             cancelled: Cancelled? = nil) throws -> ReadyXboxAccount {
    try account(request("sign_in_complete", profile: profile,
                        options: ["attempt": attempt, "callback": callback.absoluteString], cancelled: cancelled))
  }

  public func completeTokenBrokerSignIn(profile: UUID, attempt: String, data: String,
                                        cancelled: Cancelled? = nil) throws -> ReadyXboxCompleteOutcome {
    let value = try request("sign_in_complete", profile: profile,
                            options: ["attempt": attempt, "data": data], cancelled: cancelled)
    if value["status"] as? String == "continue" {
      guard let nextAttempt = value["attempt"] as? String,
            let url = (value["url"] as? String).flatMap(URL.init(string:)),
            let expiry = value["expiresIn"] as? Double
      else { throw Self.invalidResponse }
      return .continueSignIn(attempt: nextAttempt, url: url, expiresIn: expiry)
    }
    return .connected(try account(value))
  }

  public func library(profile: UUID, market: String = "US", language: String = "en-US",
                      cancelled: Cancelled? = nil) throws -> [String: Any] {
    try request("library", profile: profile, options: ["market": market, "language": language], cancelled: cancelled)
  }

  public func installPlan(profile: UUID, productID: String, market: String = "US",
                          cancelled: Cancelled? = nil) throws -> [String: Any] {
    try request("install_plan", profile: profile,
                options: ["productId": productID, "market": market], cancelled: cancelled)
  }

  public func installPackage(profile: UUID, productID: String, installDir: String, market: String = "US",
                             cancelled: Cancelled? = nil, progress: Progress? = nil) throws -> [String: Any] {
    try request("package_install", profile: profile,
                options: ["productId": productID, "installDir": installDir, "market": market],
                cancelled: cancelled, progress: progress)
  }

  public func checkUpdates(profile: UUID, installs: [[String: String]],
                           cancelled: Cancelled? = nil) throws -> [String: Any] {
    try request("check_updates", profile: profile, options: ["installs": installs], cancelled: cancelled)
  }

  public func minecraftStatus(profile: UUID, renew: Bool = false,
                              cancelled: Cancelled? = nil) throws -> ReadyXboxMinecraftStatus {
    let value = try request("minecraft_status", profile: profile, options: ["renew": renew], cancelled: cancelled)
    return ReadyXboxMinecraftStatus(
      available: value["available"] as? Bool == true,
      ownsJava: value["ownsJava"] as? Bool == true,
      hasProfile: value["hasProfile"] as? Bool == true,
      uuid: value["uuid"] as? String ?? "",
      username: value["username"] as? String ?? "",
      reason: value["reason"] as? String ?? "",
      expiresIn: value["expiresIn"] as? Double ?? 0
    )
  }

  public func minecraftLaunchCredentials(profile: UUID,
                                         cancelled: Cancelled? = nil) throws -> ReadyXboxMinecraftCredentials {
    let value = try request("minecraft_launch_credentials", profile: profile, cancelled: cancelled)
    guard let token = value["accessToken"] as? String, !token.isEmpty,
          let uuid = value["uuid"] as? String, !uuid.isEmpty,
          let username = value["username"] as? String, !username.isEmpty
    else { throw Self.invalidResponse }
    return ReadyXboxMinecraftCredentials(
      accessToken: token,
      uuid: uuid,
      username: username,
      xuid: value["xuid"] as? String ?? "",
      expiresIn: value["expiresIn"] as? Double ?? 0
    )
  }

  /// With its identifier, also undoes an attempt that connected before the person went back.
  public func cancelSignIn(profile: UUID, attempt: String? = nil) throws {
    _ = try request("sign_in_cancel", profile: profile, options: attempt.map { ["attempt": $0] } ?? [:])
  }

  public func restore(profile: UUID, renew: Bool = false, cancelled: Cancelled? = nil) throws -> ReadyXboxAccount {
    try account(request("session_restore", profile: profile, options: ["renew": renew], cancelled: cancelled))
  }

  /// Name of the stored account, or nil without one. Does not use the network.
  public func storedName(profile: UUID) throws -> String? {
    let value = try request("session_stored", profile: profile)
    return value["stored"] as? Bool == true ? value["displayName"] as? String ?? "" : nil
  }

  public func signOut(profile: UUID) throws {
    _ = try request("sign_out", profile: profile)
  }

  private static let invalidResponse = ReadyXboxError(code: "invalid_response", message: "Invalid ReadyXbox response")

  private func account(_ value: [String: Any]) throws -> ReadyXboxAccount {
    guard let id = value["accountID"] as? String, !id.isEmpty, let expiry = value["expiresIn"] as? Double,
          let xbox = value["xbox"] as? [String: Any] else { throw Self.invalidResponse }
    let gamertag = xbox["status"] as? String == "available" ? xbox["gamertag"] as? String : nil
    return ReadyXboxAccount(id: id, displayName: value["displayName"] as? String ?? "", expiresIn: expiry,
      xbox: gamertag.map { .available(gamertag: $0) } ?? .unavailable(reason: xbox["reason"] as? String ?? ""))
  }

  private func request(_ operation: String, profile: UUID, options: [String: Any] = [:],
                       cancelled: Cancelled? = nil, progress: Progress? = nil) throws -> [String: Any] {
    let input = try JSONSerialization.data(
      withJSONObject: options.merging(["profile": profile.uuidString.lowercased()]) { _, profile in profile })
    let ctx = Unmanaged.passRetained(CallContext(cancelled ?? { false }, progress: progress))
    defer { ctx.release() }
    var output: UnsafeMutablePointer<UInt8>?
    var size = 0
    let status = input.withUnsafeBytes { bytes in
      ready_xbox_execute_progress(client, operation, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, { context in
        guard let context else { return 1 }
        return Unmanaged<CallContext>.fromOpaque(context).takeUnretainedValue().requested() ? 1 : 0
      }, { context, event, eventSize in
        guard let context, let event, eventSize > 0,
              let callback = Unmanaged<CallContext>.fromOpaque(context).takeUnretainedValue().progress,
              let value = try? JSONSerialization.jsonObject(with: Data(bytes: event, count: eventSize)) as? [String: Any]
        else { return }
        callback(value)
      }, ctx.toOpaque(), &output, &size)
    }
    guard status == 0, let output else {
      throw ReadyXboxError(code: "internal_error", message: "ReadyXbox did not provide a response")
    }
    defer { ready_xbox_free(output, size) }
    guard let value = try? JSONSerialization.jsonObject(with: Data(bytes: output, count: size)) as? [String: Any],
          let type = value["type"] as? String else { throw Self.invalidResponse }
    guard type == "result" else {
      throw ReadyXboxError(code: value["code"] as? String ?? "internal_error",
                           message: value["message"] as? String ?? "The operation failed")
    }
    return value
  }
}
