// SPDX-License-Identifier: GPL-3.0-only
import Foundation
import ReadyXboxKit
import XCTest

final class ReadyXboxKitTests: XCTestCase {
  private let profile = UUID()
  private let service = "app.ready.xbox.test." + UUID().uuidString.lowercased()

  private func client(id: String = "11111111-2222-3333-4444-555555555555",
                      redirect: String = "msauth.app.ready.test://auth") throws -> ReadyXboxClient {
    try ReadyXboxClient(clientID: id, redirectURI: redirect, keychainService: service)
  }

  private func code(_ body: () throws -> Void) -> String? {
    do { try body(); return nil } catch { return (error as? ReadyXboxError)?.code }
  }

  func testSignInPageIsForAPublicClientWithPKCE() throws {
    let page = try client().beginSignIn(profile: profile)
    let parts = try XCTUnwrap(URLComponents(url: page.url, resolvingAgainstBaseURL: false))
    let query = Dictionary(uniqueKeysWithValues: (parts.queryItems ?? []).map { ($0.name, $0.value ?? "") })
    XCTAssertEqual(parts.host, "login.microsoftonline.com")
    XCTAssertEqual(parts.path, "/consumers/oauth2/v2.0/authorize")
    XCTAssertEqual(query["redirect_uri"], "msauth.app.ready.test://auth")
    XCTAssertEqual(query["code_challenge_method"], "S256")
    XCTAssertEqual(query["scope"], "openid profile offline_access XboxLive.signin XboxLive.offline_access")
    XCTAssertNil(query["client_secret"])
    XCTAssertEqual(page.callbackScheme, "msauth.app.ready.test")
    XCTAssertEqual(page.expiresIn, 600)
  }

  func testCallbackIsBoundToItsAttempt() throws {
    let client = try client()
    let page = try client.beginSignIn(profile: profile)
    let foreign = try XCTUnwrap(URL(string: "msauth.app.ready.test://auth?code=x&state=y"))
    XCTAssertEqual(code { _ = try client.completeSignIn(profile: UUID(), attempt: page.attempt, callback: foreign) },
                   "authorization_expired")
    XCTAssertEqual(code { _ = try client.completeSignIn(profile: profile, attempt: page.attempt, callback: foreign) },
                   "invalid_callback")
    let next = try client.beginSignIn(profile: profile)
    try client.cancelSignIn(profile: profile)
    XCTAssertEqual(code { _ = try client.completeSignIn(profile: profile, attempt: next.attempt, callback: foreign) },
                   "authorization_expired")
  }

  func testCancellationReachesTheRequest() throws {
    let client = try client()
    let page = try client.beginSignIn(profile: profile)
    let state = try XCTUnwrap(URLComponents(url: page.url, resolvingAgainstBaseURL: false)?.queryItems?
      .first { $0.name == "state" }?.value)
    let callback = try XCTUnwrap(URL(string: "msauth.app.ready.test://auth?code=x&state=" + state))
    XCTAssertEqual(code {
      _ = try client.completeSignIn(profile: profile, attempt: page.attempt, callback: callback, cancelled: { true })
    }, "cancelled")
  }

  func testProfileWithoutASession() throws {
    let client = try client()
    XCTAssertNil(try client.storedName(profile: profile))
    XCTAssertEqual(code { _ = try client.restore(profile: profile) }, "not_signed_in")
    XCTAssertNoThrow(try client.signOut(profile: profile))
  }

  func testTokenBrokerAndInvalidConfiguration() throws {
    let broker = try client(id: "")
    let page = try broker.beginSignIn(profile: profile)
    XCTAssertEqual(page.mode, "token_broker")
    XCTAssertEqual(page.url.host, "login.live.com")
    XCTAssertEqual(page.url.path, "/ppsecure/InlineLogin.srf")
    XCTAssertEqual(page.callbackScheme, "")
    XCTAssertEqual(page.headers["cxh-protocol"], "TokenBroker")
    XCTAssertNotNil(page.userAgent)
    XCTAssertEqual(code { _ = try broker.library(profile: profile) }, "not_signed_in")
    XCTAssertEqual(code { _ = try broker.installPlan(profile: profile, productID: "9TEST0000001") }, "not_signed_in")
    XCTAssertEqual(code { _ = try broker.minecraftStatus(profile: profile) }, "not_signed_in")
    XCTAssertEqual(code { _ = try broker.minecraftLaunchCredentials(profile: profile) }, "not_signed_in")
    XCTAssertNoThrow(try broker.signOut(profile: profile))
    let web = try client(redirect: "https://ready.example/auth")
    XCTAssertEqual(code { _ = try web.beginSignIn(profile: profile) }, "oauth_configuration_invalid")
    XCTAssertThrowsError(try ReadyXboxClient(clientID: "", redirectURI: "", keychainService: ""))
  }
}
