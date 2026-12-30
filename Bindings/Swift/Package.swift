// swift-tools-version: 5.10
// SPDX-License-Identifier: GPL-3.0-only
import Foundation
import PackageDescription

let bindings = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
let frameworks = ProcessInfo.processInfo.environment["READY_XBOX_FRAMEWORK_DIR"]
  .flatMap { $0.isEmpty ? nil : $0 } ?? URL(fileURLWithPath: "../../build", relativeTo: bindings).standardizedFileURL.path
let swiftSettings: [SwiftSetting] = [.unsafeFlags(["-F", frameworks])]
let linkerSettings: [LinkerSetting] = [
  .unsafeFlags(["-F", frameworks, "-framework", "ReadyXbox", "-Xlinker", "-rpath", "-Xlinker", frameworks]),
]

let package = Package(
  name: "ReadyXboxKit", platforms: [.macOS(.v14)],
  products: [.library(name: "ReadyXboxKit", targets: ["ReadyXboxKit"])],
  targets: [
    .target(name: "ReadyXboxKit", swiftSettings: swiftSettings, linkerSettings: linkerSettings),
    .testTarget(name: "ReadyXboxKitTests", dependencies: ["ReadyXboxKit"], swiftSettings: swiftSettings),
  ])
