// SPDX-License-Identifier: Apache-2.0
import AppKit
import CoreServices
import Darwin
import Foundation
import KeyModel
import Security

enum UpdateInstaller {
  static var installed: Bool {
    let app = Bundle.main.bundleURL
    let folders = [
      URL(fileURLWithPath: "/Applications"),
      URL.homeDirectory.appendingPathComponent("Applications"),
    ]
    return ManagerBuild.production && Bundle.main.bundleIdentifier == ManagerBuild.identifier
      && app.lastPathComponent == "SecureKeyAgent.app"
      && app.resolvingSymlinksInPath().path == app.path
      && folders.contains { $0.path == app.deletingLastPathComponent().path }
  }

  // Staging beside the destination allows an atomic exchange, including when
  // Applications and the system temporary folder are on different volumes.
  static func exchange(_ current: URL, _ replacement: URL) throws {
    guard renamex_np(current.path, replacement.path, UInt32(RENAME_SWAP)) == 0 else {
      throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
  }

  @MainActor static func replace(current: URL, candidate: URL, launch: (URL) async throws -> Void)
    async throws
  {
    try exchange(current, candidate)
    _ = LSRegisterURL(current as CFURL, true)
    do {
      try await launch(current)
    } catch {
      do {
        try exchange(current, candidate)
        _ = LSRegisterURL(current as CFURL, true)
      } catch { throw UpdateError.rollback(candidate.path) }
      throw UpdateError.launch
    }
  }

  @MainActor static func relaunch(_ url: URL) async throws {
    let configuration = NSWorkspace.OpenConfiguration()
    configuration.createsNewApplicationInstance = true
    configuration.activates = true
    let running = try await NSWorkspace.shared.openApplication(
      at: url, configuration: configuration)
    guard running.processIdentifier != getpid(),
      running.bundleIdentifier == ManagerBuild.identifier,
      running.bundleURL?.standardizedFileURL.path == url.standardizedFileURL.path
    else { throw UpdateError.launch }
    var guest: SecCode?
    let attrs: [String: Any] = [
      kSecGuestAttributePid as String: NSNumber(value: running.processIdentifier)
    ]
    guard
      SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, SecCSFlags(rawValue: 0), &guest)
        == errSecSuccess,
      let guest,
      SecCodeCheckValidity(guest, SecCSFlags(rawValue: 0), nil) == errSecSuccess
    else { throw UpdateError.launch }
    // Launch Services can hand back a process before it has initialized. Catch
    // early exits, but never swap a slow, still-running app out from under it.
    for _ in 0..<100 {
      if running.isTerminated { throw UpdateError.launch }
      if running.isFinishedLaunching { break }
      try? await Task.sleep(for: .milliseconds(100))
    }
    if running.isTerminated { throw UpdateError.launch }
  }
}
