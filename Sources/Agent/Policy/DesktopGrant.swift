// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation
import Security

#if canImport(KeyModel)
  import KeyModel
#endif

/// A request from the signed UI may replace the terminal confirmation, never owner authentication.
struct DesktopGrant {
  let fingerprint: String
  let persistent: Bool
  private init(fingerprint: String, persistent: Bool) {
    self.fingerprint = fingerprint
    self.persistent = persistent
  }

  static func verifyParent(of pid: pid_t) throws {
    let app = executable.deletingLastPathComponent().deletingLastPathComponent()
      .deletingLastPathComponent()
    guard app.pathExtension == "app", Bundle(url: app)?.bundleIdentifier == ManagerBuild.identifier,
      let parent = TerminalSession.info(pid)?.kp_eproc.e_ppid, parent > 1,
      try URL(fileURLWithPath: processPath(parent)).resolvingSymlinksInPath().path
        == app.appendingPathComponent("Contents/MacOS/KeyManager").path,
      try ProcessSecurity.inspect(pid: parent).hardened
    else { throw Failure("Open SecureKeyAgent to confirm this change") }
    var code: SecStaticCode?
    guard
      SecStaticCodeCreateWithPath(app as CFURL, SecCSFlags(rawValue: 0), &code) == errSecSuccess,
      let code,
      SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSCheckNestedCode), nil)
        == errSecSuccess,
      TerminalSession.info(pid)?.kp_eproc.e_ppid == parent
    else { throw Failure("Cannot verify SecureKeyAgent") }
  }

  static func apply(_ args: [String]) throws {
    guard args.count == 5, ["temporary", "persistent"].contains(args[3]),
      args[4] == (args[3] == "persistent" ? "AUTO PERSISTENT" : "AUTO TEMPORARY")
    else { throw Failure("Confirmation does not match the requested lifetime") }
    try verifyParent(of: getpid())
    let group = args[0]
    let name = args[1]
    guard
      let entry = try KeyManagerCLI.inventory().keys.first(where: {
        $0.policyGroup == group && $0.policyName == name && $0.fingerprint == args[2]
      }), entry.provider != .enclave, !entry.isRevoked
    else { throw Failure("Key not available for unattended use") }
    let grant = Self(fingerprint: entry.fingerprint, persistent: args[3] == "persistent")
    if group == "job" {
      try require(grant.persistent, "Automation jobs require persistent access")
      try AutomationJob.update(name, enable: true, desktop: grant)
      return
    }
    try PolicyCommand.apply(
      group: group, name: name, level: .auto, persistent: grant.persistent, desktop: grant)
  }
}
