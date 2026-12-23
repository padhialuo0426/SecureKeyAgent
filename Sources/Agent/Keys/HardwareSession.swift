// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation
import LocalAuthentication

/// A single GUI-owned pipe and one LAContext per device key. No authentication
/// state is serialized. The hardware ACL always has the final say.
enum HardwareSession {
  static func item(_ id: String, fingerprint: String) throws -> EnclaveKey {
    let key: EnclaveKey
    if id == "native:signing" {
      try regular(SecureEnclaveSigner.handle)
      key = EnclaveKey(
        name: "signing", algorithm: "mldsa87",
        handle: try Data(contentsOf: SecureEnclaveSigner.handle),
        publicBytes: try Data(contentsOf: SecureEnclaveSigner.publicKey))
    } else {
      try require(id.hasPrefix("enclave:"), "Not a hardware key")
      key = try EnclaveKey.read(String(id.dropFirst(8)))
    }
    try require(
      KeyManagerCLI.fingerprint(key.publicBytes) == fingerprint, "Hardware identity changed")
    return key
  }

  static func run(_ args: [String]) throws {
    try DesktopGrant.verifyParent(of: getpid())
    guard args.count == 4 else { throw Failure("Invalid device request") }
    let id = args[0]
    let fingerprint = args[1]
    let mode = args[2]
    let key = try item(id, fingerprint: fingerprint)
    let target = id == "native:signing" ? "native/signing" : key.target
    let rules = try PolicyStore.load()
    try rules.permit(target)
    let resume = mode == "resume"
    if resume {
      try require(
        rules.effective(target) == .auto && rules.rules[target]?.label == fingerprint,
        "Authorization changed")
    } else {
      try require(
        (mode == "temporary" && args[3] == "AUTO TEMPORARY")
          || (mode == "persistent" && args[3] == "AUTO PERSISTENT"), "Confirmation mismatch")
    }
    let ctx = LAContext()
    defer { ctx.invalidate() }
    ctx.touchIDAuthenticationAllowableReuseDuration = 0
    let reason = PromptLanguage.current.text(
      "authorize hardware key in this app", "允许在本应用内复用硬件密钥认证", "允許在此應用程式重用硬體金鑰認證",
      "このアプリでハードウェア鍵を承認", "이 앱에서 하드웨어 키 승인")
    ctx.localizedReason = "L0 · " + reason + " · " + mode + " · " + key.name + " · " + fingerprint
    try key.check(ctx: ctx)
    try PolicyStore.check(rules)
    if mode == "persistent" {
      try PolicyStore.change("L0 · " + fingerprint, verifiedByKey: true) { state in
        try require(state == rules, "Policy changed during approval")
        state.rules[target] = KeyRule(level: .auto, label: fingerprint)
      }
    }
    let snapshot = try PolicyStore.load()
    if mode == "temporary" {
      try require(snapshot == rules, "Policy changed")
    } else {
      try require(
        snapshot.effective(target) == .auto && snapshot.rules[target]?.label == fingerprint,
        "Policy changed")
    }
    func validate() throws {
      try DesktopGrant.verifyParent(of: getpid())
      try PolicyStore.check(snapshot)
      try require(item(id, fingerprint: fingerprint).handle == key.handle, "Hardware key changed")
    }
    try validate()
    if !resume { ActivityLog.record(.policy, success: true, key: fingerprint) }
    out("OK")
    while let line = readLine() {
      try validate()
      let command = try JSONDecoder().decode([String].self, from: Data(line.utf8))
      if command == ["check"] {
        try key.check(ctx: ctx)
      } else if command.count == 3, command[0] == "sign" {
        try ActivityLog.track(.deviceSign, key: fingerprint) {
          let input = try Data(contentsOf: URL(fileURLWithPath: command[1]))
          let output = URL(fileURLWithPath: command[2])
          try require(!fm.fileExists(atPath: output.path), "Refusing to overwrite signature")
          ctx.localizedReason = TouchIDPrompt.file(input.count, KeyManagerCLI.fingerprint(input))
            .reason()
          let sig = try key.sign(input, ctx: ctx)
          try key.verify(sig, message: input)
          try validate()
          try sig.write(to: output, options: .withoutOverwriting)
        }
      } else if command != ["status"] {
        throw Failure("Unknown hardware operation")
      }
      try validate()
      out("OK")
    }
  }
}
