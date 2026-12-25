// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation
import LocalAuthentication

#if canImport(KeyModel)
  import KeyModel
#endif

enum CLI {
  static func ls(_ args: [String]) throws {
    var json = false
    var plain = false
    var filter: Provider?
    for arg in args {
      switch arg {
      case "--json": json = true
      case "--plain": plain = true
      case "--ssh": filter = .ssh
      case "--gpg": filter = .gpg
      case "--enclave": filter = .enclave
      default:
        throw UsageError("Unknown option '\(arg)'", hint: "Usage: skamgr ls [--json|--plain] [--ssh|--gpg|--enclave]", topic: "ls")
      }
    }
    let inv = try KeyManagerCLI.inventory(live: true)
    if json {
      if let filter {
        let filtered = Inventory(
          keys: inv.keys.filter { $0.provider == filter },
          algorithms: inv.algorithms, warnings: inv.warnings,
          sshMinutes: inv.sshMinutes, gpgMinutes: inv.gpgMinutes, defaultLevel: inv.defaultLevel)
        try KeyManagerCLI.printJSON(filtered)
      } else {
        try KeyManagerCLI.printJSON(inv)
      }
      return
    }
    let keys = filter == nil ? inv.keys : inv.keys.filter { $0.provider == filter }
    let usePlain = plain || isatty(STDOUT_FILENO) == 0
    if keys.isEmpty {
      if !usePlain {
        out(TerminalStyle.dim("No keys found."))
      }
      return
    }
    let rows = keys.map { key -> [String] in
      let policyText = formattedPolicy(key, color: !usePlain && TerminalStyle.stdoutColor)
      let name = key.parent == nil ? key.name : "↳ " + key.name
      return [
        key.provider.rawValue,
        name,
        key.algorithm,
        policyText,
        usePlain ? key.fingerprint : KeySelector.shortFingerprint(key.fingerprint),
      ]
    }
    out(
      TerminalStyle.table(
        headers: ["TYPE", "NAME", "ALGORITHM", "POLICY", "FINGERPRINT"],
        rows: rows,
        plain: usePlain
      ))
  }

  static func formattedPolicy(_ key: KeyInfo, color: Bool) -> String {
    switch key.level {
    case "auto":
      if key.temporaryGrant == true {
        return TerminalStyle.boldYellow("L0 temp", color: color)
      }
      return TerminalStyle.boldRed("L0 persistent", color: color)
    case "session":
      let active = key.sessions?.count ?? 0
      let suffix = active > 0 ? " (\(active) active)" : ""
      return TerminalStyle.cyan("L1 session" + suffix, color: color)
    case "always":
      return TerminalStyle.green("L2 always", color: color)
    case "deny":
      return TerminalStyle.dim("L3 deny", color: color)
    default:
      return key.level
    }
  }

  static func pub(_ args: [String]) throws {
    var raw = false
    var positional: [String] = []
    for arg in args {
      switch arg {
      case "--raw": raw = true
      default:
        if arg.hasPrefix("-") {
          throw UsageError("Unknown option '\(arg)'", hint: "Usage: skamgr pub <key> [--raw]", topic: "pub")
        }
        positional.append(arg)
      }
    }
    guard positional.count == 1 else {
      throw UsageError("Missing key identifier", hint: "Usage: skamgr pub <key> [--raw]", topic: "pub")
    }
    let inv = try KeyManagerCLI.inventory(live: false)
    let entry = try KeySelector.resolve(positional[0], in: inv.keys)
    if !raw && entry.supportsEnclaveSSH {
      let item = try EnclaveKey.read(entry.name)
      out(try EnclaveSSH.publicLine(for: item))
      return
    }
    let bytes = try KeyManagerCLI.exported(entry)
    try require(!bytes.isEmpty, "No public material available")
    try FileHandle.standardOutput.write(contentsOf: bytes)
  }

  struct StatusReport: Encodable {
    let version: String
    let vault: String
    let sshService: String
    let gpgService: String
    let defaultPolicy: String
    let sshTimeoutMinutes: Int
    let gpgTimeoutMinutes: Int
    let keyCount: Int
    let l0Persistent: Int
    let l0Temporary: Int
    let l1ActiveSessions: Int
  }

  static func status(_ args: [String]) throws {
    var json = false
    for arg in args {
      switch arg {
      case "--json": json = true
      default:
        throw UsageError("Unknown option '\(arg)'", hint: "Usage: skamgr status [--json]", topic: "status")
      }
    }
    let inv = try KeyManagerCLI.inventory(live: true)
    let sshState = AgentService.status(.ssh)
    let gpgState = AgentService.status(.gpg)
    let l0Temp = inv.keys.filter { $0.level == "auto" && $0.temporaryGrant == true }.count
    let l0Perm = inv.keys.filter { $0.level == "auto" && $0.temporaryGrant != true }.count
    let sessions = inv.keys.reduce(0) { $0 + ($1.sessions?.count ?? 0) }
    let report = StatusReport(
      version: "\(ManagerBuild.version) (\(ManagerBuild.build))",
      vault: vault.path,
      sshService: sshState,
      gpgService: gpgState,
      defaultPolicy: inv.defaultLevel,
      sshTimeoutMinutes: inv.sshMinutes,
      gpgTimeoutMinutes: inv.gpgMinutes,
      keyCount: inv.keys.count,
      l0Persistent: l0Perm,
      l0Temporary: l0Temp,
      l1ActiveSessions: sessions
    )
    if json {
      try KeyManagerCLI.printJSON(report)
      return
    }
    let c = TerminalStyle.stdoutColor
    func stateBadge(_ state: String) -> String {
      switch state {
      case "running": TerminalStyle.green("● running", color: c)
      case "idle": TerminalStyle.dim("○ stopped", color: c)
      default: TerminalStyle.yellow("◐ \(state)", color: c)
      }
    }
    out(TerminalStyle.bold("SecureKeyAgent \(report.version)", color: c))
    out("")
    out("  SSH Agent    \(stateBadge(sshState))  \(TerminalStyle.dim(vault.appendingPathComponent("agent.sock").path, color: c))")
    out("  GPG Agent    \(stateBadge(gpgState))  \(TerminalStyle.dim(vault.appendingPathComponent("gpg").path, color: c))")
    out("  Default      \(inv.defaultLevel)  (L1: SSH \(inv.sshMinutes)m · GPG \(inv.gpgMinutes)m)")
    out("  Keys         \(inv.keys.count) total · L0 persistent: \(l0Perm) · L0 temp: \(l0Temp) · L1 active: \(sessions)")
  }

  static func lock(_ args: [String]) throws {
    guard args.count <= 1 else {
      throw UsageError("Too many arguments", hint: "Usage: skamgr lock [all|ssh|gpg]", topic: "lock")
    }
    let scope = args.first?.lowercased() ?? "all"
    switch scope {
    case "all":
      try SigningWindow.revoke()
      try GPGSettings.revoke()
    case "ssh":
      try SigningWindow.revoke()
    case "gpg":
      try GPGSettings.revoke()
    default:
      throw UsageError("Unknown lock scope '\(scope)'", hint: "Usage: skamgr lock [all|ssh|gpg]", topic: "lock")
    }
  }

  static func doctor(_ args: [String]) throws {
    if args == ["--json"] {
      try KeyManagerCLI.printJSON(try ProcessSecurity.collectHealth())
      return
    }
    if args == ["--vault-path"] {
      out(vault.path)
      return
    }
    if args == ["--security-only"] {
      try ProcessSecurity.report()
      return
    }
    if args == ["--probe"] {
      try check(false)
      return
    }
    if args == ["--check"] {
      try check(true)
      return
    }
    guard args.isEmpty else {
      throw UsageError(
        "Unknown option '\(args[0])'",
        hint: "Usage: skamgr doctor [--json|--probe|--check|--vault-path|--security-only]",
        topic: "doctor")
    }
    let c = TerminalStyle.stdoutColor
    out(TerminalStyle.bold("SecureKeyAgent Doctor · \(ManagerBuild.version) (\(ManagerBuild.build))", color: c))
    out("Vault: " + vault.path)
    out("")
    try ProcessSecurity.report()
    let health = try ProcessSecurity.collectHealth()
    out("")
    if let sip = health.sipEnabled {
      out("SIP: " + (sip ? "enabled" : "disabled"))
    }
    if let fv = health.fileVaultEnabled {
      out("FileVault: " + (fv ? "enabled" : "disabled"))
    }
    out(
      "Post-quantum Keychain storage: SSH \(health.keychainSSHCount) sealed"
        + (health.legacyDiskSSHCount > 0 ? " (\(health.legacyDiskSSHCount) legacy disk)" : "")
        + " · GPG \(health.keychainGPGCount) sealed"
        + " · Enclave \(health.enclaveCount)")
    if health.legacyDiskSSHCount > 0 {
      out("Tip: run 'skamgr ssh migrate --all' to move legacy named SSH keys into Apple Keychain.")
    }
    out("")
    try OwnerAuthentication.status()
  }

  static func enclave(_ args: [String]) throws {
    guard let sub = args.first else {
      throw UsageError("Missing enclave subcommand", hint: "Usage: skamgr enclave <new|check|sign|verify> ...", topic: "enclave")
    }
    switch sub {
    case "new" where args.count == 3:
      try EnclaveKey.create(args[1], algorithm: args[2])
      VaultNotifier.post()
      out("enclave:" + args[1])
    case "check" where args.count == 2:
      let inv = try KeyManagerCLI.inventory(live: false)
      let entry = try KeySelector.resolve(args[1], in: inv.keys)
      if entry.protection == "enclave" {
        let item = try EnclaveKey.read(entry.name)
        try item.approved { try item.check(ctx: $0) }
      } else if entry.protection == "ssh" {
        let record = try SSHKeychain.read(entry.name)
        try record.withOpenedKey(for: .sign(nil)) { bytes in
          try PrivateAgent.withKey(bytes, wipeAfterWrite: true) { socket in
            try socket.sendPacket(Data([11]))
            let reply = try socket.packet()
            try require(
              reply.starts(with: Data([12, 0, 0, 0, 1]) + SSHFrame.field(record.identity.blob)),
              "Key does not match Keychain record")
          }
        }
      } else if entry.protection == "named" {
        let id = try NamedSSH.read(entry.name)
        try NamedSSH.withKey(id) { socket in
          try socket.sendPacket(Data([11]))
          let reply = try socket.packet()
          try require(
            reply.starts(with: Data([12, 0, 0, 0, 1]) + SSHFrame.field(id.blob)),
            "Key does not match public file")
        }
      } else {
        throw Failure("Key check unavailable for \(entry.id)")
      }
      out("OK")
    case "sign" where args.count == 4, "verify" where args.count == 4:
      let target = args[1]
      let input = try readBoundedFile(URL(fileURLWithPath: args[2]))
      let sigURL = URL(fileURLWithPath: args[3])
      let name = target.hasPrefix("enclave:") ? String(target.dropFirst(8)) : target
      let item = try EnclaveKey.read(name)
      if sub == "sign" {
        try SSHExport.withDestination(sigURL.path) { _, write in
          let sig = try item.approved(file: input) { try item.sign(input, ctx: $0) }
          try item.verify(sig, message: input)
          try sig.withUnsafeBytes(write)
        }
      } else {
        try item.verify(try readBoundedFile(sigURL, limit: 65536), message: input)
      }
      out("OK")
    default:
      throw UsageError("Invalid arguments for 'enclave \(sub)'", topic: "enclave")
    }
  }
}
