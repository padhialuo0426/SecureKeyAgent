// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

struct GPGKey: Equatable {
  let fingerprint: String
  let grips: [String]
  var revoked = false
  var target: String { "gpg/" + fingerprint }
  static func keys(_ data: Data) -> [GPGKey] {
    var result = [GPGKey]()
    var fingerprint: String?
    var revoked = false
    var parentRevoked = false
    for line in String(decoding: data, as: UTF8.self).split(separator: "\n") {
      let cols = line.split(separator: ":", omittingEmptySubsequences: false)
      if ["pub", "sub", "sec", "ssb"].contains(cols[0]) {
        fingerprint = nil
        let invalid = cols.count > 1 && cols[1] == "r"
        if cols[0] == "pub" || cols[0] == "sec" { parentRevoked = invalid }
        revoked = parentRevoked || invalid
      }
      guard cols.count > 9 else { continue }
      let value = String(cols[9]).uppercased()
      if cols[0] == "fpr", [40, 64].contains(value.count), value.allSatisfy(\.isHexDigit) {
        fingerprint = value
      }
      if cols[0] == "grp", let fp = fingerprint {
        let grips = value.split(whereSeparator: { !$0.isHexDigit }).map(String.init)
        if (1...2).contains(grips.count), grips.allSatisfy({ $0.count == 40 }) {
          result.append(Self(fingerprint: fp, grips: grips, revoked: revoked))
        }
        fingerprint = nil
      }
    }
    return result
  }
  static func list() throws -> [Self] {
    guard fm.fileExists(atPath: gpgHome.appendingPathComponent("pubring.kbx").path) else {
      return []
    }
    return keys(
      try ManagedGPG.publicData([
        "--with-colons", "--with-keygrip", "--list-options", "show-unusable-subkeys", "--list-keys",
      ]))
  }
  static func resolve(_ fp: String) throws -> Self {
    let matches = try list().filter { $0.fingerprint == fp.uppercased() }
    guard matches.count == 1 else { throw Failure("Use a full GPG primary or subkey fingerprint") }
    return matches[0]
  }
}

enum PolicyCommand {
  static func list(_ args: [String] = []) throws {
    var plain = false
    for arg in args {
      switch arg {
      case "--plain": plain = true
      default:
        throw UsageError("Unknown option '\(arg)'", hint: "Usage: skamgr policy [ls] [--plain]", topic: "policy")
      }
    }
    let inv = try KeyManagerCLI.inventory(live: true)
    let usePlain = plain || isatty(STDOUT_FILENO) == 0
    if !usePlain {
      let c = TerminalStyle.stdoutColor
      out(
        TerminalStyle.bold("Default", color: c) + "  \(inv.defaultLevel)  "
          + TerminalStyle.dim("·  L1 timeout: SSH \(inv.sshMinutes)m · GPG \(inv.gpgMinutes)m", color: c))
      out("")
    }
    let rows = inv.keys.map { key -> [String] in
      let name = key.parent == nil ? key.name : "↳ " + key.name
      return [
        key.provider.rawValue,
        name,
        CLI.formattedPolicy(key, color: !usePlain && TerminalStyle.stdoutColor),
        usePlain ? key.fingerprint : KeySelector.shortFingerprint(key.fingerprint),
      ]
    }
    if rows.isEmpty {
      if !usePlain { out(TerminalStyle.dim("No keys found.")) }
      return
    }
    out(
      TerminalStyle.table(
        headers: ["TYPE", "NAME", "POLICY", "FINGERPRINT"],
        rows: rows,
        plain: usePlain
      ))
  }

  static func main(_ args: [String], desktop: DesktopGrant? = nil) throws {
    guard let first = args.first else {
      return try list()
    }
    switch first {
    case "ls", "list":
      return try list(Array(args.dropFirst()))
    case "default":
      let rest = Array(args.dropFirst())
      if rest.isEmpty {
        out(try PolicyStore.load().standard.label)
        return
      }
      guard rest.count == 1, let next = KeySelector.parseLevel(rest[0]), next != .auto else {
        throw UsageError(
          "Default policy must be l1 (session), l2 (always), or l3 (deny)",
          hint: "Example: skamgr policy default l1",
          topic: "policy")
      }
      try PolicyStore.change("default → " + next.label) { $0.standard = next }
      out("Default · " + next.label)
      return
    case "timeout":
      var minutes: String?
      var ssh = false
      var gpg = false
      for arg in args.dropFirst() {
        switch arg {
        case "--ssh": ssh = true
        case "--gpg": gpg = true
        default:
          if arg.hasPrefix("-") {
            throw UsageError("Unknown option '\(arg)'", hint: "Usage: skamgr policy timeout [1|2|5|10|30] [--ssh|--gpg]", topic: "policy")
          }
          guard minutes == nil else {
            throw UsageError("Unexpected argument '\(arg)'", hint: "Usage: skamgr policy timeout [1|2|5|10|30] [--ssh|--gpg]", topic: "policy")
          }
          minutes = arg
        }
      }
      if !ssh && !gpg {
        ssh = true
        gpg = true
      }
      return try PolicyStore.duration(minutes, ssh: ssh, gpg: gpg)
    default:
      break
    }

    // Short form:
    //   skamgr policy <key> <l0|l1|l2|l3> [--persistent]
    //   skamgr policy <key> --reset
    guard args.count >= 2 else {
      throw UsageError(
        "Missing policy level or flag",
        hint: "Example: skamgr policy \(first) l2  or  skamgr policy \(first) --reset",
        topic: "policy")
    }
    let keyQuery = first
    var reset = false
    var persistent = false
    var levelArg: String?
    for arg in args.dropFirst() {
      switch arg {
      case "--reset": reset = true
      case "--persistent": persistent = true
      default:
        if arg.hasPrefix("-") {
          throw UsageError("Unknown option '\(arg)'", hint: "Usage: skamgr policy <key> <l0|l1|l2|l3> [--persistent] | --reset", topic: "policy")
        }
        guard levelArg == nil else {
          throw UsageError("Unexpected argument '\(arg)'", hint: "Usage: skamgr policy <key> <l0|l1|l2|l3> [--persistent]", topic: "policy")
        }
        levelArg = arg
      }
    }
    if reset {
      guard levelArg == nil && !persistent else {
        throw UsageError("--reset cannot be combined with a policy level", topic: "policy")
      }
    } else {
      guard let rawLevel = levelArg, let parsed = KeySelector.parseLevel(rawLevel) else {
        throw UsageError(
          "Unknown policy level '\(levelArg ?? "")' (use l0, l1, l2, or l3)",
          hint: "Example: skamgr policy \(keyQuery) l2",
          topic: "policy")
      }
      if persistent && parsed != .auto {
        throw UsageError("--persistent is only valid with l0 (auto)", topic: "policy")
      }
    }

    let inv = try KeyManagerCLI.inventory(live: false)
    let entry = try KeySelector.resolve(keyQuery, in: inv.keys)
    guard let group = entry.policyGroup, let name = entry.policyName else {
      throw Failure("Policy cannot be changed for \(entry.id)")
    }
    let level = reset ? nil : levelArg.flatMap(KeySelector.parseLevel)
    try apply(group: group, name: name, level: level, persistent: persistent, desktop: desktop)
  }

  static func apply(
    group kind: String,
    name: String,
    level: AccessLevel?,
    persistent: Bool,
    desktop: DesktopGrant? = nil
  ) throws {
    let reset = level == nil
    var target: String
    var grips = [String]()
    var record: SSHRecord?
    var gpgRecord: GPGRecord?
    var protectedKey: ProtectedIdentity?
    var selector = name
    var display = name
    var fingerprint = name

    switch kind {
    case "ssh":
      let r = try SSHKeychain.read(name)
      target = r.identity.target
      record = r
      fingerprint = r.identity.fingerprint
    case "gpg":
      let k = try GPGKey.resolve(name)
      target = k.target
      grips = k.grips
      if level == .auto {
        try require(!k.revoked, "Revoked GPG key")
        guard let sealed = GPGKeychain.find(grips: k.grips) else {
          throw Failure("No local GPG private key in Apple Keychain")
        }
        gpgRecord = sealed
      }
    case "named":
      let id = try NamedSSH.read(name)
      target = "named/" + id.fingerprint
      selector = "named:" + name
      display = name + " " + id.fingerprint
      fingerprint = id.fingerprint
      if level == .auto { protectedKey = try .namedSSH(id) }
    case "enclave":
      try require(
        reset || level == .always || level == .deny,
        "This Secure Enclave key requires user presence (use l2 or l3)")
      target = try EnclaveKey.read(name).target
    default:
      throw Failure("Unknown policy target")
    }

    if level == .auto {
      let rules = try PolicyStore.load()
      try rules.requireUsable(target, grips: grips)
      if let desktop {
        try require(desktop.fingerprint == fingerprint, "Key changed")
      }
    }

    if level == .auto && !persistent {
      let rules = try PolicyStore.load()
      try require(
        rules.effective(target) != .auto,
        "Already persistent; run 'skamgr policy \(name) --reset' before using temporary L0")
      try PolicyConsent.warning(display + " " + target, persistent: false, desktop: desktop)
      if desktop == nil { TerminalStyle.notifyHardwareApprovalIfInteractive() }
      let expected = kind == "gpg" ? grips.joined(separator: "+") : target
      let response = try TemporaryGrants.request(
        kind == "gpg", TemporaryGrants.grantRequest(selector))
      try require(response == expected, "Grant confirmation mismatch")
      out(target + " · L0 auto temporary")
      return
    }

    if level == .auto {
      let consentTarget: String
      if let record {
        consentTarget = record.identity.name + " " + record.identity.fingerprint
      } else if let gpgRecord {
        consentTarget = "GPG " + gpgRecord.fingerprint
      } else if let protectedKey, protectedKey.target == target {
        consentTarget = display
      } else {
        throw Failure("Unattended use not available")
      }
      try PolicyConsent.warning(consentTarget, persistent: true, desktop: desktop)
      let promptText = Automation.prompt(consentTarget, persistent: true)
      try withSharedAuth(promptText) { sharedCtx in
        try PolicyStore.change(
          target + " → auto", verifiedByKey: true, authContext: sharedCtx
        ) { state in
          try state.requireUsable(target, grips: grips)
          let envelope: Envelope
          if let record {
            envelope = try Automation.persistent(
              record, desktop: desktop, context: sharedCtx, warned: true)
          } else if let gpgRecord {
            envelope = try Automation.persistent(
              gpgRecord, desktop: desktop, context: sharedCtx, warned: true)
          } else if let protectedKey, protectedKey.target == target {
            let material = try protectedKey.authorizeUse(label: display, context: sharedCtx)
            envelope = try Automation.wrap(material, binding: protectedKey.binding)
          } else {
            throw Failure("Unattended use not available")
          }
          state.rules[target] = KeyRule(
            level: .auto, label: name, grips: grips, signingEnvelope: envelope)
        }
      }
    } else {
      try PolicyStore.change(target + " → " + (level?.label ?? "inherit")) { state in
        if let level {
          state.rules[target] = KeyRule(level: level, label: name, grips: grips)
        } else {
          state.rules.removeValue(forKey: target)
        }
        state.revision = UUID()
      }
    }
    let updated = try PolicyStore.load()
    let actual = grips.isEmpty ? updated.effective(target) : updated.gpgLevel(grips)
    out(target + " · " + actual.label + (actual == .auto ? " persistent" : ""))
  }
}
