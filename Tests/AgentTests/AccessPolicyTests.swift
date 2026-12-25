// SPDX-License-Identifier: Apache-2.0
import Foundation
import Testing

@testable import SecureKeyAgent

@Test func policyDefaultsAndLevels() throws {
  var rules = AccessPolicy()
  #expect(rules.standard == .session && rules.sshMinutes == 10 && rules.gpgMinutes == 10)
  #expect(AccessLevel.allCases.map(\.rawValue) == ["auto", "session", "always", "deny"])
  #expect(AccessLevel(rawValue: "automatic") == nil)
  #expect(rules.effective("enclave/test") == .always)
  rules.standard = .auto
  #expect(throws: Failure.self) { try rules.validate() }
  rules.standard = .deny
  #expect(throws: Failure.self) { try rules.permit("ssh/name") }
  rules.rules["ssh/exempt"] = KeyRule(level: .always, label: "example")
  try rules.permit("ssh/exempt")
  #expect(rules.effective("ssh/name") == .deny)
  rules.rules["gpg/test"] = KeyRule(level: .auto, label: "test")
  #expect(throws: Failure.self) { try rules.validate() }
}
@Test func relaxingRequiresApproval() throws {
  let base = AccessPolicy()
  var strict = base
  strict.rules["ssh/test"] = KeyRule(level: .deny, label: "test")
  #expect(!strict.requiresConfirmation(from: base))
  #expect(base.requiresConfirmation(from: strict))
  var extended = base
  try extended.adjust(30, ssh: false, gpg: true)
  #expect(extended.requiresConfirmation(from: base))
  #expect(!base.requiresConfirmation(from: extended))
  var deny = base
  deny.standard = .deny
  #expect(base.requiresConfirmation(from: deny))
  #expect(throws: Failure.self) { try extended.adjust(15, ssh: true, gpg: true) }
}
@Test func hybridRestrictions() {
  var rules = AccessPolicy()
  rules.rules["gpg/one"] = KeyRule(level: .always, label: "A", grips: ["a"])
  #expect(rules.gpgLevel(["a", "b"]) == .always)
  rules.standard = .deny
  #expect(rules.gpgLevel(["a", "b"]) == .deny)
  rules.rules["gpg/pair"] = KeyRule(level: .session, label: "AB", grips: ["a", "b"])
  rules.rules["gpg/one"] = KeyRule(level: .deny, label: "A", grips: ["a"])
  #expect(rules.gpgLevel(["a", "b"]) == .deny)
  #expect(throws: Failure.self) { try rules.requireUsable("gpg/pair", grips: ["a", "b"]) }
}
@Test func localizedHelpAndContextualCompletion() {
  #expect(Set(PromptLanguage.allCases.map { Help.render("policy", language: $0) }).count == 5)
  for topic in Help.topics {
    for lang in PromptLanguage.allCases {
      let text = Help.render(topic, language: lang)
      #expect(text.contains("skamgr " + topic))
      #expect(!text.contains("_sign") && !text.contains("automatic"))
    }
  }
  #expect(Completion.options(["policy", "demo", "l0"]) == ["--persistent"])
  #expect(Completion.options(["policy", "demo", "auto"]) == ["--persistent"])
  #expect(!Completion.options(["policy", "default"]).contains("l0"))
  #expect(!Completion.options(["policy", "default"]).contains("auto"))
  #expect(Completion.options(["policy", "timeout"]) == ["1", "2", "5", "10", "30"])
  #expect(Completion.options(["policy", "timeout", "10"]) == ["--ssh", "--gpg"])
}
@Test func mapGPGMetadata() {
  let f = String(repeating: "F", count: 64)
  let a = String(repeating: "A", count: 40)
  let b = String(repeating: "B", count: 40)
  let data = Data("sub:::::::::\nfpr:::::::::\(f):\ngrp:::::::::\(a),\(b):\n".utf8)
  #expect(GPGKey.keys(data) == [GPGKey(fingerprint: f, grips: [a, b])])
}

@Test func grantCommandKeepsListAsAKeyName() throws {
  try SSHIdentity.validateName("list")
  #expect(try TemporaryGrants.requestedKey(TemporaryGrants.grantRequest("list")) == "list")
  #expect(throws: Failure.self) { try TemporaryGrants.requestedKey("list") }
}

@Test func deletingAnIdentityDiscardsItsUnattendedCapability() throws {
  var policy = AccessPolicy()
  let id = "ssh/SHA256:sample"
  let box = Envelope(key: Data([1]), ct: Data([2]), sealedSecret: Data([3]))
  policy.rules[id] = KeyRule(level: .auto, label: "test", signingEnvelope: box)
  try policy.validate()
  policy.retireCapability(id)
  #expect(policy.rules[id] == nil && policy.effective(id) == .session)
  policy.rules[id] = KeyRule(level: .deny, label: "test")
  policy.retireCapability(id)
  #expect(policy.effective(id) == .deny)
}

@Test func refusalHasPriorityForGPGManagement() throws {
  let g = String(repeating: "C", count: 40)
  var request = GPGRequest()
  _ = try request.reply(Data("OK".utf8))
  #expect(throws: Failure.self) { try request.command(Data(("EXPORT_KEY " + g).utf8)) }

  var sign = GPGRequest()
  _ = try sign.reply(Data("OK".utf8))
  try sign.command(Data(("SIGKEY " + g).utf8))
  _ = try sign.reply(Data("OK".utf8))
  try sign.command(Data("PKSIGN".utf8))
  var policy = AccessPolicy()
  policy.rules["gpg/subkey"] = KeyRule(level: .deny, label: "test", grips: [g])
  #expect(throws: Failure.self) { try sign.level(policy) }
}

@Test func completionScriptsHaveNoStateChangingCommands() throws {
  for shell in Completion.shells {
    let script = try Completion.script(shell)
    #expect(script.contains("skamgr _complete"))
    #expect(!script.contains("eval ") && !script.contains("policy set"))
  }
  #expect(throws: UsageError.self) { try Completion.script("unknown") }
}

@Test func fileIdentityKeepsExistingDefaultsUntilOptIn() throws {
  let target = "named/abc"
  var rules = AccessPolicy()
  #expect(rules.effective(target) == .always)
  let initial = rules
  rules.rules[target] = KeyRule(level: .session, label: "test")
  #expect(rules.requiresConfirmation(from: initial))
  #expect(rules.effective(target) == .session)
  rules.rules[target] = KeyRule(level: .auto, label: "test")
  #expect(throws: Failure.self) { try rules.validate() }
  rules.rules[target]?.signingEnvelope = Envelope(
    key: Data([1]), ct: Data([2]), sealedSecret: Data([3]))
  try rules.validate()
  #expect(rules.effective(target) == .auto)
  rules.retireCapability(target)
  #expect(rules.effective(target) == .always)
  #expect(Completion.options(["policy", "demo"]) == ["l0", "l1", "l2", "l3", "--reset"])
}

@Test func gpgPersistentGrantNeedsExactGrips() throws {
  var rules = AccessPolicy()
  let env = Envelope(key: Data([1]), ct: Data([2]), sealedSecret: Data([3]))
  rules.rules["gpg/primary"] = KeyRule(
    level: .auto, label: "test", grips: ["a", "b"], signingEnvelope: env)
  try rules.validate()
  #expect(rules.gpgLevel(["a", "b"]) == .auto)
  #expect(rules.gpgLevel(["b", "a"]) == .always)
  #expect(rules.gpgLevel(["a"]) == .always)
  #expect(rules.gpgLevel(["c"]) == .session)
  rules.rules["gpg/blocked"] = KeyRule(level: .deny, label: "other", grips: ["b"])
  #expect(rules.gpgLevel(["a", "b"]) == .deny)
}
