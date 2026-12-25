// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel
import Testing

@testable import SecureKeyAgent

@Test func topLevelHelpIsCompactAndProgressive() {
  for lang in PromptLanguage.allCases {
    let text = Help.render(nil, language: lang)
    let lines = text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)
    #expect(lines.count <= 28, "Top-level help too verbose (\(lines.count) lines)")
    #expect(text.contains("skamgr <command>"))
    #expect(!text.contains("ska "))
    #expect(!text.contains("secure-key-agent "))
  }
  for topic in Help.topics {
    let text = Help.render(topic)
    #expect(text.contains("skamgr \(topic)"))
    #expect(!text.contains("serve-local"))
    #expect(!text.contains("ssh job"))
  }
}

@Test func keySelectorResolvesExactIdFingerprintNameAndRejectsAmbiguity() throws {
  let fp1 = "SHA256:abcdef1234567890"
  let fp2 = "SHA256:1122334455667788"
  let gpgFP = String(repeating: "A", count: 32) + "DEADBEEF"
  let keys = [
    KeyInfo("ssh:work", .ssh, "work", "Ed25519", fp1, ["sign", "auth"], "ssh", "session"),
    KeyInfo("named:work", .ssh, "work", "RSA", fp2, ["sign", "auth"], "named", "always"),
    KeyInfo("enclave:hw_ssh", .enclave, "hw_ssh", "P-256 · ECDSA", "SHA256:enclave999999", ["sign"], "enclave", "always"),
    KeyInfo("gpg:" + gpgFP, .gpg, "Alice <a@b.c>", "Brainpool P-512", gpgFP, ["cert", "sign"], "gpg", "session"),
  ]

  // Exact ID
  #expect(try KeySelector.resolve("ssh:work", in: keys).id == "ssh:work")
  #expect(try KeySelector.resolve("named:work", in: keys).id == "named:work")

  // Unique name
  #expect(try KeySelector.resolve("hw_ssh", in: keys).id == "enclave:hw_ssh")

  // Ambiguous duplicate name must fail safely
  #expect(throws: Failure.self) { _ = try KeySelector.resolve("work", in: keys) }

  // Fingerprint suffix (case-insensitive)
  #expect(try KeySelector.resolve("deadbeef", in: keys).id == "gpg:" + gpgFP)
  #expect(try KeySelector.resolve("34567890", in: keys).id == "ssh:work")

  // Policy level aliases
  #expect(KeySelector.parseLevel("l0") == .auto)
  #expect(KeySelector.parseLevel("AUTO") == .auto)
  #expect(KeySelector.parseLevel("L1") == .session)
  #expect(KeySelector.parseLevel("l2") == .always)
  #expect(KeySelector.parseLevel("l3") == .deny)
  #expect(KeySelector.parseLevel("unknown") == nil)
}

@Test func terminalStyleL0WarningBoxAndTablesRespectNoColor() {
  let plainTemp = TerminalStyle.l0WarningBox(target: "id_ecdsa", persistent: false, color: false)
  #expect(!plainTemp.contains("\u{001B}["))
  #expect(plainTemp.contains("id_ecdsa"))
  #expect(plainTemp.contains("skamgr lock"))

  let coloredPerm = TerminalStyle.l0WarningBox(target: "id_ecdsa", persistent: true, color: true)
  #expect(coloredPerm.contains("\u{001B}["))
  #expect(coloredPerm.contains("id_ecdsa"))

  let tsv = TerminalStyle.table(
    headers: ["TYPE", "NAME"],
    rows: [["ssh", "id_ecdsa"]],
    plain: true,
    color: false
  )
  #expect(tsv == "ssh\tid_ecdsa")

  let aligned = TerminalStyle.table(
    headers: ["TYPE", "NAME"],
    rows: [["ssh", "id_ecdsa"]],
    plain: false,
    color: false
  )
  #expect(aligned.contains("TYPE"))
  #expect(aligned.contains("id_ecdsa"))
}
