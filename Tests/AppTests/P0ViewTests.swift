// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel
import Testing

@testable import KeyManager

@Test func portableSheetNeedsMatchingPasswordsAndExactConfirmation() {
  let text = "synthetic passphrase only"
  #expect(
    !BackupMode.save.ready(password: text, repeatValue: "no", confirmation: "EXPORT PORTABLE"))
  #expect(!BackupMode.save.ready(password: text, repeatValue: text, confirmation: ""))
  #expect(!BackupMode.inspect.ready(password: "short", repeatValue: "", confirmation: ""))
  #expect(
    BackupMode.save.ready(password: text, repeatValue: text, confirmation: "EXPORT PORTABLE"))
  #expect(
    !BackupMode.restore.ready(password: text, repeatValue: "", confirmation: "EXPORT PORTABLE"))
  #expect(
    BackupMode.restore.ready(password: text, repeatValue: "", confirmation: "RESTORE BACKUP"))
}

@Test func rotationUsesCompatibleActivePrivateKeysOnly() {
  let old = KeyInfo("gpg:old", .gpg, "o", "RSA", "OLD", ["sign"], "gpg", "session", parent: "P")
  func candidate(parent: String = "P", role: String = "sign", expiry: Int? = nil) -> KeyInfo {
    KeyInfo(
      "gpg:new", .gpg, "n", "ECDSA", "NEW", [role], "gpg", "always", parent: parent, expires: expiry
    )
  }
  #expect(old.acceptsReplacement(candidate()))
  #expect(!old.acceptsReplacement(old))
  #expect(!old.acceptsReplacement(candidate(parent: "Other")))
  #expect(!old.acceptsReplacement(candidate(role: "encr")))
  #expect(!old.acceptsReplacement(candidate(expiry: 1)))
  var next = candidate()
  next.revoked = true
  #expect(!old.acceptsReplacement(next))
  next.revoked = false
  next.hasPrivateMaterial = false
  #expect(!old.acceptsReplacement(next))
  #expect(RotationPlan(old: old).arguments(candidate(), retire: true, input: "RETIRE OLD") == nil)
}

@Test func portableBackupExcludesHardwareAndJobs() {
  for key in [
    KeyInfo("k", .enclave, "k", "ECDSA", "A", ["sign"], "enclave", "always"),
    KeyInfo("f", .ssh, "f", "Ed25519 · FIDO", "B", ["auth"], "named", "session"),
    KeyInfo("j", .ssh, "j", "RSA", "C", ["sign"], "job", "auto"),
  ] {
    #expect(!key.portableSoftware)
  }
}

@MainActor @Test func queuedSheetAfterRotationPresentsOnDismiss() {
  let store = Library()
  let old = KeyInfo("ssh:old", .ssh, "old", "Ed25519", "FP1", ["sign"], "ssh", "session")
  let draft = Draft(provider: .ssh, rotating: old)
  store.nextDraft = draft
  #expect(store.draft == nil)
  store.presentQueuedSheet()
  #expect(store.draft?.id == draft.id)
  #expect(store.nextDraft == nil)
}

@Test func chineseLanguageFallbackRespectsExplicitScriptAndRegion() {
  #expect(ManagerLanguage.resolve(["zh-Hans-TW"]) == .simplified)
  #expect(ManagerLanguage.resolve(["zh-Hant-CN"]) == .traditional)
  #expect(ManagerLanguage.resolve(["zh-TW"]) == .traditional)
  #expect(ManagerLanguage.resolve(["zh-HK"]) == .traditional)
  #expect(ManagerLanguage.resolve(["zh-CN"]) == .simplified)
}
