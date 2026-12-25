// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation
import KeyModel
import Testing

@testable import KeyManager

private func makeTempHome() throws -> URL {
  let dir = FileManager.default.temporaryDirectory
    .appendingPathComponent("ska-shell-test-\(UUID().uuidString)", isDirectory: true)
  try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
  return dir
}

@Test func shellIntegrationEmptyAndExistingZshRoundTrip() throws {
  let home = try makeTempHome()
  defer { try? FileManager.default.removeItem(at: home) }
  let helpers = URL(fileURLWithPath: "/Applications/SecureKeyAgent.app/Contents/Helpers")

  // Empty home starts unconfigured.
  let initial = ShellIntegration.inspect(shell: .zsh, home: home, helpersFolder: helpers)
  #expect(initial.state == .notConfigured)
  #expect(initial.manualConflicts.isEmpty)
  #expect(initial.completionState == .notConfigured)

  // Install into empty ~/.zshenv.
  try ShellIntegration.installEnv(shell: .zsh, home: home, helpersFolder: helpers)
  let afterFirst = ShellIntegration.inspect(shell: .zsh, home: home, helpersFolder: helpers)
  #expect(afterFirst.state == .configured)
  #expect(afterFirst.manualConflicts.isEmpty)

  // Idempotent second install does not duplicate markers.
  try ShellIntegration.installEnv(shell: .zsh, home: home, helpersFolder: helpers)
  let zshenv = home.appendingPathComponent(".zshenv")
  let content = try String(contentsOf: zshenv, encoding: .utf8)
  #expect(content.components(separatedBy: ShellIntegration.envStart).count == 2)
  #expect(content.components(separatedBy: ShellIntegration.envEnd).count == 2)

  // Outdated detection when app moves to another path.
  let moved = URL(fileURLWithPath: "/Users/test/Apps/Mac's Keys.app/Contents/Helpers")
  let outdated = ShellIntegration.inspect(shell: .zsh, home: home, helpersFolder: moved)
  #expect(outdated.state == .outdated)
  try ShellIntegration.installEnv(shell: .zsh, home: home, helpersFolder: moved)
  let updatedContent = try String(contentsOf: zshenv, encoding: .utf8)
  #expect(updatedContent.contains("Mac'\\''s Keys.app/Contents/Helpers"))
  #expect(
    ShellIntegration.inspect(shell: .zsh, home: home, helpersFolder: moved).state == .configured)

  // Preserve surrounding user content and permissions on install and clean removal.
  let original = "# My env\nexport EDITOR=vim\n"
  try original.write(to: zshenv, atomically: true, encoding: .utf8)
  chmod(zshenv.path, 0o600)

  try ShellIntegration.installEnv(shell: .zsh, home: home, helpersFolder: helpers)
  var st = stat()
  #expect(lstat(zshenv.path, &st) == 0)
  #expect((st.st_mode & 0o777) == 0o600)

  try ShellIntegration.removeEnv(shell: .zsh, home: home)
  let restored = try String(contentsOf: zshenv, encoding: .utf8)
  #expect(restored == original)
  #expect(
    ShellIntegration.inspect(shell: .zsh, home: home, helpersFolder: helpers).state
      == .notConfigured)
}

@Test func shellIntegrationRefusesSymlinkFilesAndParents() throws {
  let home = try makeTempHome()
  defer { try? FileManager.default.removeItem(at: home) }
  let helpers = URL(fileURLWithPath: "/Applications/SecureKeyAgent.app/Contents/Helpers")

  // Symlinked ~/.zshenv (dotfiles manager).
  let realTarget = home.appendingPathComponent("dotfiles-zshenv")
  try "export FOO=bar\n".write(to: realTarget, atomically: true, encoding: .utf8)
  let link = home.appendingPathComponent(".zshenv")
  try FileManager.default.createSymbolicLink(at: link, withDestinationURL: realTarget)

  let status = ShellIntegration.inspect(shell: .zsh, home: home, helpersFolder: helpers)
  if case .symlinkBlocked = status.state {
  } else {
    Issue.record("Expected symlinkBlocked for symlinked .zshenv, got \(status.state)")
  }
  #expect(throws: ShellIntegrationError.self) {
    try ShellIntegration.installEnv(shell: .zsh, home: home, helpersFolder: helpers)
  }
  #expect(throws: ShellIntegrationError.self) {
    try ShellIntegration.removeEnv(shell: .zsh, home: home)
  }
  // Original dotfiles target must stay completely untouched.
  #expect(try String(contentsOf: realTarget, encoding: .utf8) == "export FOO=bar\n")

  // Symlinked parent directory (.config) for fish must also be rejected.
  let realConfig = home.appendingPathComponent("dotfiles-config")
  try FileManager.default.createDirectory(at: realConfig, withIntermediateDirectories: true)
  try FileManager.default.createSymbolicLink(
    at: home.appendingPathComponent(".config"), withDestinationURL: realConfig)
  let fishStatus = ShellIntegration.inspect(shell: .fish, home: home, helpersFolder: helpers)
  if case .symlinkBlocked = fishStatus.state {
  } else {
    Issue.record("Expected symlinkBlocked for symlinked .config parent, got \(fishStatus.state)")
  }
  #expect(throws: ShellIntegrationError.self) {
    try ShellIntegration.installEnv(shell: .fish, home: home, helpersFolder: helpers)
  }
}

@Test func shellIntegrationDetectsManualConflictsAndSupportsBashFishZshCompletion() throws {
  let home = try makeTempHome()
  defer { try? FileManager.default.removeItem(at: home) }
  let helpers = URL(fileURLWithPath: "/Applications/SecureKeyAgent.app/Contents/Helpers")

  // Commented lines should not trigger conflicts; active assignments outside block should.
  let zshenv = home.appendingPathComponent(".zshenv")
  try """
    # export SSH_AUTH_SOCK="/tmp/commented.sock"
    export SSH_AUTH_SOCK="/tmp/other.sock"
    """.write(to: zshenv, atomically: true, encoding: .utf8)

  try ShellIntegration.installEnv(shell: .zsh, home: home, helpersFolder: helpers)
  let zshStatus = ShellIntegration.inspect(shell: .zsh, home: home, helpersFolder: helpers)
  #expect(zshStatus.state == .configured)
  #expect(zshStatus.manualConflicts == ["SSH_AUTH_SOCK"])

  // Zsh completion round-trip.
  try ShellIntegration.installCompletion(shell: .zsh, home: home)
  #expect(
    ShellIntegration.inspect(shell: .zsh, home: home, helpersFolder: helpers).completionState
      == .configured)
  let zshrc = try String(contentsOf: home.appendingPathComponent(".zshrc"), encoding: .utf8)
  #expect(zshrc.contains("skamgr completion zsh"))
  try ShellIntegration.removeCompletion(shell: .zsh, home: home)
  #expect(
    ShellIntegration.inspect(shell: .zsh, home: home, helpersFolder: helpers).completionState
      == .notConfigured)

  // Bash profile syntax.
  try ShellIntegration.installEnv(shell: .bash, home: home, helpersFolder: helpers)
  let bashProfile = try String(
    contentsOf: home.appendingPathComponent(".bash_profile"), encoding: .utf8)
  #expect(bashProfile.contains("export PATH='\(helpers.path)':\"$PATH\""))
  #expect(bashProfile.contains("export SSH_AUTH_SOCK="))

  // Fish syntax + deletes empty ska.fish on remove.
  try ShellIntegration.installEnv(shell: .fish, home: home, helpersFolder: helpers)
  let fishFile = home.appendingPathComponent(".config/fish/conf.d/ska.fish")
  let fishContent = try String(contentsOf: fishFile, encoding: .utf8)
  #expect(fishContent.contains("fish_add_path '\(helpers.path)'"))
  #expect(fishContent.contains("set -gx SSH_AUTH_SOCK"))
  #expect(fishContent.contains("set -gx GNUPGHOME"))
  try ShellIntegration.removeEnv(shell: .fish, home: home)
  #expect(!FileManager.default.fileExists(atPath: fishFile.path))
}
