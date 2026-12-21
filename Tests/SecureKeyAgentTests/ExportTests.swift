// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation
import Testing

@testable import SecureKeyAgent

@Test func exportDestinationChecks() throws {
  let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
  defer { try? FileManager.default.removeItem(at: root) }
  let file = root.appendingPathComponent("export")
  let link = root.appendingPathComponent("link")
  let bytes = Data("test data".utf8)
  try FileManager.default.createSymbolicLink(at: link, withDestinationURL: file)
  for bad in ["", "-", root.path, link.path, file.path + "\nother", "/dev/stdout"] {
    #expect(throws: Failure.self) {
      try SSHExport.withDestination(bad) { _, _ in Issue.record("unexpected authorization") }
    }
  }
  #expect(throws: Failure.self) {
    try SSHExport.withDestination(file.path) { _, _ in throw Failure("Canceled") }
  }
  #expect(!FileManager.default.fileExists(atPath: file.path))
  try SSHExport.withDestination(file.path) { _, save in try bytes.withUnsafeBytes { try save($0) } }
  var attributes = stat()
  #expect(lstat(file.path, &attributes) == 0)
  #expect(attributes.st_mode & 0o777 == 0o600)
  #expect(throws: Failure.self) {
    try SSHExport.withDestination(file.path) { _, _ in Issue.record("Unexpected overwrite") }
  }
  let race = root.appendingPathComponent("race")
  #expect(throws: Failure.self) {
    try SSHExport.withDestination(race.path) { _, save in
      try FileManager.default.createSymbolicLink(at: race, withDestinationURL: file)
      try Data([0]).withUnsafeBytes { try save($0) }
    }
  }
  #expect(try Data(contentsOf: file) == bytes)
}
@Test func exportIsNotSigning() {
  for lang in PromptLanguage.allCases {
    let reason = TouchIDPrompt.export("demo", "SHA256:123456789012345", "/file").reason(lang)
    #expect(
      reason.contains("demo") && reason.contains("SHA256:123456789012") && reason.contains("/file"))
    #expect(reason != TouchIDPrompt.ssh("demo", "SHA256:123456789012345").reason(lang))
  }
}
