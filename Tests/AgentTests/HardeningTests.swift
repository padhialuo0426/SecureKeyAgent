import Darwin
// SPDX-License-Identifier: Apache-2.0
import Foundation
import Testing

@testable import SecureKeyAgent

@Test func denyUnclassifiedPinentry() {
  #expect(throws: (any Error).self) { try GPGPinentry.request() }
}
@Test func checkOutputDescriptor() throws {
  let p = Pipe()
  try GPGPinentry.verifyPipe(p.fileHandleForWriting.fileDescriptor)
  #expect(throws: Failure.self) {
    try GPGPinentry.verifyPipe(p.fileHandleForReading.fileDescriptor)
  }
  #expect(throws: Failure.self) { try GPGPinentry.verifyPipe(FileHandle.nullDevice.fileDescriptor) }
  var pair = [Int32](repeating: 0, count: 2)
  try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
  defer {
    close(pair[0])
    close(pair[1])
  }
  _ = try GPGPinentry.transfer(
    pair[0], sending: true, outputFD: p.fileHandleForWriting.fileDescriptor)
  let received = try GPGPinentry.transfer(pair[1], sending: false)
  defer { close(received) }
  #expect(fcntl(received, F_GETFD) & FD_CLOEXEC != 0)
  try GPGPinentry.verifyPipe(received)
  #expect(throws: Failure.self) { try GPGPinentry.verifyPipe(pair[0]) }
}
@Test func requirePrivateQueueAndDetachment() throws {
  let dir = URL(fileURLWithPath: "/tmp/ska-unit-" + UUID().uuidString)
  try secureDirectory(dir)
  defer { try? FileManager.default.removeItem(at: dir) }
  let name = dir.appendingPathComponent("test").path
  let server = try PrivateAgent.listener(name)
  #expect(throws: Failure.self) { try PrivateAgent.checkQueue(server.fd) }
  let channel = try AgentSocket()
  try channel.attach(name, listening: false)
  try #require(unlink(name) == 0)
  try PrivateAgent.checkQueue(server.fd)
  #expect(!FileManager.default.fileExists(atPath: name))
  #expect(try PeerIdentity(channel.fd).pid == getpid())
}
@Test func configurationRollbackDoesNotRestoreApproval() throws {
  let dir = URL(fileURLWithPath: "/tmp/ska-policy-" + UUID().uuidString)
  try secureDirectory(dir)
  defer { try? FileManager.default.removeItem(at: dir) }
  let path = dir.appendingPathComponent("config")
  let original = try SigningWindow(minutes: 10)
  try PolicyFile.write(original, to: path)
  let first = try #require(SigningWindow.current(at: path))
  try PolicyFile.write(SigningWindow(minutes: 10), to: path)
  try PolicyFile.write(original, to: path)
  let next = try #require(SigningWindow.current(at: path))
  #expect(first.revision == next.revision)
  #expect(first != next)
  try #require(chmod(path.path, 0o644) == 0)
  #expect(SigningWindow.current(at: path) == nil)
  try #require(chmod(path.path, 0o600) == 0)
  let link = dir.appendingPathComponent("link")
  try FileManager.default.createSymbolicLink(at: link, withDestinationURL: path)
  #expect(SigningWindow.current(at: link) == nil)
}
@Test func boundedRetryOnlyOnExpiry() throws {
  var attempts = 0
  let value = try SigningRetry.run { n in
    attempts += 1
    return Data([n == 0 ? 255 : 14])
  }
  #expect(value == Data([14]) && attempts == 2)
  attempts = 0
  #expect(throws: Failure.self) {
    try SigningRetry.run { _ in
      attempts += 1
      return Data([255])
    }
  }
  #expect(attempts == 2)
  attempts = 0
  #expect(throws: Failure.self) {
    try SigningRetry.run { _ in
      attempts += 1
      return Data([5])
    }
  }
  #expect(attempts == 1)
}
@Test func rejectUnknownPrograms() {
  #expect(throws: Failure.self) { try GPGTools.path("unexpected") }
}
@Test func boundedWaitDoesNotRequireTraffic() throws {
  let pipe = Pipe()
  let start = ContinuousClock.now
  #expect(throws: Failure.self) {
    try BoundedIO.wait(
      pipe.fileHandleForReading.fileDescriptor, event: Int16(POLLIN),
      until: start.advanced(by: .milliseconds(30)))
  }
  #expect(start.duration(to: .now) < .seconds(2))
}

@Test func interruptedFrameHasAbsoluteDeadline() throws {
  var lines = AssuanLines()
  try Data([79]).withUnsafeBytes { try lines.feed($0) { _ in Issue.record("partial delivery") } }
  #expect(throws: Failure.self) { try lines.check(at: .now.advanced(by: .seconds(11))) }
}

@Test func protectedGnuPGSettingsAreNotOverridden() throws {
  for arg in [
    "--homedir", "--options=custom", "--pinentry-mode", "--agent-program", "--passphrase-fd",
    "--home",
  ] {
    #expect(throws: Failure.self) { try GPGTools.validateArguments([arg]) }
  }
  try GPGTools.validateArguments(["--batch", "--sign", "--", "--options"])
}

@Test func partialAssuanLineIsNotATransaction() throws {
  let grip = String(repeating: "A", count: 40)
  var state = GPGRequest()
  var frame = AssuanLines()
  _ = try state.reply(Data("OK".utf8))
  try state.command(Data(("SIGKEY " + grip).utf8))
  _ = try state.reply(Data("OK".utf8))
  try Data("PKSIGN".utf8).withUnsafeBytes { raw in
    try frame.feed(raw) { try state.command($0) }
  }
  #expect(state.permittedAction == nil)
  try Data([10]).withUnsafeBytes { raw in try frame.feed(raw) { try state.command($0) } }
  #expect(state.permittedAction == .sign)
  #expect(try state.reply(Data("OK".utf8)) == true)
  #expect(state.permittedAction == nil)
}
@Test func canceledInquiryNeverAuthorizes() throws {
  let grip = String(repeating: "B", count: 40)
  var state = GPGRequest()
  _ = try state.reply(Data("OK".utf8))
  try state.command(Data(("SETKEY " + grip).utf8))
  _ = try state.reply(Data("OK".utf8))
  try state.command(Data("PKDECRYPT".utf8))
  _ = try state.reply(Data("INQUIRE CIPHERTEXT".utf8))
  #expect(state.permittedAction == nil)
  try state.command(Data("CAN".utf8))
  #expect(state.permittedAction == nil)
  #expect(try state.reply(Data("ERR 1".utf8)) == false)
}

@Test func boundedFileReadRejectsSymlinksAndOversizedInput() throws {
  let dir = URL.temporaryDirectory.appendingPathComponent("ska-file-" + UUID().uuidString)
  try secureDirectory(dir)
  defer { try? FileManager.default.removeItem(at: dir) }
  let file = dir.appendingPathComponent("sample")
  try Data("hello".utf8).write(to: file)
  #expect(try readBoundedFile(file, limit: 16) == Data("hello".utf8))
  #expect(throws: Failure.self) { _ = try readBoundedFile(file, limit: 4) }
  let link = dir.appendingPathComponent("link")
  try FileManager.default.createSymbolicLink(at: link, withDestinationURL: file)
  #expect(throws: Failure.self) { _ = try readBoundedFile(link, limit: 16) }
}
