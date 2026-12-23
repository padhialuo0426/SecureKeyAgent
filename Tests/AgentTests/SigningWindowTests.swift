// SPDX-License-Identifier: Apache-2.0
import Foundation
import Testing

@testable import SecureKeyAgent

@Test func exactlyFiveWindows() throws {
  for minute in -1...32 {
    if [1, 2, 5, 10, 30].contains(minute) {
      let a = try SigningWindow(minutes: minute)
      let b = try SigningWindow(minutes: minute)
      #expect(a.minutes == minute && a.revision != b.revision)
      #expect(try JSONDecoder().decode(SigningWindow.self, from: JSONEncoder().encode(a)) == a)
    } else {
      #expect(throws: Failure.self) { try SigningWindow(minutes: minute) }
    }
  }
}

@Test func absoluteWindowDoesNotSlide() {
  let t = ContinuousClock.now
  for m in SigningWindow.choices {
    var deadline = ApprovalDeadline()
    deadline.approved(at: t, minutes: m)
    let end = t.advanced(by: .seconds(m * 60))
    let last = end.advanced(by: .milliseconds(-1))
    #expect(!deadline.expired(at: last))
    deadline.approved(at: last, minutes: m)
    #expect(deadline.expired(at: end))
  }
}

@Test func terminalAndKeyAreIndependent() {
  let x = TerminalSession(uid: 501, sid: 56, tty: 123, seconds: 400, micros: 10)
  let y = TerminalSession(uid: 501, sid: 56, tty: 123, seconds: 401, micros: 12)
  let z = TerminalSession(uid: 501, sid: 57, tty: 124, seconds: 400, micros: 10)
  #expect(x.tag.count == 16 && x.tag != y.tag && x.tag != z.tag)
  let a = SigningScope(session: x, key: Data([3]))
  let b = SigningScope(session: y, key: Data([3]))
  let c = SigningScope(session: x, key: Data([4]))
  #expect(Set([a, b, c]).count == 3)
}

@Test func peerEndsWhenConnectingProcessExits() throws {
  let folder = URL(fileURLWithPath: "/tmp/ska-peer-" + UUID().uuidString)
  try FileManager.default.createDirectory(
    at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
  defer { try? FileManager.default.removeItem(at: folder) }
  let path = folder.appendingPathComponent("test.sock").path
  let listener = try AgentSocket()
  try listener.attach(path, listening: true)
  try #require(listen(listener.fd, 1) == 0)
  let process = Process()
  process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-add")
  process.arguments = ["-l"]
  process.environment = ["SSH_AUTH_SOCK": path]
  process.standardOutput = FileHandle.nullDevice
  process.standardError = FileHandle.nullDevice
  try process.run()
  defer {
    if process.isRunning { process.terminate() }
    process.waitUntilExit()
  }
  let limit = ContinuousClock.now.advanced(by: .seconds(5))
  while try !listener.readable() { try #require(ContinuousClock.now < limit) }
  let client = try listener.acceptClient()
  let peer = try #require(SigningPeer(client))
  #expect(peer.pid == process.processIdentifier)
  #expect(peer.isCurrent)
  #expect(
    try peer.identity.verifiedCode().hash
      == ProcessSecurity.inspect(pid: process.processIdentifier).hash)
  #expect(peer.alive)
  process.terminate()
  process.waitUntilExit()
  #expect(!peer.alive)
  #expect(!peer.isCurrent && peer.session == nil)
}

@Test func reportingAnApprovalNeverExtendsIt() throws {
  let start = ContinuousClock.now
  let wall = Date.now
  var deadline = ApprovalDeadline()
  #expect(deadline.summary("sign") == nil)
  deadline.approved(at: start, minutes: 1)
  let entry = try #require(
    deadline.summary("decrypt", at: start.advanced(by: .seconds(30)), wall: wall))
  #expect(entry.purpose == "decrypt")
  #expect(entry.expires == wall.addingTimeInterval(30))
  #expect(deadline.summary("decrypt", at: start.advanced(by: .seconds(60)), wall: wall) == nil)
  #expect(deadline.end == start.advanced(by: .seconds(60)))
}
