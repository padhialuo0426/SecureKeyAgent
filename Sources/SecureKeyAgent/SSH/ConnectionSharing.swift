// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

// Match exec checks the kernel-derived terminal against the path selector and
// asks the running agent before OpenSSH attempts to reuse an existing master.
enum ConnectionSharing {
  static let prefix = Data([27]) + SSHFrame.field(Data("mux-check@secure-key-agent.local".utf8))
  static let directory = URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent(".ssh/cm")
  static func check(_ name: String, hash: String) throws {
    guard let session = TerminalSession.identify(getpid()),
      ProcessInfo.processInfo.environment["SKA_SESSION"] == session.tag
    else { exit(1) }
    try SSHIdentity.validateName(name)
    let socket = try AgentSocket()
    try socket.attach(authSocket, listening: false)
    try socket.sendPacket(prefix + Data((name + " " + hash).utf8))
    if try socket.packet(timeout: 2) != Data([6]) { exit(1) }
  }

  static func path(_ hash: String, session: TerminalSession) throws -> String {
    try require(
      hash.utf8.count == 40
        && hash.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) },
      "Invalid connection hash")
    try secureDirectory(directory)
    return directory.appendingPathComponent(session.tag + "-" + hash).path
  }
  static func isSocket(_ path: String) -> Bool {
    var s = stat()
    return lstat(path, &s) == 0 && s.st_mode & S_IFMT == S_IFSOCK && s.st_uid == getuid()
  }
  static func stopListening(_ path: String) {
    guard isSocket(path) else { return }
    // -O stop closes the listener, never the user's active shells.
    try? run(
      "/usr/bin/ssh", ["-F", "/dev/null", "-S", path, "-O", "stop", "localhost"], limit: 2,
      quiet: true)
  }
}
