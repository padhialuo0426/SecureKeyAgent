// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel

/// Requests stay on an anonymous pipe. Closing the app closes the pipe and
/// the helper releases its per-key authentication context.
actor DeviceSessions {
  private final class Connection {
    let child = Process()
    let input = Pipe()
    let output = Pipe()
    let temporary: Bool
    let fingerprint: String
    init(key: KeyInfo, mode: String, challenge: String) throws {
      temporary = mode == "temporary"
      fingerprint = key.fingerprint
      child.executableURL = try Backend.checkedTool()
      child.arguments = ["_device", key.id, key.fingerprint, mode, challenge]
      child.environment = ["HOME": NSHomeDirectory(), "PATH": "/usr/bin:/bin"]
      child.standardInput = input
      child.standardOutput = output
      child.standardError = FileHandle.nullDevice
      try child.run()
      try receive()
    }
    deinit {
      try? input.fileHandleForWriting.close()
      if child.isRunning { child.terminate() }
    }
    func receive() throws {
      let data = try output.fileHandleForReading.read(upToCount: 4096) ?? Data()
      let reply = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .newlines)
      guard reply == "OK" else {
        throw RequestError(reply.isEmpty ? "Hardware session ended" : reply)
      }
    }
    func send(_ command: [String]) throws {
      guard child.isRunning else { throw RequestError("Hardware session ended") }
      try input.fileHandleForWriting.write(contentsOf: JSONEncoder().encode(command) + Data([10]))
      try receive()
    }
  }
  private var connections = [String: Connection]()
  func start(_ key: KeyInfo, mode: String, challenge: String) throws {
    connections[key.id] = try Connection(key: key, mode: mode, challenge: challenge)
  }
  func active() -> Set<String> {
    connections = connections.filter { (try? $0.value.send(["status"])) != nil }
    return Set(connections.filter { $0.value.temporary }.map { $0.value.fingerprint })
  }
  func closeAll() { connections.removeAll() }
  func perform(_ key: KeyInfo, command: [String]) throws {
    if connections[key.id] == nil, key.level == "auto", key.temporaryGrant != true {
      try start(key, mode: "resume", challenge: "")
    }
    guard let connection = connections[key.id], connection.fingerprint == key.fingerprint else {
      throw RequestError("Refresh to confirm this hardware key.")
    }
    do { try connection.send(command) } catch {
      connections[key.id] = nil
      throw error
    }
  }
}
