// SPDX-License-Identifier: Apache-2.0
import CryptoKit
// Run from the project root after make preview. No Touch ID required.
import Darwin
import Foundation

struct Failed: Error { let step: String }
func test() throws {
  umask(0o077)
  let fm = FileManager.default
  let temp = URL(fileURLWithPath: "/tmp/ska-" + UUID().uuidString)
  try fm.createDirectory(at: temp, withIntermediateDirectories: false)
  defer { try? fm.removeItem(at: temp) }
  let binary = temp.appendingPathComponent("skamgr")
  let vault = temp.appendingPathComponent("vault")
  let candidate = fm.currentDirectoryPath + "/.build/SecureKeyAgent Preview.app/Contents/Helpers/skamgr"
  try fm.copyItem(at: URL(fileURLWithPath: candidate), to: binary)
  @discardableResult func call(_ args: [String], bin: URL = binary, ok: Bool = true) throws
    -> String
  {
    let child = Process()
    let pipe = Pipe()
    child.currentDirectoryURL = temp
    child.executableURL = bin
    child.arguments = args
    child.standardOutput = pipe
    var env = ProcessInfo.processInfo.environment
    env["SSH_AUTH_SOCK"] = vault.appendingPathComponent("agent.sock").path
    env.removeValue(forKey: "SSH_AGENT_PID")
    child.environment = env
    child.standardInput = FileHandle.nullDevice
    try child.run()
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    child.waitUntilExit()
    guard child.terminationReason == .exit && (child.terminationStatus == 0) == ok else {
      throw Failed(step: args.joined(separator: " "))
    }
    return String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
  }
  let v = try call(["doctor", "--vault-path"])
  guard
    URL(fileURLWithPath: v).resolvingSymlinksInPath().path
      == temp.resolvingSymlinksInPath().appendingPathComponent("vault").path,
    try call(["ls", "--ssh", "--plain"]).isEmpty
  else { throw Failed(step: "isolation") }
  var pending = [String: String]()
  defer { for (name, fp) in pending { _ = try? call(["ssh", "rm", name, fp]) } }
  for name in ["ecdsa", "mldsa44-ed25519"] {
    let flags = name == "ecdsa" ? ["-b", "521"] : []
    let keygen = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
    try call(["-q", "-t", name, "-N", "", "-C", "test", "-f", name] + flags, bin: keygen)
    let original = temp.appendingPathComponent(name)
    let hash = try SHA256.hash(data: Data(contentsOf: original))
    let fp = try call(["-lf", name + ".pub"], bin: keygen).split(separator: " ")[1]
    let pub = try String(contentsOf: original.appendingPathExtension("pub"), encoding: .utf8)
    try call(["ssh", "import", name, name])
    pending[name] = String(fp)
    try call(["ssh", "import", name, name], ok: false)
    try call(["ssh", "import", "duplicate", name], ok: false)
    try call(["ssh", "rm", name, "SHA256:no"], ok: false)
    guard try SHA256.hash(data: Data(contentsOf: original)) == hash else {
      throw Failed(step: "original changed")
    }
    try fm.removeItem(at: original)
    guard
      try call(["pub", name]).split(separator: " ").prefix(2)
        == pub.split(separator: " ").prefix(2)
    else { throw Failed(step: "public key mismatch") }
  }
  guard try call(["ls", "--ssh", "--plain"]).split(separator: "\n").count == 2 else {
    throw Failed(step: "count")
  }
  if CommandLine.arguments.contains("--interactive") {
    guard isatty(STDIN_FILENO) == 1 else { throw Failed(step: "Interactive terminal required") }
    try call(["policy", "timeout", "10", "--ssh"])
    let server = Process()
    server.executableURL = binary
    server.arguments = ["ssh", "serve"]
    server.standardOutput = FileHandle.nullDevice
    try server.run()
    do {
      defer {
        if server.isRunning { server.terminate() }
        server.waitUntilExit()
      }
      let socket = vault.appendingPathComponent("agent.sock")
      for _ in 0..<200 {
        if fm.fileExists(atPath: socket.path) { break }
        usleep(20000)
      }
      guard server.isRunning && fm.fileExists(atPath: socket.path) else {
        throw Failed(step: "Temporary agent unavailable")
      }
      let client = URL(fileURLWithPath: "/usr/bin/ssh-add")
      let sign = ["-T", "ecdsa.pub"]
      print("Approve one temporary ECDSA signature. The second request should not prompt.")
      try call(sign, bin: client)
      try call(sign, bin: client)
      print(
        "Both signatures verified. Press Return to revoke the grant and start the cancellation test."
      )
      guard readLine() != nil else { throw Failed(step: "Missing user confirmation") }
      try call(["lock", "ssh"])
      print("Cancel the next request to verify revocation.")
      guard server.isRunning && fm.fileExists(atPath: socket.path) else {
        throw Failed(step: "Agent stopped before negative test")
      }
      try call(sign, bin: client, ok: false)
      try call(["-l"], bin: client)
      print("PASS · signed twice and refused after revocation. Confirm the prompt count manually.")
    }
  }
  for (name, fp) in pending {
    try call(["ssh", "rm", name, fp])
    pending.removeValue(forKey: name)
  }
  guard try call(["ls", "--ssh", "--plain"]).isEmpty else { throw Failed(step: "cleanup") }
  print(
    "PASS · isolated Keychain import, listing, duplicate rejection, source integrity and deletion")
}
do { try test() } catch {
  print(error)
  exit(1)
}
