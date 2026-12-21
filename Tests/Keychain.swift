// SPDX-License-Identifier: Apache-2.0
import CryptoKit
// Run from the project root after installing the release build. No Touch ID required.
import Darwin
import Foundation

struct Failed: Error { let step: String }
func test() throws {
  umask(0o077)
  let fm = FileManager.default
  let temp = URL(fileURLWithPath: "/tmp/ska-" + UUID().uuidString)
  try fm.createDirectory(at: temp, withIntermediateDirectories: false)
  defer { try? fm.removeItem(at: temp) }
  let binary = temp.appendingPathComponent("secure-key-agent")
  try fm.copyItem(
    at: fm.homeDirectoryForCurrentUser.appendingPathComponent(".local/bin/secure-key-agent"),
    to: binary)
  @discardableResult func call(_ args: [String], bin: URL = binary, ok: Bool = true) throws
    -> String
  {
    let child = Process()
    let pipe = Pipe()
    child.currentDirectoryURL = temp
    child.executableURL = bin
    child.arguments = args
    child.standardOutput = pipe
    child.standardInput = FileHandle.nullDevice
    try child.run()
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    child.waitUntilExit()
    guard child.terminationReason == .exit && (child.terminationStatus == 0) == ok else {
      throw Failed(step: args.joined(separator: " "))
    }
    return String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
  }
  let v = try call(["vault-path"])
  guard
    URL(fileURLWithPath: v).resolvingSymlinksInPath().path
      == temp.resolvingSymlinksInPath().appendingPathComponent("vault").path,
    try call(["ssh", "list"]).isEmpty
  else { throw Failed(step: "isolation") }
  var pending = [String: String]()
  defer { for (name, fp) in pending { _ = try? call(["ssh", "remove", name, fp]) } }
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
    try call(["ssh", "remove", name, "SHA256:no"], ok: false)
    guard try SHA256.hash(data: Data(contentsOf: original)) == hash else {
      throw Failed(step: "original changed")
    }
    try fm.removeItem(at: original)
    guard
      try call(["ssh", "public", name]).split(separator: " ").prefix(2)
        == pub.split(separator: " ").prefix(2)
    else { throw Failed(step: "public key mismatch") }
  }
  guard try call(["ssh", "list"]).split(separator: "\n").count == 2 else {
    throw Failed(step: "count")
  }
  for (name, fp) in pending {
    try call(["ssh", "remove", name, fp])
    pending.removeValue(forKey: name)
  }
  guard try call(["ssh", "list"]).isEmpty else { throw Failed(step: "cleanup") }
  print(
    "PASS · isolated Keychain import, listing, duplicate rejection, source integrity and deletion")
}
do { try test() } catch {
  print(error)
  exit(1)
}
