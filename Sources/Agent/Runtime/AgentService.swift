// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

enum AgentService {
  static let selection = vault.appendingPathComponent("manager-ssh-source")

  static func source() throws -> String {
    guard fm.fileExists(atPath: selection.path) else { return "all" }
    return String(decoding: try PolicyFile.read(selection).0, as: UTF8.self)
  }

  static func validateSSH(_ value: String) throws {
    if value == "all" {
      return
    }
    if value == "imported" {
      let names = try SSHKeychain.names()
      try require((1...24).contains(names.count), "Select an SSH key or import an identity first.")
      for name in names { _ = try SSHKeychain.read(name) }
    } else if value == "local:identity" {
      try regular(Passphrase.ssh.file)
      try SSHAgent.encrypted(identity)
      try regular(sshPublic)
    } else {
      try require(value.hasPrefix("named:"), "Unknown SSH identity source")
      _ = try NamedSSH.read(String(value.dropFirst(6)))
    }
  }

  static func prepare(_ agent: BackgroundAgent, source: String?) throws {
    try secureDirectory(vault)
    _ = try PolicyStore.load()
    switch agent {
    case .gpg:
      _ = try GPGTools.path("gpg")
      _ = try GPGTools.path("gpg-agent")
      try GPGAgent.initialize()
    case .ssh:
      guard let source else { throw Failure("Choose an SSH identity") }
      try validateSSH(source)
      try Data(source.utf8).write(to: selection, options: .atomic)
      try require(try self.source() == source, "Cannot save SSH identity choice")
    }
  }

  static func status(_ agent: BackgroundAgent) -> String {
    let path = vault.appendingPathComponent(agent.socket).path
    guard fm.fileExists(atPath: path) else { return "idle" }
    do {
      let socket = try AgentSocket()
      // The GPG control socket is available only after the broker has initialized.
      try socket.attach(agent == .gpg ? TemporaryGrants.path(true) : path, listening: false)
      let peer = try PeerIdentity(socket.fd)
      guard try peer.matchesCurrentBuild(),
        try URL(fileURLWithPath: processPath(peer.pid)).resolvingSymlinksInPath().path
          == executable.path
      else {
        return "other"
      }
      return "running"
    } catch { return "unavailable" }
  }

  static func run(_ agent: BackgroundAgent) throws {
    handleShutdown()
    let handoffWait: Double = 3.0
    switch agent {
    case .ssh:
      let choice = try source()
      try validateSSH(choice)
      if choice == "all" { return try UnifiedSSHAgent.serve(waitLock: handoffWait) }
      if choice == "imported" { return try SSHImport.serve(waitLock: handoffWait) }
      if choice == "local:identity" { return try SSHAgent.serve(waitLock: handoffWait) }
      try lock("ssh-daemon", wait: handoffWait) {
        try NamedSSH.serve(String(choice.dropFirst(6)), at: authSocket)
      }
    case .gpg:
      try GPGProxy.serve(waitLock: handoffWait)
    }
  }

  static func main(_ args: [String]) throws {
    #if !INTEGRATION_FIXTURE
      try require(ManagerBuild.production, "Background services require SecureKeyAgent.app")
    #endif
    guard (2...3).contains(args.count), let agent = BackgroundAgent(rawValue: args[1]) else {
      throw Failure("Unknown service")
    }
    switch args[0] {
    case "prepare" where args.count == (agent == .ssh ? 3 : 2):
      try prepare(agent, source: args.dropFirst(2).first)
    case "run" where args.count == 2: try run(agent)
    case "status" where args.count == 2: out(status(agent))
    case "source" where agent == .ssh && args.count == 2: out(try source())
    default: throw Failure("Unknown service action")
    }
  }
}
