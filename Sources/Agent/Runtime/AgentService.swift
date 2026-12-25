// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

enum AgentService {
  static func prepare(_ agent: BackgroundAgent) throws {
    try secureDirectory(vault)
    _ = try PolicyStore.load()
    switch agent {
    case .gpg:
      _ = try GPGTools.path("gpg")
      _ = try GPGTools.path("gpg-agent")
      try GPGAgent.initialize()
    case .ssh:
      break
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
      try UnifiedSSHAgent.serve(waitLock: handoffWait)
    case .gpg:
      try GPGProxy.serve(waitLock: handoffWait)
    }
  }

  static func main(_ args: [String]) throws {
    #if !INTEGRATION_FIXTURE
      try require(ManagerBuild.production, "Background services require SecureKeyAgent.app")
    #endif
    guard args.count == 2, let agent = BackgroundAgent(rawValue: args[1]) else {
      throw Failure("Unknown service")
    }
    switch args[0] {
    case "prepare": try prepare(agent)
    case "run": try run(agent)
    case "status": out(status(agent))
    default: throw Failure("Unknown service action")
    }
  }
}
