import Darwin
// SPDX-License-Identifier: Apache-2.0
import Foundation

enum GPGAgent {
  static func initialize() throws {
    try secureDirectory(vault)
    try lock("gpg") {
      try secureDirectory(gpgHome)
      let pin = try helper("pinentry")
      let config = gpgHome.appendingPathComponent("gpg-agent.conf")
      let settings = Data(
        """
        pinentry-program \(pin.path)
        default-cache-ttl 0
        max-cache-ttl 0
        ignore-cache-for-signing
        no-allow-external-cache
        no-allow-loopback-pinentry

        """.utf8)
      if !fm.fileExists(atPath: config.path) {
        try settings.write(to: config, options: .withoutOverwriting)
      }
      try regular(config)
      try require(PolicyFile.read(config).0 == settings, "Unexpected gpg-agent configuration")
      try Passphrase.gpg.initialize()
    }
  }
  static func execute(_ args: [String], check: () throws -> Void = {}) throws {
    try GPGTools.validateArguments(args)
    try withBroker(check: check) {
      try run(
        try GPGTools.path("gpg"),
        ["--no-options", "--no-autostart", "--homedir", gpgHome.path] + args, interactive: true,
        limit: 0)
    }
  }
  static func withBroker(check: () throws -> Void = {}, _ body: () throws -> Void) throws {
    try secureDirectory(vault)
    try regular(Passphrase.gpg.file)
    try initialize()
    try lock("gpg-client") {
      try check()
      // Even single commands require a classified Pinentry request.
      var temporary: Process?
      defer { if let temporary { stop(temporary) } }
      if !fm.fileExists(atPath: GPGProxy.path) {
        temporary = try process(executable.path, ["gpg", "serve"], quiet: true)
        for _ in 0..<200 {
          if fm.fileExists(atPath: GPGProxy.path) { break }
          try require(temporary?.isRunning == true, "Cannot start dedicated GPG broker")
          usleep(10000)
        }
      }
      let socket = try AgentSocket()
      try socket.attach(GPGProxy.path, listening: false)
      let peer = try PeerIdentity(socket.fd)
      try require(peer.matchesCurrentBuild(), "Unexpected GPG broker")
      try body()
    }
  }
}
