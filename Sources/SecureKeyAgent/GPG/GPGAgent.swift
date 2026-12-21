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
      try require(Data(contentsOf: config) == settings, "Unexpected gpg-agent configuration")
      try Passphrase.gpg.initialize()
    }
  }
  static func stopAgent() throws {
    try run(binaryDir + "gpgconf", ["--kill", "gpg-agent"], limit: 10)
  }
  static func execute(_ args: [String]) throws {
    try secureDirectory(vault)
    try regular(Passphrase.gpg.file)
    try initialize()
    if GPGSettings.current() != nil {
      // Never kill the launchd listener or silently autostart an unscoped agent.
      try run(
        binaryDir + "gpg", ["--no-options", "--no-autostart", "--homedir", gpgHome.path] + args,
        interactive: true, limit: 0)
      return
    }
    try lock("gpg") {
      try stopAgent()
      do {
        try run(
          binaryDir + "gpg", ["--no-options", "--homedir", gpgHome.path] + args, interactive: true,
          limit: 0)
      } catch {
        try stopAgent()
        throw error
      }
      try stopAgent()
    }
  }
}
