// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel
import Testing

@testable import KeyManager

@Test func bundledServiceDefinitions() throws {
  let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    .deletingLastPathComponent().deletingLastPathComponent()
  for agent in BackgroundAgent.allCases {
    let file = root.appendingPathComponent("Resources/LaunchAgents/" + agent.label + ".plist")
    let data = try Data(contentsOf: file)
    let job = try #require(
      PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
    #expect(job["Label"] as? String == agent.label)
    #expect(job["BundleProgram"] as? String == "Contents/Helpers/secure-key-agent-manager")
    #expect(
      job["ProgramArguments"] as? [String] == [
        "secure-key-agent-manager", "_service", "run", agent.rawValue,
      ])
    #expect(job["KeepAlive"] as? Bool == true)
    #expect(job["RunAtLoad"] as? Bool == true)
    #expect(job["ThrottleInterval"] as? Int == 1)
    #expect(job["Program"] == nil)
  }
}

@MainActor @Test func unattendedIsExplicit() {
  #expect(policyName("auto").hasPrefix("L0"))
  for value in ["session", "always", "deny", "unknown"] {
    #expect(!policyName(value).hasPrefix("L0"))
  }
}

@MainActor @Test func terminalSetupUsesAppBinaries() {
  let setup = ServicesView.setup(
    for: URL(fileURLWithPath: "/Applications/Mac's Keys.app/Contents/Helpers"))
  #expect(setup.contains("Mac'\\''s Keys.app/Contents/Helpers"))
  #expect(setup.contains("SSH_AUTH_SOCK=") && setup.contains("GNUPGHOME="))
  #expect(!setup.contains(".local/bin"))
}
