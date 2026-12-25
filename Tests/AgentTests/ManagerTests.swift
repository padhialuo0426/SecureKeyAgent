// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel
import Testing

@testable import SecureKeyAgent

@Test func keyCatalogAndCompletion() throws {
  for catalog in [Catalog.ssh, Catalog.gpg, Catalog.enclave] {
    #expect(Set(catalog.map(\.id)).count == catalog.count)
    for entry in catalog {
      try KeyManagerCLI.validateBits(entry, entry.sizes.first ?? 0)
      #expect(throws: Failure.self) { try KeyManagerCLI.validateBits(entry, -1) }
      #expect(!entry.roles.isEmpty)
    }
  }
  #expect(Catalog.gpg.filter { $0.pq && !$0.ietf }.count == 18)
  #expect(Catalog.gpg.filter(\.pq).allSatisfy { $0.roles == ["encr"] })
  #expect(!Catalog.gpg.contains { ["dsa", "elg"].contains($0.id) })
  #expect(ManagedGPG.strongCryptoArgs.contains("AES256"))
  #expect(ManagedGPG.strongCryptoArgs.contains("SHA512"))
  #expect(Catalog.ssh.filter(\.external).count == 2)
  #expect(Catalog.enclave.count == 6)
  #expect(Completion.options(["enclave", "new", "test"]) == Catalog.enclave.map(\.id))
  #expect(Completion.options(["gpg", "subkey", "test", "ky1024_bp512", "0"]) == ["encr"])
  #expect(!Completion.options(["gpg", "new", "test"]).contains("cv25519"))
  #expect(Set(ManagerLanguage.allCases.map { Help.render("enclave", language: $0) }).count == 5)
}
@Test func hardwarePolicyAndInvalidArguments() throws {
  for id in ["named/test", "enclave/test"] {
    var rules = AccessPolicy()
    #expect(rules.effective(id) == .always)
    rules.standard = .deny
    #expect(throws: Failure.self) { try rules.permit(id) }
  }
  #expect(throws: Failure.self) { try NamedSSH.directory("../bad") }
  #expect(throws: Failure.self) { try EnclaveKey.url("-flag") }
  for (uid, alg, bits, role, exp, sub) in [
    ("--no-tty", "rsa", 4096, "cert", "1d", false),
    ("demo", "cv25519", 0, "cert", "1d", false),
    ("demo", "ed25519", 0, "sign", "1d", false),
    ("demo", "nistp256", 0, "cert,encr", "1d", false),
    ("demo", "ed25519", 0, "cert", "--help", false),
    ("test", "ky1024_bp512", 0, "auth", "1d", true),
    ("test", "ed448", 0, "cert", "1d", true),
  ] {
    #expect(throws: Failure.self) {
      _ = try ManagedGPG.generate(uid, algorithm: alg, bits: bits, role: role, expiry: exp, sub: sub)
    }
  }
}

@Test func separateBuildLocations() {
  let home = URL(fileURLWithPath: "/Users/test", isDirectory: true)
  func path(_ binary: URL) -> String {
    ManagerBuild.directory(home: home, binary: binary).path
  }
  let helper = home.appendingPathComponent("Example.app/Contents/Helpers/" + ManagerBuild.helper)
  #expect(
    path(helper)
      == (ManagerBuild.production
        ? "/Users/test/.local/share/secure-key-agent"
        : "/Users/test/Library/Application Support/SecureKeyAgent Preview"))
  #expect(path(home.appendingPathComponent("build/ska")) == "/Users/test/build/vault")
  #expect(
    path(home.appendingPathComponent("build/skamgr")) == "/Users/test/build/vault"
  )
}

@Test func usefulInventoryDiagnostics() {
  let error: Error = Failure("Keychain entry unreadable")
  #expect(error.localizedDescription == "Keychain entry unreadable")
  #expect(Completion.options(["gpg", "new", "demo", "rsa", "4096"]).contains("cert,encr"))
  #expect(!Completion.options(["gpg", "new", "demo", "ed25519", "0"]).contains("cert,encr"))
}

@Test func localArchivesContainKeysButNotGrantsOrRuntimeFiles() {
  for name in [
    "gpg/pubring.kbx",
    "ssh-public/id_ecdsa.pub", "enclave/test.json", "named-ssh/demo/envelope",
    "named-ssh/demo/identity.pub",
  ] {
    #expect(LibraryArchive.accepted(name))
  }
  for name in [
    "GPG.json",
    "gpg/private-keys-v1.d/" + String(repeating: "A", count: 40) + ".key",
    "policy-v1", "policy-v2", "ssh-timeout.json", "gpg-timeout.json", "manager-ssh-source", "pinentry",
    "identity", "identity.pub", "SSH.json", "signing.se", "signing.pub",
    "jobs/test/envelope", "gpg/gpg-agent.conf", "gpg/S.gpg-agent", "gpg/random_seed",
    "named-ssh/../identity", "/identity", "gpg/private-keys-v1.d/bad.key",
  ] {
    #expect(!LibraryArchive.accepted(name))
  }
}
