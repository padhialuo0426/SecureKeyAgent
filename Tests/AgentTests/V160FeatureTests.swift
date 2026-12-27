// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel
import Testing

@testable import SecureKeyAgent

@Test func metadataSanitizationEnforcesBoundsAndDeduplicates() throws {
  #expect(try KeyMetadataStore.sanitizeNote("  Prod bastion\nkey  ") == "Prod bastion key")
  #expect(throws: Failure.self) {
    _ = try KeyMetadataStore.sanitizeNote(String(repeating: "a", count: 281))
  }
  #expect(throws: Failure.self) {
    _ = try KeyMetadataStore.sanitizeNote("bad\u{0000}note")
  }
  let hosts = try KeyMetadataStore.sanitizeHosts([" GitHub ", "github", "prod-1", "", "Prod-1"])
  #expect(hosts == ["GitHub", "prod-1"])
  #expect(throws: Failure.self) {
    _ = try KeyMetadataStore.sanitizeHosts((0..<25).map { "host-\($0)" })
  }
}

@Test func sshCertificateInspectionParsesOpenSSHOutput() throws {
  let sample = """
    /tmp/test-cert.pub:
            Type: ssh-ed25519-cert-v01@openssh.com user certificate
            Public key: ED25519-CERT SHA256:abc123DEF456
            Signing CA: ED25519 SHA256:ca999XYZ (using ssh-ed25519)
            Key ID: "alice@example.com"
            Serial: 42
            Valid: from 2026-01-01T00:00:00 to 2027-01-01T00:00:00
            Principals:
                    alice
                    deploy
            Critical Options: (none)
    """
  let parsed = try SSHCertificateStore.parseInspection(sample)
  #expect(parsed.publicKeyFP == "SHA256:abc123DEF456")
  #expect(parsed.info.keyID == "alice@example.com")
  #expect(parsed.info.caFingerprint == "SHA256:ca999XYZ")
  #expect(parsed.info.serial == "42")
  #expect(parsed.info.principals == ["alice", "deploy"])
  #expect(parsed.info.validAfter > 0 && parsed.info.validBefore > parsed.info.validAfter)

  // Security hardening (S-H2): reject host certificates, multi-cert output, and detect `Valid: before <past>`.
  let hostSample = sample.replacingOccurrences(of: "user certificate", with: "host certificate")
  #expect(throws: Failure.self) {
    _ = try SSHCertificateStore.parseInspection(hostSample)
  }
  #expect(throws: Failure.self) {
    _ = try SSHCertificateStore.parseInspection(sample + "\n" + sample)
  }
  let beforeSample = sample.replacingOccurrences(
    of: "Valid: from 2026-01-01T00:00:00 to 2027-01-01T00:00:00",
    with: "Valid: before 2020-01-01T00:00:00")
  let expiredParsed = try SSHCertificateStore.parseInspection(beforeSample)
  #expect(expiredParsed.info.validBefore > 0 && expiredParsed.info.isExpired())
}

@Test func securityAuditV160HardeningRegressions() throws {
  // Supported cert algorithms exclude non-standard rsa-sha2-*-cert-v01 types.
  #expect(!SSHCertificateStore.supportedAlgorithms.contains("rsa-sha2-256-cert-v01@openssh.com"))
  #expect(!SSHCertificateStore.supportedAlgorithms.contains("rsa-sha2-512-cert-v01@openssh.com"))
  #expect(SSHCertificateStore.supportedAlgorithms.contains("ssh-rsa-cert-v01@openssh.com"))

  // ActivityLog maps high-risk SSH CLI operations and skips read-only `ssh cert <key> show`.
  #expect(ActivityLog.action(["ssh", "rm", "demo", "SHA256:x"]) == .delete)
  #expect(ActivityLog.action(["ssh", "export", "demo", "/tmp/out"]) == .privateExport)
  #expect(ActivityLog.action(["ssh", "cert", "demo", "show"]) == nil)
  #expect(ActivityLog.action(["ssh", "cert", "demo", "set", "/tmp/a-cert.pub"]) == .sshCert)
  #expect(ActivityLog.action(["ssh", "cert", "demo", "rm"]) == .sshCert)

  // Multi-line SSH cert file rejected by inspectFile.
  let tmp = URL.temporaryDirectory.appendingPathComponent("ska-multiline-\(UUID().uuidString).pub")
  defer { try? FileManager.default.removeItem(at: tmp) }
  try Data("ssh-ed25519-cert-v01@openssh.com AAAA\nssh-ed25519-cert-v01@openssh.com BBBB\n".utf8)
    .write(to: tmp)
  #expect(throws: Failure.self) {
    _ = try SSHCertificateStore.inspectFile(tmp)
  }

  // SSHExport.withDestinationStream handles >128 KiB multi-chunk, 0-byte output, and error rollback.
  let dir = URL.temporaryDirectory.appendingPathComponent("ska-stream-\(UUID().uuidString)")
  try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
  defer { try? FileManager.default.removeItem(at: dir) }

  let largeOut = dir.appendingPathComponent("large.bin")
  let chunkA = Data(repeating: 0x41, count: 65536)
  let chunkB = Data(repeating: 0x42, count: 70000)
  try SSHExport.withDestinationStream(largeOut.path) { writeChunk in
    try chunkA.withUnsafeBytes(writeChunk)
    try chunkB.withUnsafeBytes(writeChunk)
  }
  #expect(try Data(contentsOf: largeOut) == chunkA + chunkB)

  let zeroOut = dir.appendingPathComponent("zero.bin")
  try SSHExport.withDestinationStream(zeroOut.path) { _ in }
  #expect(FileManager.default.fileExists(atPath: zeroOut.path))
  #expect(try Data(contentsOf: zeroOut).isEmpty)

  let failOut = dir.appendingPathComponent("rollback.bin")
  #expect(throws: Failure.self) {
    try SSHExport.withDestinationStream(failOut.path) { writeChunk in
      try chunkA.withUnsafeBytes(writeChunk)
      throw Failure("simulated mid-stream failure")
    }
  }
  #expect(!FileManager.default.fileExists(atPath: failOut.path))
}

@Test func gpgAlgorithmCompatibilityTiersAreAccurate() {
  let ed25519 = Catalog.gpg.first { $0.id == "ed25519" }
  let nistp521 = Catalog.gpg.first { $0.id == "nistp521" }
  let rsa = Catalog.gpg.first { $0.id == "rsa" }
  let kyber = Catalog.gpg.first { $0.id == "ky1024_bp512" }
  let ietf = Catalog.gpg.first { $0.id == "ietf27" }
  #expect(ed25519?.gpgCompatibility == .standardV4)
  #expect(nistp521?.gpgCompatibility == .standardV4)
  #expect(rsa?.gpgCompatibility == .standardV4)
  #expect(kyber?.gpgCompatibility == .gnupg25PQ)
  #expect(ietf?.gpgCompatibility == .rfc9580)
}

@Test func v160ArchiveAllowlistAndCLIDiscovery() {
  #expect(LibraryArchive.accepted("metadata.json"))
  #expect(LibraryArchive.accepted("ssh-certs/work-cert.pub"))
  #expect(!LibraryArchive.accepted("ssh-certs/../bad-cert.pub"))
  #expect(!LibraryArchive.accepted("ssh-certs/work.pub"))

  #expect(Help.topics.contains("meta"))
  #expect(Help.render("ssh").contains("skamgr ssh cert"))
  #expect(Help.render("ssh").contains("skamgr ssh sign"))
  #expect(Help.render("ssh").contains("skamgr ssh fido-import"))
  #expect(Help.render("gpg").contains("skamgr gpg import-contact"))
  #expect(Help.render("gpg").contains("skamgr gpg sign-file"))
  #expect(Help.render("gpg").contains("skamgr gpg encrypt-file"))
  #expect(Completion.options(["ssh"]).contains("cert"))
  #expect(Completion.options(["ssh"]).contains("sign"))
  #expect(Completion.options(["gpg"]).contains("import-contact"))
  #expect(Completion.options(["gpg"]).contains("encrypt-file"))
}
