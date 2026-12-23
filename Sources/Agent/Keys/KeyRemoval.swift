// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

enum KeyRemoval {
  static func selection(_ args: [String], in keys: [KeyInfo]) throws -> KeyInfo {
    guard args.count >= 2, let key = keys.first(where: { $0.id == args[0] }),
      key.fingerprint == args[1]
    else { throw Failure("Key changed. Refresh before deleting.") }
    let children =
      key.provider == .gpg && key.parent == nil
      ? keys.filter { $0.parent == key.fingerprint }.map(\.fingerprint).sorted() : []
    try require(
      Array(args.dropFirst(2)) == children,
      "Subkeys changed. Review the complete certificate again.")
    return key
  }

  static func main(_ args: [String]) throws {
    try secureDirectory(vault)
    try lock("library-delete") {
      let key = try selection(args, in: KeyManagerCLI.inventory().keys)
      #if !INTEGRATION_FIXTURE
        try DesktopGrant.verifyParent(of: getpid())
      #endif
      let reason = PromptLanguage.current.text(
        "delete local key", "删除本机密钥", "刪除本機金鑰", "ローカル鍵を削除", "로컬 키 삭제")
      try PolicyConsent.authenticate(reason + " · " + key.name + " · " + key.fingerprint)
      let check = { _ = try selection(args, in: KeyManagerCLI.inventory().keys) }
      let target = key.protection + "/" + key.fingerprint
      var targets = [target]
      switch key.protection {
      case "ssh":
        try lock("ssh-mutate", wait: 2.0) {
          try check()
          try SSHKeychain.remove(key.name, confirm: key.fingerprint)
        }
      case "named", "job":
        let named = key.protection == "named"
        try lock((named ? "named-" : "job-") + key.name) {
          try check()
          let folder = try named ? NamedSSH.directory(key.name) : AutomationJob.dir(key.name)
          try secureDirectory(folder)
          let expected: Set<String> = ["identity", "identity.pub", "envelope"]
          try require(
            Set(fm.contentsOfDirectory(atPath: folder.path)) == expected,
            "Unexpected files in key directory")
          for name in expected { try regular(folder.appendingPathComponent(name)) }
          try fm.removeItem(at: folder)
        }
      case "enclave":
        try check()
        let path = try EnclaveKey.url(key.name)
        try regular(path)
        try fm.removeItem(at: path)
      case "local", "native":
        let local = key.protection == "local"
        targets = [local ? "local/identity" : "native/signing"]
        try lock(local ? "ssh-mutate" : "native", wait: 2.0) {
          try check()
          let files =
            local
            ? [identity, Passphrase.ssh.file, sshPublic]
            : [SecureEnclaveSigner.handle, SecureEnclaveSigner.publicKey]
          for file in files { try regular(file) }
          for file in files { try fm.removeItem(at: file) }
        }
      case "gpg":
        let fingerprints = Set(args.dropFirst())
        targets = fingerprints.map { "gpg/" + $0 }
        let selector = key.fingerprint + (key.parent == nil ? "" : "!")
        let options = ManagedGPG.supportsIETF ? ["--allow-9980"] : []
        try GPGAgent.execute(
          options + ["--batch", "--no-tty", "--yes", "--delete-secret-and-public-key", selector]
        ) {
          try check()
          let records = try GPGKey.list()
          let grips = Set(records.filter { fingerprints.contains($0.fingerprint) }.flatMap(\.grips))
          try require(
            !records.contains {
              !fingerprints.contains($0.fingerprint) && !grips.isDisjoint(with: $0.grips)
            },
            "Another certificate uses this private key. Nothing deleted.")
        }
      default: throw Failure("Unsupported identity")
      }
      try PolicyStore.change("Remove policy for " + key.fingerprint, verifiedByKey: true) {
        policy in
        for target in targets { policy.rules.removeValue(forKey: target) }
        policy.revision = UUID()
      }
      try require(
        !KeyManagerCLI.inventory().keys.contains { $0.id == key.id },
        "Key removal could not be verified")
    }
  }
}
