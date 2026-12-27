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
      try withSharedAuth(reason + " · " + key.name + " · " + key.fingerprint) { sharedCtx in
        let check = { _ = try selection(args, in: KeyManagerCLI.inventory().keys) }
        let target = key.protection + "/" + key.fingerprint
        var targets = [target]
        switch key.protection {
        case "ssh":
          try lock("ssh-mutate", wait: 2.0) {
            try check()
            try SSHKeychain.remove(key.name, confirm: key.fingerprint, authContext: sharedCtx)
            SSHCertificateStore.remove(name: key.name)
          }
        case "named":
          try lock("named-" + key.name) {
            try check()
            let folder = try NamedSSH.directory(key.name)
            try secureDirectory(folder)
            let expected: Set<String> = ["identity", "identity.pub", "envelope"]
            try require(
              Set(fm.contentsOfDirectory(atPath: folder.path)) == expected,
              "Unexpected files in key directory")
            for name in expected { try regular(folder.appendingPathComponent(name)) }
            SecureScratch.wipeDirectory(folder)
            SSHCertificateStore.remove(name: key.name)
          }
        case "enclave":
          try check()
          let path = try EnclaveKey.url(key.name)
          try regular(path)
          try fm.removeItem(at: path)
        case "gpg":
          let fingerprints = Set(args.dropFirst())
          targets = fingerprints.map { "gpg/" + $0 }
          try lock("gpg-client") {
            try check()
            let records = try GPGKey.list()
            let matched = records.filter { fingerprints.contains($0.fingerprint) }
            let grips = Set(matched.flatMap(\.grips))
            try require(
              !records.contains {
                !fingerprints.contains($0.fingerprint) && !grips.isDisjoint(with: $0.grips)
              },
              "Another certificate uses this private key. Nothing deleted.")
            for item in matched {
              try GPGKeychain.remove(grips: item.grips)
            }
            let selector = key.fingerprint + (key.parent == nil ? "" : "!")
            let options = ManagedGPG.supportsIETF ? ["--allow-9980"] : []
            _ = try ManagedGPG.publicData(
              options + ["--yes", "--delete-key", "--", selector], home: gpgHome)
          }
        default: throw Failure("Unsupported identity")
        }
        try PolicyStore.change(
          "Remove policy for " + key.fingerprint, verifiedByKey: true, authContext: sharedCtx
        ) { policy in
          for target in targets { policy.rules.removeValue(forKey: target) }
          policy.revision = UUID()
        }
        for fp in [key.fingerprint] + Array(args.dropFirst(2)) {
          try? KeyMetadataStore.remove(fingerprint: fp)
        }
        try require(
          !KeyManagerCLI.inventory().keys.contains { $0.id == key.id },
          "Key removal could not be verified")
      }
    }
  }
}
