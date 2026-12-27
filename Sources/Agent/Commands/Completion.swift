// SPDX-License-Identifier: Apache-2.0
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

enum Completion {
  static let shells = ["zsh", "bash", "fish"]
  static let intervals = SigningWindow.choices.map(String.init)
  static let levels = ["l0", "l1", "l2", "l3"]
  static let defaultLevels = ["l1", "l2", "l3"]

  static func options(_ previous: [String]) -> [String] {
    guard let cmd = previous.first else {
      return Help.topics + ["help", "--help", "--version"]
    }
    let args = Array(previous.dropFirst())
    func allKeyIdentifiers() -> [String] {
      guard let inv = try? KeyManagerCLI.inventory(live: false) else { return [] }
      return inv.keys.map { $0.provider == .gpg ? $0.fingerprint : $0.name }
    }
    func sshNames() -> [String] {
      ((try? SSHKeychain.names()) ?? []).filter { (try? SSHIdentity.validateName($0)) != nil }
    }
    func enclaveNames() -> [String] {
      ((try? KeyManagerCLI.entries(EnclaveKey.folder, extension: ".json")) ?? []).filter {
        (try? SSHIdentity.validateName($0)) != nil
      }
    }

    switch cmd {
    case "ls":
      return ["--ssh", "--gpg", "--enclave", "--json", "--plain", "--no-color"]
    case "status":
      return args.isEmpty ? ["--json"] : []
    case "pub":
      if args.isEmpty { return allKeyIdentifiers() }
      return args.count == 1 ? ["--raw"] : []
    case "lock":
      return args.isEmpty ? ["all", "ssh", "gpg"] : []
    case "doctor":
      return args.isEmpty ? ["--json", "--probe", "--check", "--vault-path", "--security-only"] : []
    case "help":
      return args.isEmpty ? Help.topics : []
    case "completion":
      return args.isEmpty ? shells : []
    case "policy":
      if args.isEmpty {
        return ["ls", "default", "timeout"] + allKeyIdentifiers()
      }
      if args[0] == "default" {
        return args.count == 1 ? defaultLevels : []
      }
      if args[0] == "timeout" {
        if args.count == 1 { return intervals }
        if args.count == 2 { return ["--ssh", "--gpg"] }
        return []
      }
      if args[0] == "ls" {
        return args.count == 1 ? ["--plain"] : []
      }
      if args.count == 1 {
        return levels + ["--reset"]
      }
      if args.count == 2 && ["l0", "auto"].contains(args[1].lowercased()) {
        return ["--persistent"]
      }
      return []
    case "meta":
      if args.isEmpty { return allKeyIdentifiers() }
      return ["--note", "--add-host", "--rm-host", "--clear"]
    case "ssh":
      if args.isEmpty {
        return ["import", "new", "export", "rm", "cert", "sign", "verify", "fido-import", "migrate", "serve"]
      }
      switch args[0] {
      case "rm", "export": return args.count == 1 ? sshNames() : (args[0] == "export" && args.count == 2 ? ["--output"] : [])
      case "cert":
        if args.count == 1 { return sshNames() }
        if args.count == 2 { return ["show", "set", "rm"] }
        return []
      case "sign", "verify":
        return args.count == 1 ? sshNames() : []
      case "fido-import":
        return args.count == 1 ? ["--prefix"] : []
      case "migrate":
        let named = (try? KeyManagerCLI.entries(NamedSSH.root)) ?? []
        return args.count == 1 ? ["--all"] + named : []
      case "new":
        if args.count == 2 { return Catalog.ssh.map(\.id) }
        if args.count == 3, let spec = Catalog.ssh.first(where: { $0.id == args[2] }) {
          return spec.sizes.isEmpty ? ["0"] : spec.sizes.map(String.init)
        }
        return []
      default: return []
      }
    case "gpg":
      if args.isEmpty {
        return [
          "init", "import", "import-contact", "remove-contact", "new", "subkey",
          "sign-file", "verify-file", "encrypt-file", "decrypt-file", "serve",
          "--list-keys", "--sign", "--decrypt", "--verify",
        ]
      }
      if args[0] == "new" {
        if args.count == 2 { return ManagedGPG.algorithms.filter { $0.roles.contains("cert") }.map(\.id) }
        if args.count == 3, let spec = ManagedGPG.algorithms.first(where: { $0.id == args[2] }) {
          return spec.sizes.isEmpty ? ["0"] : spec.sizes.map(String.init)
        }
        if args.count == 4 { return ["cert", "cert,sign", "cert,auth"] + (args[2] == "rsa" ? ["cert,encr"] : []) }
        if args.count == 5 { return ["1d", "1y", "2y", "5y", "0"] }
      }
      if args[0] == "subkey" {
        if args.count == 1 {
          return ((try? ManagedGPG.list(PolicyStore.load())) ?? []).filter { $0.parent == nil }.map(\.fingerprint)
        }
        if args.count == 2 { return ManagedGPG.algorithms.map(\.id) }
        if args.count == 3, let spec = ManagedGPG.algorithms.first(where: { $0.id == args[2] }) {
          return spec.sizes.isEmpty ? ["0"] : spec.sizes.map(String.init)
        }
        if args.count == 4, let spec = ManagedGPG.algorithms.first(where: { $0.id == args[2] }) {
          return spec.roles.filter { $0 != "cert" }
        }
        if args.count == 5 { return ["1d", "1y", "2y", "5y", "0"] }
      }
      return []
    case "enclave":
      if args.isEmpty { return ["new", "check", "sign", "verify"] }
      if args[0] == "new" && args.count == 2 { return Catalog.enclave.map(\.id) }
      if args[0] == "check" && args.count == 1 { return enclaveNames() }
      if ["sign", "verify"].contains(args[0]) && args.count == 1 {
        return enclaveNames().filter { name in
          guard let item = try? EnclaveKey.read(name) else { return false }
          return Catalog.enclave.contains { $0.id == item.algorithm && $0.roles.contains("sign") }
        }
      }
      return []
    default:
      return []
    }
  }

  static func script(_ shell: String) throws -> String {
    switch shell {
    case "zsh":
      return #"""
        #compdef skamgr
        _skamgr() {
          local -a opts prefix
          if (( CURRENT > 2 )); then prefix=("${(@)words[2,CURRENT-1]}"); else prefix=(); fi
          opts=("${(@f)$(skamgr _complete "${prefix[@]}" 2>/dev/null)}")
          if [[ -n "$opts[1]" ]]; then compadd -- "${opts[@]}"; else _files; fi
        }
        compdef _skamgr skamgr
        """#
    case "bash":
      return #"""
        _skamgr() {
          local item cur="${COMP_WORDS[COMP_CWORD]}"
          COMPREPLY=()
          while IFS= read -r item; do
            [[ -n "$item" && "$item" == "$cur"* ]] && COMPREPLY+=("$item")
          done < <(skamgr _complete "${COMP_WORDS[@]:1:COMP_CWORD-1}" 2>/dev/null)
        }
        complete -o default -F _skamgr skamgr
        """#
    case "fish":
      return #"""
        function __skamgr
            set -l args (commandline -opc)
            set -e args[1]
            command skamgr _complete $args 2>/dev/null
        end
        complete -c skamgr -a '(__skamgr)'
        """#
    default: throw UsageError("Choose zsh, bash, or fish", topic: "completion")
    }
  }
}
