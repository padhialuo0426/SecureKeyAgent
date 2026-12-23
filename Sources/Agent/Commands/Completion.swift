// SPDX-License-Identifier: Apache-2.0
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

enum Completion {
  static let shells = ["zsh", "bash", "fish"]
  static let intervals = SigningWindow.choices.map(String.init)
  static let personal = ["session", "always", "deny"]
  static func options(_ previous: [String]) -> [String] {
    guard let cmd = previous.first else {
      return [
        "keys", "policy", "ssh", "gpg", "auth", "sign", "verify", "keygen", "vault-path",
        "security-status",
        "probe", "check", "completion", "help", "--help",
      ]
    }
    let args = Array(previous.dropFirst())
    func sshNames() -> [String] {
      ((try? SSHKeychain.names()) ?? []).filter { (try? SSHIdentity.validateName($0)) != nil }
    }
    func jobs() -> [String] {
      ((try? fm.contentsOfDirectory(atPath: AutomationJob.root.path)) ?? []).filter {
        (try? SSHIdentity.validateName($0)) != nil
      }.sorted()
    }
    func names(_ group: String) -> [String] {
      let native = group == "enclave"
      let files =
        (try? KeyManagerCLI.entries(
          native ? EnclaveKey.folder : NamedSSH.root, extension: native ? ".json" : nil)) ?? []
      return files.filter { (try? SSHIdentity.validateName($0)) != nil }
    }
    switch cmd {
    case "keys":
      guard let action = args.first else {
        return [
          "catalog", "list", "public", "check", "ssh", "gpg", "subkey", "enclave", "serve",
          "socket", "sign", "verify",
        ]
      }
      if args.count == 1 {
        if ["serve", "socket"].contains(action) { return names("named") }
        if ["sign", "verify"].contains(action) {
          return names("enclave").filter { name in
            guard let item = try? EnclaveKey.read(name) else { return false }
            return Catalog.enclave.contains { $0.id == item.algorithm && $0.roles.contains("sign") }
          }
        }
        if ["public", "check"].contains(action) {
          return ((try? KeyManagerCLI.inventory().keys) ?? []).filter {
            action == "public" || ["named", "enclave"].contains($0.protection)
          }.map(\.id)
        }
        if action == "subkey" {
          return ((try? ManagedGPG.list(PolicyStore.load())) ?? []).filter { $0.parent == nil }.map(
            \.fingerprint)
        }
      }
      let types: [Algorithm]
      switch action {
      case "ssh": types = Catalog.ssh
      case "enclave": types = Catalog.enclave
      case "gpg": types = ManagedGPG.algorithms.filter { $0.roles.contains("cert") }
      case "subkey": types = ManagedGPG.algorithms
      default: return []
      }
      if args.count == 2 { return types.map(\.id) }
      guard action != "enclave", args.count >= 3,
        let type = types.first(where: { $0.id == args[2] })
      else { return [] }
      if args.count == 3 { return type.sizes.isEmpty ? ["0"] : type.sizes.map(String.init) }
      if args.count == 4 && action == "gpg" {
        return ["cert", "cert,sign", "cert,auth"] + (type.id == "rsa" ? ["cert,encr"] : [])
      }
      if args.count == 4 && action == "subkey" { return type.roles.filter { $0 != "cert" } }
      if args.count == 5 && ["gpg", "subkey"].contains(action) {
        return ["1d", "1y", "2y", "5y", "0"]
      }
    case "help": return args.isEmpty ? Help.topics : []
    case "completion": return args.isEmpty ? shells : []
    case "auth":
      return args.isEmpty ? ["status"] : []
    case "policy":
      if args.isEmpty { return ["list", "default", "set", "reset", "timeout"] }
      if args == ["default"] { return personal }
      if args == ["timeout"] { return intervals }
      if args[0] == "set" || args[0] == "reset" {
        if args.count == 1 {
          return ["ssh", "gpg", "native", "local", "named", "enclave"]
            + (args[0] == "set" ? ["job"] : [])
        }
        if args.count == 2 {
          switch args[1] {
          case "ssh": return sshNames()
          case "job": return jobs()
          case "native": return ["signing"]
          case "named", "enclave": return names(args[1])
          case "local": return ["identity"]
          case "gpg": return (try? GPGKey.list().map(\.fingerprint)) ?? []
          default: return []
          }
        }
        if args[0] == "set", args.count == 3 {
          if args[1] == "job" { return ["auto", "deny"] }
          return ["local", "native", "named", "enclave"].contains(args[1])
            ? ["always", "deny"] : personal + ["auto"]
        }
        if args[0] == "set", args.count == 4, args[3] == "auto" {
          return args[1] == "ssh"
            ? ["temporary", "persistent"] : (args[1] == "gpg" ? ["temporary"] : [])
        }
      }
    case "gpg":
      if args.isEmpty {
        return [
          "init", "serve", "timeout", "lock", "--list-keys", "--list-secret-keys", "--sign",
          "--decrypt", "--encrypt", "--verify",
        ]
      }
      if args == ["timeout"] { return intervals }
    case "ssh":
      if args.isEmpty {
        return [
          "list", "public", "import", "export", "remove", "serve", "timeout", "lock", "generate",
          "serve-local", "serve-auto", "auto-socket", "auto-public",
        ]
      }
      if args == ["timeout"] { return intervals }
      if args[0] == "serve" { return sshNames().filter { !args.contains($0) } }
      if args.count == 1 && ["remove", "public", "export"].contains(args[0]) { return sshNames() }
      if args.count == 1 && ["serve-auto", "auto-public", "auto-socket"].contains(args[0]) {
        return jobs()
      }
      if args.count == 2 && args[0] == "export" { return ["--output"] }
      if args[0] == "generate" {
        switch args.count {
        case 1: return ["mldsa44-ed25519", "ecdsa"]
        case 2: return ["--algorithm"]
        case 3: return ["mldsa44-ed25519", "ed25519", "ecdsa"]
        case 4: return ["--policy"]
        case 5: return ["auto"]
        default: break
        }
      }
    default: break
    }
    return []
  }
  static func script(_ shell: String) throws -> String {
    switch shell {
    case "zsh":
      return #"""
        #compdef secure-key-agent
        _secure_key_agent() {
          local -a opts prefix
          if (( CURRENT > 2 )); then prefix=("${(@)words[2,CURRENT-1]}"); else prefix=(); fi
          opts=("${(@f)$(secure-key-agent _complete "${prefix[@]}" 2>/dev/null)}")
          if [[ -n "$opts[1]" ]]; then compadd -- "${opts[@]}"; else _files; fi
        }
        compdef _secure_key_agent secure-key-agent
        """#
    case "bash":
      return #"""
        _secure_key_agent() {
          local item cur="${COMP_WORDS[COMP_CWORD]}"
          COMPREPLY=()
          while IFS= read -r item; do
            [[ -n "$item" && "$item" == "$cur"* ]] && COMPREPLY+=("$item")
          done < <(secure-key-agent _complete "${COMP_WORDS[@]:1:COMP_CWORD-1}" 2>/dev/null)
        }
        complete -o default -F _secure_key_agent secure-key-agent
        """#
    case "fish":
      return #"""
        function __secure_key_agent
            set -l args (commandline -opc)
            set -e args[1]
            command secure-key-agent _complete $args 2>/dev/null
        end
        complete -c secure-key-agent -a '(__secure_key_agent)'
        """#
    default: throw Failure("Choose zsh, bash or fish")
    }
  }
}
