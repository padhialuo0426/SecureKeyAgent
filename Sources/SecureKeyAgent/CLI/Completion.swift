// SPDX-License-Identifier: Apache-2.0
import Foundation

enum Completion {
  static let shells = ["zsh", "bash", "fish"]
  static let intervals = SigningWindow.choices.map(String.init)
  static let personal = ["session", "always", "deny"]
  static func options(_ previous: [String]) -> [String] {
    guard let cmd = previous.first else {
      return [
        "policy", "ssh", "gpg", "auth", "sign", "verify", "keygen", "vault-path", "security-status",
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
    switch cmd {
    case "help": return args.isEmpty ? Help.topics : []
    case "completion": return args.isEmpty ? shells : []
    case "auth":
      if args.isEmpty { return ["status", "upgrade"] }
      if args == ["upgrade"] { return ["ssh", "local-ssh", "gpg"] }
      if args == ["upgrade", "ssh"] { return sshNames() }
    case "policy":
      if args.isEmpty { return ["list", "default", "set", "reset", "timeout"] }
      if args == ["default"] { return personal }
      if args == ["timeout"] { return intervals }
      if args[0] == "set" || args[0] == "reset" {
        if args.count == 1 {
          return ["ssh", "gpg", "native", "local"] + (args[0] == "set" ? ["job"] : [])
        }
        if args.count == 2 {
          switch args[1] {
          case "ssh": return sshNames()
          case "job": return jobs()
          case "native": return ["signing"]
          case "local": return ["identity"]
          case "gpg": return (try? GPGKey.list().map(\.fingerprint)) ?? []
          default: return []
          }
        }
        if args[0] == "set", args.count == 3 {
          if args[1] == "job" { return ["auto", "deny"] }
          return ["local", "native"].contains(args[1]) ? ["always", "deny"] : personal + ["auto"]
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
