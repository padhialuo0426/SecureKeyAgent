// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

let usage = """
  SecureKeyAgent · macOS

  Generate a key pair in Secure Enclave · ML-DSA-87 file signatures
    secure-key-agent keygen
    secure-key-agent sign FILE SIGNATURE
    secure-key-agent verify PUB FILE SIGNATURE

  Import and encrypt existing OpenSSH keys · macOS Keychain
    secure-key-agent ssh import NAME PRIVATE_KEY_FILE
    secure-key-agent ssh list
    secure-key-agent ssh timeout [1|2|5|10|30]    Minutes per terminal session and key
    secure-key-agent ssh lock                     Revoke current signing approvals
    secure-key-agent ssh public NAME
    secure-key-agent ssh export NAME --output NEW_FILE  Restore original private key with macOS approval
    secure-key-agent ssh serve [NAME ...]
    secure-key-agent ssh remove NAME SHA256:FINGERPRINT

  Generate a local OpenSSH key · encrypted file
    secure-key-agent ssh generate mldsa44-ed25519|ecdsa
    secure-key-agent ssh serve-local

  GnuPG · dedicated keyring
    secure-key-agent gpg init
    secure-key-agent gpg serve
    secure-key-agent gpg timeout [1|2|5|10|30]
    secure-key-agent gpg lock
    secure-key-agent gpg ARGS...

  Authorization · Touch ID, Apple Watch or Mac login password
    secure-key-agent auth status
    secure-key-agent auth upgrade ssh NAME
    secure-key-agent auth upgrade gpg
    secure-key-agent auth upgrade local-ssh

  Diagnostics
    secure-key-agent security-status            Check process protections and locked memory
    secure-key-agent vault-path
    secure-key-agent probe                      Test that unattended access is denied
    secure-key-agent check                      Test with two system prompts
  """
func main(_ args: [String]) throws {
  umask(0o077)
  var limit = rlimit(rlim_cur: 0, rlim_max: 0)
  try require(setrlimit(RLIMIT_CORE, &limit) == 0, "Cannot disable core dumps")
  signal(SIGPIPE, SIG_IGN)
  if executable.path == installedExecutable.path {
    try require(
      ProcessSecurity.inspect().hardened,
      "Installed build requires Hardened Runtime. Run make install.")
  }
  let role = (CommandLine.arguments[0] as NSString).lastPathComponent
  if role == "askpass" { return try askpass() }
  if role == "pinentry" { return try pinentry() }
  switch args.first {
  case "_private-agent" where args.count == 1: try PrivateAgent.activate()
  case "_verify-parent" where args.count == 1: try ProcessSecurity.validateParent()
  case "security-status" where args.count == 1: try ProcessSecurity.report()
  case "auth" where args == ["auth", "status"]: try OwnerAuthentication.status()
  case "auth" where args == ["auth", "upgrade", "gpg"]: try Passphrase.gpg.upgrade()
  case "auth" where args == ["auth", "upgrade", "local-ssh"]: try Passphrase.ssh.upgrade()
  case "auth" where args.count == 4 && args[1] == "upgrade" && args[2] == "ssh":
    try SSHKeychain.upgrade(args[3])
  case "vault-path" where args.count == 1: out(vault.path)
  case nil, "help", "--help", "-h": out(usage)
  case "check" where args.count == 1, "probe" where args.count == 1: try check(args[0] == "check")
  case "keygen" where args.count == 1: try SecureEnclaveSigner.generate()
  case "sign" where args.count == 3:
    try SecureEnclaveSigner.sign(URL(fileURLWithPath: args[1]), URL(fileURLWithPath: args[2]))
  case "verify" where args.count == 4:
    try SecureEnclaveSigner.verify(
      URL(fileURLWithPath: args[1]), URL(fileURLWithPath: args[2]), URL(fileURLWithPath: args[3]))
  case "ssh" where args.count == 3 && args[1] == "generate": try SSHAgent.generate(args[2])
  case "ssh" where args == ["ssh", "serve-local"]: try SSHAgent.serve()
  case "gpg" where args == ["gpg", "serve"]: try GPGProxy.serve(activated: false)
  case "gpg" where args == ["gpg", "_launch"]: try GPGProxy.serve(activated: true)
  case "gpg" where args == ["gpg", "lock"]: try GPGSettings.revoke()
  case "gpg" where (2...3).contains(args.count) && args[1] == "timeout":
    try GPGSettings.set(args.dropFirst(2).first)
  case "gpg" where args == ["gpg", "init"]: try GPGAgent.initialize()
  case "gpg" where args.count > 1: try GPGAgent.execute(Array(args.dropFirst()))
  case "ssh": try SSHImport.main(Array(args.dropFirst()))
  default: throw Failure(usage)
  }
}
do { try main(Array(CommandLine.arguments.dropFirst())) } catch {
  if let failure = error as? Failure {
    warn("SecureKeyAgent: " + failure.description)
  } else {
    warn("SecureKeyAgent: " + error.localizedDescription)
  }
  exit(1)
}
