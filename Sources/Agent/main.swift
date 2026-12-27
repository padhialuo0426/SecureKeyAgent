// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

nonisolated var usage: String { Help.render() }

func main(_ rawArgs: [String]) throws {
  umask(0o077)
  var limit = rlimit(rlim_cur: 0, rlim_max: 0)
  try require(setrlimit(RLIMIT_CORE, &limit) == 0, "Cannot disable core dumps")
  signal(SIGPIPE, SIG_IGN)

  var args = rawArgs
  if let idx = args.firstIndex(of: "--no-color") {
    TerminalStyle.forceNoColor = true
    args.remove(at: idx)
  }

  try checkManagerLocation(args.first)
  let role = (CommandLine.arguments[0] as NSString).lastPathComponent
  if role == "named-askpass" { return try NamedSSH.ask() }
  if role == "pinentry" { return try pinentry() }

  if args.first == "_complete" {
    let opts = Completion.options(Array(args.dropFirst()))
    if !opts.isEmpty { out(opts.joined(separator: "\n")) }
    return
  }
  if args == ["--version"] || args == ["version"] {
    out("SecureKeyAgent \(ManagerBuild.version) (\(ManagerBuild.build))")
    return
  }
  if args.first == "help" { return try Help.show(Array(args.dropFirst())) }
  if let last = args.last, ["--help", "-h"].contains(last), args.first != "gpg" || args.count == 2 {
    return try Help.show(Array(args.dropLast()))
  }
  try ActivityLog.track(ActivityLog.action(args)) { try dispatch(args) }
}

private func dispatch(_ args: [String]) throws {
  switch args.first {
  // Internal GUI / service IPC commands
  case "_activity" where args.count == 1:
    try secureDirectory(vault)
    try KeyManagerCLI.printJSON(ActivityLog.read(in: ActivityLog.directory))
  case "_rotation":
    try KeyRotation.main(Array(args.dropFirst()))
    VaultNotifier.post()
  case "_backup":
    try BackupArchive.main(Array(args.dropFirst()))
    if args.dropFirst().first == "restore" { VaultNotifier.post() }
  case "_service": try AgentService.main(Array(args.dropFirst()))
  case "_export": try PrivateExport.main(Array(args.dropFirst()))
  case "_krl" where args.count == 4:
    try SSHRevocation.export(args[1], fingerprint: args[2], path: args[3])
  case "_certificate":
    try CertificateManagement.main(Array(args.dropFirst()))
    VaultNotifier.post()
  case "_delete":
    try KeyRemoval.main(Array(args.dropFirst()))
    VaultNotifier.post()
  case "_device": try HardwareSession.run(Array(args.dropFirst()))
  case "_grant": try DesktopGrant.apply(Array(args.dropFirst()))
  case "_private-agent" where args.count == 1: try PrivateAgent.activate()
  case "_verify-parent" where args.count == 1: try ProcessSecurity.validateParent()

  // Public skamgr CLI commands
  case nil, "--help", "-h": out(usage)
  case "ls": try CLI.ls(Array(args.dropFirst()))
  case "status": try CLI.status(Array(args.dropFirst()))
  case "pub": try CLI.pub(Array(args.dropFirst()))
  case "policy": try PolicyCommand.main(Array(args.dropFirst()))
  case "lock": try CLI.lock(Array(args.dropFirst()))
  case "enclave": try CLI.enclave(Array(args.dropFirst()))
  case "meta": try KeyMetadataStore.main(Array(args.dropFirst()))
  case "doctor": try CLI.doctor(Array(args.dropFirst()))
  case "completion":
    guard args.count == 2 else {
      throw UsageError("Missing shell name", hint: "Usage: skamgr completion <zsh|bash|fish>", topic: "completion")
    }
    out(try Completion.script(args[1]))
  case "ssh": try SSHImport.main(Array(args.dropFirst()))
  case "gpg": try dispatchGPG(Array(args.dropFirst()))
  default:
    throw UsageError("Unknown command '\(args[0])'")
  }
}

private func dispatchGPG(_ args: [String]) throws {
  guard let sub = args.first else {
    throw UsageError("Missing gpg subcommand", topic: "gpg")
  }
  switch sub {
  case "serve" where args.count == 1:
    try GPGProxy.serve()
  case "init" where args.count == 1:
    try GPGAgent.initialize()
  case "import" where args.count == 2:
    try GPGImport.add(path: args[1])
    VaultNotifier.post()
  case "import" where args.count == 3 && args[2] == "--passphrase-stdin":
    try GPGImport.add(path: args[1], passphraseStdin: true)
    VaultNotifier.post()
  case "import-contact" where args.count == 2:
    let fprs = try GPGFileCrypto.importContact(path: args[1])
    for fpr in fprs { out("gpg:" + fpr) }
  case "remove-contact" where args.count == 2:
    try GPGFileCrypto.removeContact(fingerprint: args[1])
    out("Removed contact " + args[1])
  case "sign-file":
    try dispatchGPGSignFile(Array(args.dropFirst()))
  case "verify-file" where args.count == 3:
    try GPGFileCrypto.verify(filePath: args[1], sigPath: args[2])
  case "encrypt-file":
    try dispatchGPGEncryptFile(Array(args.dropFirst()))
  case "decrypt-file" where args.count == 3:
    try GPGFileCrypto.decrypt(filePath: args[1], outputPath: args[2])
  case "new" where args.count == 6, "subkey" where args.count == 6:
    guard let size = Int(args[3]) else {
      throw UsageError("Invalid bit size '\(args[3])'", topic: "gpg")
    }
    let id = try ManagedGPG.generate(
      args[1], algorithm: args[2], bits: size, role: args[4], expiry: args[5], sub: sub == "subkey")
    VaultNotifier.post()
    out(id)
  default:
    try GPGAgent.execute(args)
  }
}

private func dispatchGPGSignFile(_ args: [String]) throws {
  var positional: [String] = []
  var output: String?
  var armor = true
  var i = 0
  while i < args.count {
    switch args[i] {
    case "-o", "--output":
      guard i + 1 < args.count else { throw UsageError("Missing value for -o", topic: "gpg") }
      output = args[i + 1]
      i += 2
    case "--binary":
      armor = false
      i += 1
    default:
      positional.append(args[i])
      i += 1
    }
  }
  guard positional.count == 2 else {
    throw UsageError("Usage: skamgr gpg sign-file <key> <file> [-o <sig>] [--binary]", topic: "gpg")
  }
  try GPGFileCrypto.sign(
    selector: positional[0], filePath: positional[1], outputPath: output, armor: armor)
}

private func dispatchGPGEncryptFile(_ args: [String]) throws {
  var recipients: [String] = []
  var positional: [String] = []
  var output: String?
  var armor = true
  var i = 0
  while i < args.count {
    switch args[i] {
    case "-r", "--recipient":
      guard i + 1 < args.count else { throw UsageError("Missing value for -r", topic: "gpg") }
      recipients.append(args[i + 1])
      i += 2
    case "-o", "--output":
      guard i + 1 < args.count else { throw UsageError("Missing value for -o", topic: "gpg") }
      output = args[i + 1]
      i += 2
    case "--binary":
      armor = false
      i += 1
    default:
      positional.append(args[i])
      i += 1
    }
  }
  guard positional.count == 1, !recipients.isEmpty else {
    throw UsageError(
      "Usage: skamgr gpg encrypt-file -r <key> [-r <key2>...] <file> [-o <out>] [--binary]",
      topic: "gpg")
  }
  try GPGFileCrypto.encrypt(
    recipients: recipients, filePath: positional[0], outputPath: output, armor: armor)
}

do { try main(Array(CommandLine.arguments.dropFirst())) } catch let error as UsageError {
  warn("skamgr: " + error.description)
  exit(2)
} catch {
  if let failure = error as? Failure {
    warn("skamgr: " + failure.description)
  } else {
    warn("skamgr: " + error.localizedDescription)
  }
  exit(1)
}
