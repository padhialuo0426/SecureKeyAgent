// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

nonisolated var usage: String { Help.render() }
func main(_ args: [String]) throws {
  umask(0o077)
  var limit = rlimit(rlim_cur: 0, rlim_max: 0)
  try require(setrlimit(RLIMIT_CORE, &limit) == 0, "Cannot disable core dumps")
  signal(SIGPIPE, SIG_IGN)
  try checkManagerLocation(args.first)
  let role = (CommandLine.arguments[0] as NSString).lastPathComponent
  if role == "named-askpass" { return try NamedSSH.ask() }
  if role == "job-askpass" { return try AutomationJob.ask() }
  if role == "askpass" { return try askpass() }
  if role == "pinentry" { return try pinentry() }
  if args.first == "_complete" {
    let opts = Completion.options(Array(args.dropFirst()))
    if !opts.isEmpty { out(opts.joined(separator: "\n")) }
    return
  }
  if args.first == "help" { return try Help.show(Array(args.dropFirst())) }
  if let last = args.last, ["--help", "-h"].contains(last) {
    return try Help.show(Array(args.dropLast()))
  }
  try ActivityLog.track(ActivityLog.action(args)) { try dispatch(args) }
}
private func dispatch(_ args: [String]) throws {
  switch args.first {
  case "_activity" where args.count == 1:
    try secureDirectory(vault)
    try KeyManagerCLI.printJSON(ActivityLog.read(in: ActivityLog.directory))
  case "completion" where args.count == 2: out(try Completion.script(args[1]))

  case "_rotation": try KeyRotation.main(Array(args.dropFirst()))
  case "_backup": try BackupArchive.main(Array(args.dropFirst()))
  case "_service": try AgentService.main(Array(args.dropFirst()))
  case "keys": try KeyManagerCLI.main(Array(args.dropFirst()))
  case "_export": try PrivateExport.main(Array(args.dropFirst()))
  case "_krl" where args.count == 4:
    try SSHRevocation.export(args[1], fingerprint: args[2], path: args[3])
  case "_certificate": try CertificateManagement.main(Array(args.dropFirst()))
  case "_delete": try KeyRemoval.main(Array(args.dropFirst()))
  case "_device": try HardwareSession.run(Array(args.dropFirst()))
  case "_grant": try DesktopGrant.apply(Array(args.dropFirst()))
  case "policy": try PolicyCommand.main(Array(args.dropFirst()))
  case "ssh"
  where args.count == 7 && args[1] == "generate" && args[3] == "--algorithm"
    && args[5] == "--policy" && args[6] == "auto":
    try AutomationJob.generate(args[2], kind: args[4])
  case "ssh" where args.count == 3 && args[1] == "serve-auto": try AutomationJob.serve(args[2])
  case "ssh" where args.count == 3 && args[1] == "auto-socket":
    _ = try AutomationJob.read(args[2])
    out(AutomationJob.socket(args[2]))
  case "ssh" where args.count == 3 && args[1] == "auto-public":
    out(try AutomationJob.read(args[2]).line)
  case "_private-agent" where args.count == 1: try PrivateAgent.activate()
  case "_verify-parent" where args.count == 1: try ProcessSecurity.validateParent()
  case "security-status" where args.count == 1: try ProcessSecurity.report()
  case "auth" where args == ["auth", "status"]: try OwnerAuthentication.status()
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
  case "gpg" where args == ["gpg", "serve"]: try GPGProxy.serve()
  case "gpg" where args == ["gpg", "lock"]: try GPGSettings.revoke()
  case "gpg" where (2...3).contains(args.count) && args[1] == "timeout":
    try GPGSettings.set(args.dropFirst(2).first)
  case "gpg" where args == ["gpg", "init"]: try GPGAgent.initialize()
  case "gpg" where args.count == 3 && args[1] == "import":
    try GPGImport.add(path: args[2])
  case "gpg" where args.count == 4 && args[1] == "import" && args[3] == "--passphrase-stdin":
    try GPGImport.add(path: args[2], passphraseStdin: true)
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
