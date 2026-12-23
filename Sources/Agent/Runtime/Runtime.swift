// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

struct Failure: LocalizedError, CustomStringConvertible {
  var errorDescription: String? { description }
  let description: String
  init(_ text: String) { description = text }
}
func require(_ condition: Bool, _ message: String) throws {
  if !condition { throw Failure(message) }
}
func warn(_ message: String) {
  try? FileHandle.standardError.write(contentsOf: Data((message + "\n").utf8))
}
func out(_ message: String) {
  do { try FileHandle.standardOutput.write(contentsOf: Data((message + "\n").utf8)) } catch {
    exit(1)
  }
}
var fm: FileManager { FileManager.default }
// Resolve the actual binary even when called through PATH or the pinentry/askpass symlinks.
let executable = (Bundle.main.executableURL ?? URL(fileURLWithPath: CommandLine.arguments[0]))
  .resolvingSymlinksInPath()
let vault = ManagerBuild.directory(
  home: URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true),
  binary: executable)

func checkManagerLocation(_ command: String?) throws {
  guard ManagerBuild.production else { return }
  let app = executable.deletingLastPathComponent().deletingLastPathComponent()
    .deletingLastPathComponent()
  try require(
    executable.path.hasSuffix(".app/Contents/Helpers/" + ManagerBuild.helper)
      && Bundle(url: app)?.bundleIdentifier == ManagerBuild.identifier,
    "Run the manager helper from SecureKeyAgent.app")
  try require(ProcessSecurity.inspect().hardened, "Manager requires Hardened Runtime")
  // Diagnostics never initialize a vault. Validate any existing location before reading metadata.
  guard let command,
    !["vault-path", "security-status", "_verify-parent", "help", "--help", "-h"].contains(command)
  else { return }
  let home = URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
  for path in [".local", ".local/share"] {
    let parent = home.appendingPathComponent(path)
    if mkdir(parent.path, 0o700) != 0 && errno != EEXIST {
      throw Failure("Cannot prepare library directory")
    }
    var st = stat()
    try require(
      lstat(parent.path, &st) == 0 && st.st_mode & S_IFMT == S_IFDIR
        && st.st_uid == getuid() && st.st_mode & 0o022 == 0,
      "Unexpected library parent: " + parent.path)
  }
  try secureDirectory(vault)
}
let gpgHome = vault.appendingPathComponent("gpg")
let authSocket = vault.appendingPathComponent("agent.sock").path
let identity = vault.appendingPathComponent("identity")
let sshPublic = identity.appendingPathExtension("pub")
#if INTEGRATION_FIXTURE && BUNDLED_GPG_TEST
  let bundledTools: URL? = executable.deletingLastPathComponent()
#else
  let bundledTools = ManagerBuild.production ? executable.deletingLastPathComponent() : nil
#endif
let binaryDir = "/opt/homebrew/bin/"
let childEnv = [
  "PATH": ManagerBuild.production ? "/usr/bin:/bin" : "/usr/bin:/bin:/opt/homebrew/bin",
  "HOME": NSHomeDirectory(), "LANG": "en_US.UTF-8",
  "GNUPGHOME": gpgHome.path,
  "SSH_ASKPASS": (bundledTools ?? vault).appendingPathComponent("askpass").path,
  "SSH_ASKPASS_REQUIRE": "force",
]

func secureDirectory(_ url: URL) throws {
  if mkdir(url.path, 0o700) != 0 && errno != EEXIST { throw Failure("Cannot create \(url.path)") }
  var s = stat()
  try require(
    lstat(url.path, &s) == 0 && (s.st_mode & S_IFMT) == S_IFDIR && s.st_uid == getuid()
      && s.st_mode & 0o077 == 0, "Require a private, owner-only directory: \(url.path)")
}
func regular(_ url: URL) throws {
  var s = stat()
  try require(
    lstat(url.path, &s) == 0 && (s.st_mode & S_IFMT) == S_IFREG && s.st_uid == getuid()
      && s.st_mode & 0o077 == 0, "Missing or unsafe file: \(url.lastPathComponent)")
}
func readBoundedFile(_ url: URL, limit: Int = 256 * 1024 * 1024) throws -> Data {
  let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
  try require(fd >= 0, "Cannot open file: \(url.lastPathComponent)")
  defer { close(fd) }
  var s = stat()
  try require(
    fstat(fd, &s) == 0 && (s.st_mode & S_IFMT) == S_IFREG && s.st_size >= 0
      && s.st_size <= Int64(limit),
    "Expected a regular file up to \(limit / (1024 * 1024)) MiB")
  let count = Int(s.st_size)
  if count == 0 { return Data() }
  var data = Data(count: count)
  try data.withUnsafeMutableBytes { buffer in
    var offset = 0
    while offset < count {
      let n = read(fd, buffer.baseAddress!.advanced(by: offset), count - offset)
      if n < 0 && errno == EINTR { continue }
      try require(n > 0, "File changed or read failed")
      offset += n
    }
  }
  return data
}
func helper(_ name: String) throws -> URL {
  if bundledTools != nil {
    let bundled = executable.deletingLastPathComponent().appendingPathComponent(name)
    try require(
      bundled.resolvingSymlinksInPath().path == executable.path, "Missing bundled helper: " + name)
    return bundled
  }
  let link = vault.appendingPathComponent(name)
  if symlink(executable.path, link.path) != 0 {
    try require(
      errno == EEXIST && link.resolvingSymlinksInPath() == executable, "Unexpected helper path")
  }
  return link
}
func lock<T>(_ name: String, wait: Double = 0, _ operation: () throws -> T) throws -> T {
  let fd = open(
    vault.appendingPathComponent(name + ".lock").path, O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_RDWR,
    0o600)
  try require(fd >= 0, "Cannot open lock")
  defer { close(fd) }
  let deadline = wait > 0 ? ProcessInfo.processInfo.systemUptime + wait : 0
  while flock(fd, LOCK_EX | LOCK_NB) != 0 {
    guard wait > 0, stopping == 0, ProcessInfo.processInfo.systemUptime < deadline else {
      throw Failure("Another SecureKeyAgent operation is running")
    }
    usleep(25_000)
  }
  return try operation()
}
func process(
  _ path: String, _ args: [String], env: [String: String] = childEnv,
  interactive: Bool = false, quiet: Bool = false
) throws -> Process {
  let p = Process()
  p.executableURL = URL(fileURLWithPath: path)
  p.arguments = args
  p.environment = env
  if !interactive { p.standardInput = FileHandle.nullDevice }
  if quiet {
    p.standardOutput = FileHandle.nullDevice
    p.standardError = FileHandle.nullDevice
  }
  try p.run()
  return p
}
func stop(_ p: Process) {
  if p.isRunning {
    p.terminate()
    for _ in 0..<100 where p.isRunning { usleep(10000) }
    if p.isRunning { kill(p.processIdentifier, SIGKILL) }
  }
  p.waitUntilExit()
}
func run(
  _ path: String, _ args: [String], env: [String: String] = childEnv, interactive: Bool = false,
  limit: Int = 120, quiet: Bool = false
) throws {
  let p = try process(path, args, env: env, interactive: interactive, quiet: quiet)
  if limit > 0 {
    let until = ProcessInfo.processInfo.systemUptime + Double(limit)
    while p.isRunning && ProcessInfo.processInfo.systemUptime < until && stopping == 0 {
      usleep(20000)
    }
    if p.isRunning {
      stop(p)
      throw Failure("Operation interrupted or timed out")
    }
  }
  p.waitUntilExit()
  try require(
    p.terminationReason == .exit && p.terminationStatus == 0,
    "\((path as NSString).lastPathComponent) failed (\(p.terminationStatus))")
}
// A signal handler must not invoke Swift allocation or Foundation APIs.
// A non-blocking self-pipe wakes poll() loops immediately using async-signal-safe write(2).
nonisolated(unsafe) var stopping: sig_atomic_t = 0
nonisolated(unsafe) var shutdownReadFD: Int32 = -1
nonisolated(unsafe) var shutdownWriteFD: Int32 = -1
func handleShutdown() {
  if shutdownReadFD < 0 {
    var fds: [Int32] = [-1, -1]
    if pipe(&fds) == 0 {
      for fd in fds {
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        let flags = fcntl(fd, F_GETFL)
        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }
      }
      shutdownReadFD = fds[0]
      shutdownWriteFD = fds[1]
    }
  }
  let trigger: @convention(c) (Int32) -> Void = { _ in
    stopping = 1
    let fd = shutdownWriteFD
    if fd >= 0 {
      var byte: UInt8 = 1
      _ = Darwin.write(fd, &byte, 1)
    }
  }
  signal(SIGINT, trigger)
  signal(SIGTERM, trigger)
  signal(SIGHUP, trigger)
}
