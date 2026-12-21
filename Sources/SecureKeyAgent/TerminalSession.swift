import CryptoKit
import Darwin
import Foundation

// A macOS login session can be owned by root's login(1). Query its public BSD
// session metadata rather than trusting the caller's environment or parent PID.
struct TerminalSession: Hashable {
  let uid: uid_t
  let sid: pid_t
  let tty: dev_t
  let seconds: Int64
  let micros: Int64

  static func info(_ pid: pid_t) -> kinfo_proc? {
    var entry = kinfo_proc()
    var length = MemoryLayout.size(ofValue: entry)
    var mib = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
    guard pid > 1, sysctl(&mib, 4, &entry, &length, nil, 0) == 0,
      length == MemoryLayout.size(ofValue: entry), entry.kp_proc.p_pid == pid,
      entry.kp_proc.p_stat != SZOMB
    else { return nil }
    return entry
  }
  static func identify(_ pid: pid_t) -> Self? {
    let sid = getsid(pid)
    guard let process = info(pid), let leader = info(sid),
      process.kp_eproc.e_ucred.cr_uid == geteuid(),
      process.kp_eproc.e_tdev != -1,
      process.kp_eproc.e_tdev == leader.kp_eproc.e_tdev, getsid(sid) == sid, getsid(pid) == sid
    else { return nil }
    let time = leader.kp_proc.p_starttime
    guard time.tv_sec > 0 else { return nil }
    return Self(
      uid: geteuid(), sid: sid, tty: leader.kp_eproc.e_tdev, seconds: Int64(time.tv_sec),
      micros: Int64(time.tv_usec))
  }
  var alive: Bool {
    guard let leader = Self.info(sid) else { return false }
    return leader.kp_eproc.e_tdev == tty && leader.kp_proc.p_starttime.tv_sec == seconds
      && leader.kp_proc.p_starttime.tv_usec == micros
  }
  var tag: String {
    let material = "\(uid):\(sid):\(tty):\(seconds):\(micros)"
    return SHA256.hash(data: Data(material.utf8)).prefix(8).map { String(format: "%02x", $0) }
      .joined()
  }
}

// Match exec checks the kernel-derived terminal against the path selector and
// asks the running agent before OpenSSH attempts to reuse an existing master.
enum ConnectionSharing {
  static let prefix = Data([27]) + SSHFrame.field(Data("mux-check@secure-key-agent.local".utf8))
  static let directory = URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent(".ssh/cm")
  static func check(_ name: String, hash: String) throws {
    guard let session = TerminalSession.identify(getpid()),
      ProcessInfo.processInfo.environment["SKA_SESSION"] == session.tag
    else { exit(1) }
    try SSHIdentity.validateName(name)
    let socket = try AgentSocket()
    try socket.attach(authSocket, listening: false)
    try socket.sendPacket(prefix + Data((name + " " + hash).utf8))
    if try socket.packet(timeout: 2) != Data([6]) { exit(1) }
  }

  static func path(_ hash: String, session: TerminalSession) throws -> String {
    try require(
      hash.utf8.count == 40
        && hash.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) },
      "Invalid connection hash")
    try secureDirectory(directory)
    return directory.appendingPathComponent(session.tag + "-" + hash).path
  }
  static func isSocket(_ path: String) -> Bool {
    var s = stat()
    return lstat(path, &s) == 0 && s.st_mode & S_IFMT == S_IFSOCK && s.st_uid == getuid()
  }
  static func stopListening(_ path: String) {
    guard isSocket(path) else { return }
    // -O stop closes the listener, never the user's active shells.
    try? run(
      "/usr/bin/ssh", ["-F", "/dev/null", "-S", path, "-O", "stop", "localhost"], limit: 2,
      quiet: true)
  }
}
