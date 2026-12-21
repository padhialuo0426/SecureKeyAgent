// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

// Pass the native agent's existing Assuan reply pipe to the broker. The internal
// socket carries just an FD and a status byte, never the derived passphrase.
enum GPGPinentry {
  static func path(_ pid: pid_t) -> String { vault.appendingPathComponent("p-\(pid).sock").path }
  static func peerPID(_ fd: Int32) throws -> pid_t {
    var pid: pid_t = 0
    var length = socklen_t(MemoryLayout.size(ofValue: pid))
    try require(
      getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &length) == 0 && pid > 1,
      "Unknown pinentry peer")
    return pid
  }
  static func validate(_ pid: pid_t, childOf: pid_t) throws {
    guard TerminalSession.info(pid)?.kp_eproc.e_ppid == childOf,
      try ProcessSecurity.inspect(pid: pid).hash == ProcessSecurity.inspect().hash,
      TerminalSession.info(pid)?.kp_eproc.e_ppid == childOf
    else { throw Failure("Untrusted pinentry process") }
  }
  static func transfer(_ fd: Int32, sending: Bool) throws -> Int32 {
    // Darwin CMSG_DATA is 32-bit aligned. One descriptor follows cmsghdr.
    let header = MemoryLayout<cmsghdr>.size
    let size = header + MemoryLayout<Int32>.size
    var b: UInt8 = 1
    return try withUnsafeTemporaryAllocation(byteCount: size, alignment: 8) { control in
      control.initializeMemory(as: UInt8.self, repeating: 0)
      if sending {
        control.storeBytes(
          of: cmsghdr(cmsg_len: socklen_t(size), cmsg_level: SOL_SOCKET, cmsg_type: SCM_RIGHTS),
          as: cmsghdr.self)
        control.storeBytes(of: STDOUT_FILENO, toByteOffset: header, as: Int32.self)
      }
      var message = msghdr()
      message.msg_control = control.baseAddress
      message.msg_controllen = socklen_t(size)
      let result = withUnsafeMutablePointer(to: &b) { byte in
        var io = iovec(iov_base: byte, iov_len: 1)
        return withUnsafeMutablePointer(to: &io) { ptr in
          message.msg_iov = ptr
          message.msg_iovlen = 1
          return sending ? sendmsg(fd, &message, 0) : recvmsg(fd, &message, 0)
        }
      }
      try require(result == 1, "Pinentry pipe transfer failed")
      if sending { return -1 }
      let hdr = control.load(as: cmsghdr.self)
      try require(
        message.msg_controllen == size && hdr.cmsg_len == size && hdr.cmsg_level == SOL_SOCKET
          && hdr.cmsg_type == SCM_RIGHTS, "Invalid pinentry pipe")
      let output = control.load(fromByteOffset: header, as: Int32.self)
      guard output >= 0, fcntl(output, F_SETFD, FD_CLOEXEC) == 0 else {
        close(output)
        throw Failure("Bad pipe")
      }
      return output
    }
  }

  static func request() throws {
    let agent = getppid()
    let name = path(agent)
    var s = stat()
    if lstat(name, &s) != 0 && errno == ENOENT {
      // No broker (standalone GnuPG). Preserve per-operation approval.
      return try Passphrase.gpg.emit()
    }
    let channel = try AgentSocket()
    try channel.attach(name, listening: false)
    let pid = try peerPID(channel.fd)
    guard TerminalSession.info(agent)?.kp_eproc.e_ppid == pid,
      try ProcessSecurity.inspect(pid: pid).hash == ProcessSecurity.inspect().hash,
      getppid() == agent
    else { throw Failure("Untrusted broker") }
    _ = try transfer(channel.fd, sending: true)
    try require(channel.packet(timeout: 180) == Data([1]), "Approval denied")
  }
  static func respond(listener: AgentSocket, backend: Process, operation: (Int32) throws -> Void)
    throws
  {
    let channel = try listener.acceptClient()
    let pid = try peerPID(channel.fd)
    try require(backend.isRunning, "Agent exited")
    try validate(pid, childOf: backend.processIdentifier)
    var wait = timeval(tv_sec: 3, tv_usec: 0)
    setsockopt(
      channel.fd, SOL_SOCKET, SO_RCVTIMEO, &wait, socklen_t(MemoryLayout.size(ofValue: wait)))
    let output = try transfer(channel.fd, sending: false)
    defer { close(output) }
    do {
      try operation(output)
      try channel.sendPacket(Data([1]))
    } catch {
      try? channel.sendPacket(Data([0]))
      throw error
    }
  }
}
