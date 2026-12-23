// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

// Pass the native agent's existing Assuan reply pipe to the broker. The internal
// socket carries just an FD and a status byte, never the derived passphrase.
enum GPGPinentry {
  static func path(_ pid: pid_t) -> String { vault.appendingPathComponent("p-\(pid).sock").path }
  static func validate(_ peer: SigningPeer, childOf parent: pid_t) throws {
    guard peer.alive, TerminalSession.info(peer.pid)?.kp_eproc.e_ppid == parent,
      try peer.identity.matchesCurrentBuild(),
      TerminalSession.info(peer.pid)?.kp_eproc.e_ppid == parent, peer.alive
    else {
      throw Failure("Untrusted pinentry process")
    }
  }
  static func verifyPipe(_ fd: Int32) throws {
    var st = stat()
    var info = pipe_fdinfo()
    let size = Int32(MemoryLayout.size(ofValue: info))
    let flags = fcntl(fd, F_GETFL)
    try require(
      flags >= 0 && flags & O_ACCMODE == O_WRONLY && fstat(fd, &st) == 0
        && st.st_mode & S_IFMT == S_IFIFO && st.st_uid == geteuid()
        && proc_pidfdinfo(getpid(), fd, PROC_PIDFDPIPEINFO, &info, size) == size
        && info.pipeinfo.pipe_handle != 0 && info.pipeinfo.pipe_peerhandle != 0,
      "Pinentry requires an anonymous output pipe")
  }
  static func transfer(_ fd: Int32, sending: Bool, outputFD: Int32 = STDOUT_FILENO) throws -> Int32
  {
    // Darwin CMSG_DATA is 32-bit aligned. One descriptor follows cmsghdr.
    let header = MemoryLayout<cmsghdr>.size
    let size = header + MemoryLayout<Int32>.size
    var b: UInt8 = 1
    let capacity = sending ? size : 1024
    return try withUnsafeTemporaryAllocation(byteCount: capacity, alignment: 8) { control in
      control.initializeMemory(as: UInt8.self, repeating: 0)
      if sending {
        control.storeBytes(
          of: cmsghdr(cmsg_len: socklen_t(size), cmsg_level: SOL_SOCKET, cmsg_type: SCM_RIGHTS),
          as: cmsghdr.self)
        try verifyPipe(outputFD)
        control.storeBytes(of: outputFD, toByteOffset: header, as: Int32.self)
      }
      var message = msghdr()
      message.msg_control = control.baseAddress
      message.msg_controllen = socklen_t(capacity)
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
      var received: [Int32] = []
      var keep = false
      defer { if !keep { received.forEach { close($0) } } }
      var offset = 0
      let total = Int(message.msg_controllen)
      try require(total <= capacity, "Invalid ancillary length")
      while offset + header <= total {
        let h = control.loadUnaligned(fromByteOffset: offset, as: cmsghdr.self)
        let length = Int(h.cmsg_len)
        guard length >= header, length <= total - offset else {
          throw Failure("Malformed ancillary data")
        }
        if h.cmsg_level == SOL_SOCKET && h.cmsg_type == SCM_RIGHTS {
          for pos in stride(from: offset + header, through: offset + length - 4, by: 4) {
            received.append(control.loadUnaligned(fromByteOffset: pos, as: Int32.self))
          }
        }
        offset += (length + 3) & ~3
      }
      try require(
        b == 1 && total == size && received.count == 1
          && message.msg_flags & (MSG_TRUNC | MSG_CTRUNC) == 0, "Expected exactly one descriptor")
      let output = received[0]
      try require(output > 2 && fcntl(output, F_SETFD, FD_CLOEXEC) == 0, "Invalid descriptor")
      try verifyPipe(output)
      try BoundedIO.nonblocking(output)
      keep = true
      return output
    }
  }

  static func request(confirmation: Bool = false, waitForSocket: Bool = false) throws {
    let agent = getppid()
    let name = path(agent)
    if waitForSocket {
      for _ in 0..<100 where !fm.fileExists(atPath: name) && getppid() == agent {
        usleep(10_000)
      }
    }
    // Never provide a generic, unclassified PIN outside a broker transaction.
    let channel = try AgentSocket()
    try channel.attach(name, listening: false)
    guard let broker = SigningPeer(channel), broker.alive,
      TerminalSession.info(agent)?.kp_eproc.e_ppid == broker.pid,
      try broker.identity.matchesCurrentBuild(), broker.alive, getppid() == agent
    else { throw Failure("Untrusted GPG broker") }
    try channel.sendPacket(Data([confirmation ? 2 : 1]))
    if !confirmation { _ = try transfer(channel.fd, sending: true) }
    try require(channel.packet(timeout: 180) == Data([1]), "Approval denied")
  }
  static func respond(
    listener: AgentSocket, backend: Process, confirm: @escaping () throws -> Void,
    operation: (Int32, () throws -> Void) throws -> Void
  )
    throws
  {
    try respond(
      listener: listener, child: backend.processIdentifier,
      verifyChild: {
        try require(backend.isRunning, "Agent exited")
        try GPGTools.verifyAgent(backend)
      }, confirm: confirm, operation: operation)
  }

  static func respond(
    listener: AgentSocket, child: pid_t, verifyChild: @escaping () throws -> Void,
    confirm: (() throws -> Void)? = nil, operation: (Int32, () throws -> Void) throws -> Void
  ) throws {
    let channel = try listener.acceptClient()
    guard let peer = SigningPeer(channel) else { throw Failure("Missing pinentry identity") }
    try verifyChild()
    try validate(peer, childOf: child)
    var wait = timeval(tv_sec: 3, tv_usec: 0)
    try require(
      setsockopt(
        channel.fd, SOL_SOCKET, SO_RCVTIMEO, &wait, socklen_t(MemoryLayout.size(ofValue: wait)))
        == 0, "Cannot bound callback")
    let kind = try channel.packet(timeout: 3)
    if kind == Data([2]), let confirm {
      try validate(peer, childOf: child)
      try verifyChild()
      try confirm()
      try validate(peer, childOf: child)
      try verifyChild()
      try channel.sendPacket(Data([1]))
      return
    }
    try require(kind == Data([1]), "Unknown prompt")
    let output = try transfer(channel.fd, sending: false)
    defer { close(output) }
    do {
      try validate(peer, childOf: child)
      try verifyChild()
      try operation(output) {
        try validate(peer, childOf: child)
        try verifyChild()
        try verifyPipe(output)
      }
      try channel.sendPacket(Data([1]))
    } catch {
      try? channel.sendPacket(Data([0]))
      throw error
    }
  }
}
