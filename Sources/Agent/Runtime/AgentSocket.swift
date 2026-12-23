// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

final class AgentSocket: @unchecked Sendable {
  let fd: Int32
  init(_ descriptor: Int32 = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)) throws {
    try require(descriptor >= 0, "Cannot create agent socket")
    fd = descriptor
    try require(fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, "Cannot protect socket descriptor")
    var tv = timeval(tv_sec: 5, tv_usec: 0)
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout.size(ofValue: tv)))
  }
  deinit { close(fd) }
  // Only the process holding the listener lock may remove a stale endpoint.
  static func clearStale(_ path: String) throws {
    var before = stat()
    guard lstat(path, &before) == 0 else {
      try require(errno == ENOENT, "Cannot inspect socket")
      return
    }
    try require(
      before.st_uid == getuid() && before.st_mode & S_IFMT == S_IFSOCK, "Unexpected socket file")
    let probe = try AgentSocket()
    do { try probe.attach(path, listening: false) } catch SocketFailure.refused {
      var current = stat()
      try require(
        lstat(path, &current) == 0 && before.st_dev == current.st_dev
          && before.st_ino == current.st_ino && unlink(path) == 0, "Socket changed during cleanup")
      return
    }
    throw Failure("Socket is already in use")
  }
  private enum SocketFailure: LocalizedError {
    case refused
    var errorDescription: String? { "Socket connection refused" }
  }
  func attach(_ path: String, listening: Bool) throws {
    var address = sockaddr_un()
    let name = path.utf8CString
    try require(
      name.count <= MemoryLayout.size(ofValue: address.sun_path),
      "Unix socket path too long. Use a shorter installation path.")
    address.sun_family = sa_family_t(AF_UNIX)
    address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    withUnsafeMutableBytes(of: &address.sun_path) {
      $0.copyBytes(from: name.map { UInt8(bitPattern: $0) })
    }
    let count = socklen_t(address.sun_len)
    let result = withUnsafePointer(to: &address) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        listening ? Darwin.bind(fd, $0, count) : Darwin.connect(fd, $0, count)
      }
    }
    if !listening && result != 0 && errno == ECONNREFUSED { throw SocketFailure.refused }
    try require(result == 0, "Socket error: \(String(cString:strerror(errno)))")
  }
  func readable() throws -> Bool {
    if stopping != 0 { return false }
    if shutdownReadFD >= 0 {
      var pollFDs = [
        pollfd(fd: fd, events: Int16(POLLIN), revents: 0),
        pollfd(fd: shutdownReadFD, events: Int16(POLLIN), revents: 0),
      ]
      let count = poll(&pollFDs, 2, 200)
      try require(count >= 0 || errno == EINTR, "Socket poll failed")
      if stopping != 0 { return false }
      return count > 0 && pollFDs[0].revents != 0
    }
    var pollFD = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
    let count = poll(&pollFD, 1, 200)
    try require(count >= 0 || errno == EINTR, "Socket poll failed")
    return count > 0
  }
  func acceptClient() throws -> AgentSocket {
    let client = try AgentSocket(accept(fd, nil, nil))
    var uid: uid_t = 0
    var gid: gid_t = 0
    try require(getpeereid(client.fd, &uid, &gid) == 0 && uid == getuid(), "Invalid peer")
    return client
  }
  private func readBytes(_ size: Int, timeout: Double, idle: () -> Void) throws -> Data {
    var bytes = Data(count: size)
    let deadline = ProcessInfo.processInfo.systemUptime + timeout
    try bytes.withUnsafeMutableBytes { (buffer: UnsafeMutableRawBufferPointer) in
      var position = 0
      while position < size {
        try require(
          stopping == 0 && ProcessInfo.processInfo.systemUptime < deadline, "Read timeout")
        if try !readable() {
          idle()
          continue
        }
        let n = recv(fd, buffer.baseAddress!.advanced(by: position), size - position, 0)
        if n < 0 && errno == EINTR { continue }
        try require(n > 0, "Peer closed connection")
        position += n
      }
    }
    return bytes
  }
  func packet(timeout: Double = 15, idle: () -> Void = {}) throws -> Data {
    let size = try SSHFrame.length(readBytes(4, timeout: timeout, idle: idle))
    try require((1...SSHFrame.maximum).contains(size), "Invalid agent frame")
    return try readBytes(size, timeout: timeout, idle: idle)
  }
  func sendPacket(_ bytes: Data) throws {
    let frame = SSHFrame.field(bytes)
    let end = ContinuousClock.now.advanced(by: .seconds(5))
    try frame.withUnsafeBytes { buffer in
      var position = 0
      while position < buffer.count {
        try BoundedIO.wait(fd, event: Int16(POLLOUT), until: end)
        let n = Darwin.send(
          fd, buffer.baseAddress!.advanced(by: position), buffer.count - position, MSG_DONTWAIT)
        if n < 0 && (errno == EINTR || errno == EAGAIN) { continue }
        try require(n > 0, "Socket write failed")
        position += n
      }
    }
  }
}
