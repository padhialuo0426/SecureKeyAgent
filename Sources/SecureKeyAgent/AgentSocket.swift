import Darwin
import Foundation

enum SSHFrame {
  static let maximum = 262144
  static func number(_ n: Int) -> Data {
    withUnsafeBytes(of: UInt32(n).bigEndian) { Data($0) }
  }
  static func field(_ bytes: Data) -> Data { number(bytes.count) + bytes }
  static func length(_ input: Data) -> Int { input.prefix(4).reduce(0) { ($0 << 8) | Int($1) } }
  static func route(_ request: Data, keys: [SSHIdentity], sign: (SSHIdentity, Data) throws -> Data)
    throws -> Data
  {
    if request == Data([11]) {
      var result = Data([12]) + number(keys.count)
      for key in keys { result += field(key.blob) + field(Data(key.name.utf8)) }
      try require(result.count <= maximum, "Identity list too large")
      return result
    }
    guard request.first == 13, request.count >= 13 else { return Data([5]) }
    let size = length(request.dropFirst())
    guard size <= 8192 && size <= request.count - 13,
      let key = keys.first(where: { $0.blob == request.dropFirst(5).prefix(size) })
    else { return Data([5]) }
    let tail = request.dropFirst(5 + size)
    let flags = length(tail.suffix(4))
    guard length(tail) == tail.count - 8,
      key.algorithm == "ssh-rsa" ? (flags == 2 || flags == 4) : flags == 0
    else { return Data([5]) }
    return try sign(key, request)
  }
  static func response(_ request: Data, publicKey: Data, sign: (Data) throws -> Data) throws -> Data
  {
    if request == Data([11]) {
      return Data([12]) + number(1) + field(publicKey) + field(Data("SecureKeyAgent".utf8))
    }
    let prefix = Data([13]) + field(publicKey)
    // Only accept this identity, one length-delimited message, and zero signature flags.
    let rest = request.dropFirst(prefix.count)
    guard request.starts(with: prefix), rest.count >= 8, length(rest) == rest.count - 8,
      rest.suffix(4) == number(0)
    else { return Data([5]) }
    return try sign(request)
  }
}

final class AgentSocket {
  let fd: Int32
  init(_ descriptor: Int32 = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)) throws {
    try require(descriptor >= 0, "Cannot create agent socket")
    fd = descriptor
    _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
    var tv = timeval(tv_sec: 5, tv_usec: 0)
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout.size(ofValue: tv)))
  }
  deinit { close(fd) }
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
    try require(result == 0, "Socket error: \(String(cString:strerror(errno)))")
  }
  func readable() throws -> Bool {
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
    try SSHFrame.field(bytes).withUnsafeBytes { buffer in
      var position = 0
      while position < buffer.count {
        let n = Darwin.send(
          fd, buffer.baseAddress!.advanced(by: position), buffer.count - position, 0)
        if n < 0 && errno == EINTR { continue }
        try require(n > 0, "Socket write failed")
        position += n
      }
    }
  }
}
