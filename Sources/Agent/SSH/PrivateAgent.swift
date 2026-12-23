// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

/// No key is handed to OpenSSH until both bootstrap names have been retired.
/// The agent inherits a detached listener containing exactly our one connection.
/// ssh-add connects only to an authenticated, single-client loader.
enum PrivateAgent {
  typealias Approval = (Int32, () throws -> Void) throws -> Void
  static func listener(_ path: String) throws -> AgentSocket {
    let server = try AgentSocket()
    try server.attach(path, listening: true)
    try require(listen(server.fd, 1) == 0, "Cannot prepare private listener")
    return server
  }
  static func checkQueue(_ fd: Int32) throws {
    var info = socket_fdinfo()
    let size = Int32(MemoryLayout.size(ofValue: info))
    try require(
      proc_pidfdinfo(getpid(), fd, PROC_PIDFDSOCKETINFO, &info, size) == size
        && info.psi.soi_qlen == 1 && info.psi.soi_incqlen == 0,
      "Unexpected connections to private agent")
  }
  static func activate() throws {
    try ProcessSecurity.validateParent()
    try checkQueue(0)
    try require(dup2(0, 3) == 3 && fcntl(3, F_SETFD, 0) == 0, "Cannot activate private agent")
    close(0)
    try require(open("/dev/null", O_RDONLY) == 0, "Cannot isolate worker input")
    let args = (["/usr/bin/ssh-agent", "-D", "-t", "10"] as [String]).map { strdup($0) } + [nil]
    let env =
      (["LISTEN_PID=\(getpid())", "LISTEN_FDS=1", "PATH=/usr/bin:/bin", "HOME=" + vault.path]
      as [String]).map { strdup($0) } + [nil]
    execve("/usr/bin/ssh-agent", args, env)
    throw Failure("Cannot start private agent")
  }
  static func withKey<T>(
    _ bytes: UnsafeMutableRawBufferPointer, wipeAfterWrite: Bool, local: Bool = false,
    job: String? = nil, named: String? = nil, approve: Approval? = nil,
    _ body: (AgentSocket) throws -> T
  ) throws -> T {
    let staging = URL(fileURLWithPath: "/tmp/ska-" + UUID().uuidString)
    try require(mkdir(staging.path, 0o700) == 0, "Private directory unavailable")
    let agent = staging.appendingPathComponent("s").path
    let loader = staging.appendingPathComponent("l").path
    defer {
      unlink(agent)
      unlink(loader)
      rmdir(staging.path)
    }
    let server = try listener(agent)
    let socket = try AgentSocket()
    try socket.attach(agent, listening: false)
    try require(unlink(agent) == 0, "Cannot detach listener")
    try require(PeerIdentity(socket.fd).pid == getpid(), "Unexpected private listener")
    try checkQueue(server.fd)
    let worker = try ForegroundChild(
      executable.path, ["_private-agent"], env: childEnv, input: server.fd)
    return try withExtendedLifetime(worker) {
      try socket.sendPacket(Data([11]))
      try require(
        socket.packet(timeout: 4) == Data([12, 0, 0, 0, 0]),
        "OpenSSH private socket activation unavailable")
      try load(
        bytes, path: loader, agent: socket, local: local, job: job, named: named, approve: approve,
        wipe: wipeAfterWrite)
      return try body(socket)
    }
  }

  private static func load(
    _ material: UnsafeMutableRawBufferPointer, path: String, agent: AgentSocket, local: Bool,
    job: String?, named: String?, approve: Approval?,
    wipe: Bool
  ) throws {
    let server = try listener(path)
    let input = Pipe()
    var environment = childEnv
    // Askpass for local identities must resolve the same user Keychain as the broker.
    if !local { environment["HOME"] = vault.path }
    environment["SSH_AUTH_SOCK"] = path
    if let job {
      environment["SKA_JOB"] = job
      environment["SSH_ASKPASS"] = try helper("job-askpass").path
    }
    if let named {
      environment["SKA_NAMED"] = named
      environment["SSH_ASKPASS"] = try helper("named-askpass").path
    }
    if !local {
      environment["SSH_ASKPASS_REQUIRE"] = "never"
      environment.removeValue(forKey: "SSH_ASKPASS")
    }
    if approve != nil { environment["SKA_FILE_APPROVAL"] = "1" }
    let child = try ForegroundChild(
      "/usr/bin/ssh-add", ["-q", "-k", "-"], env: environment,
      input: input.fileHandleForReading.fileDescriptor)
    try input.fileHandleForReading.close()
    try BoundedIO.wait(server.fd, event: Int16(POLLIN), until: .now.advanced(by: .seconds(5)))
    let connection = try server.acceptClient()
    try require(unlink(path) == 0, "Cannot detach key loader")
    let peer = try PeerIdentity(connection.fd)
    try require(
      peer.pid == child.pid && (try processPath(peer.pid)) == "/usr/bin/ssh-add",
      "Unexpected key loader")
    _ = try peer.verifiedCode()
    let replyPath = GPGPinentry.path(child.pid)
    let callback = approve != nil ? try listener(replyPath) : nil
    defer { if callback != nil { unlink(replyPath) } }
    let dest = input.fileHandleForWriting.fileDescriptor
    try BoundedIO.nonblocking(dest)
    try BoundedIO.send(
      UnsafeRawBufferPointer(material), to: dest, until: .now.advanced(by: .seconds(5)))
    if wipe { LockedMemory.wipe(material) }
    try input.fileHandleForWriting.close()
    if let approve, let callback {
      try BoundedIO.wait(callback.fd, event: Int16(POLLIN), until: .now.advanced(by: .seconds(10)))
      try GPGPinentry.respond(
        listener: callback, child: child.pid,
        verifyChild: {
          try require(
            peer.pid == child.pid && (try processPath(peer.pid)) == "/usr/bin/ssh-add",
            "Loader changed")
          _ = try peer.verifiedCode()
        }, operation: approve)
    }
    try transfer(from: connection.fd, to: agent.fd)
    try child.wait(3)
  }

  // Blindly relay OpenSSH's native exchange over the verified channels without
  // decoding, retaining, or logging the identity. Both directions are bounded.
  private static func transfer(from source: Int32, to agent: Int32) throws {
    let flags = fcntl(agent, F_GETFL)
    try require(flags >= 0, "Agent channel closed")
    try BoundedIO.nonblocking(source)
    try BoundedIO.nonblocking(agent)
    defer { _ = fcntl(agent, F_SETFL, flags) }
    let deadline = ContinuousClock.now.advanced(by: .seconds(90))
    var events = [source, agent].map { pollfd(fd: $0, events: Int16(POLLIN), revents: 0) }
    try LockedMemory.withBytes(count: 8192) { buffer in
      while stopping == 0 && .now < deadline {
        let n = poll(&events, 2, 200)
        if n < 0 && errno == EINTR { continue }
        try require(n >= 0, "Private agent poll failed")
        for i in 0...1 where events[i].revents != 0 {
          let len = read(events[i].fd, buffer.baseAddress!, buffer.count)
          if len == 0 && i == 0 { return }
          if len < 0 && (errno == EINTR || errno == EAGAIN) { continue }
          try require(len > 0, "Private agent unavailable")
          try BoundedIO.send(
            UnsafeRawBufferPointer(rebasing: buffer.prefix(len)), to: events[1 - i].fd,
            until: deadline)
          LockedMemory.wipe(buffer)
        }
      }
      throw Failure("Key loading timed out")
    }
  }
}
