// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

/// Signs and verifies arbitrary files using OpenSSH `ssh-keygen -Y sign/verify`
/// against managed SSH (or Secure Enclave P-256) keys, streaming file bytes over
/// stdin/stdout and writing output atomically via `SSHExport.withDestination`.
enum SSHFileCrypto {
  private static func validateNamespace(_ ns: String) throws {
    try require(
      !ns.isEmpty && !ns.hasPrefix("-") && ns.utf8.count <= 64
        && ns.wholeMatch(of: /[A-Za-z0-9._-]+/) != nil,
      "Invalid SSH signature namespace")
  }

  private static func openInput(_ path: String) throws -> FileHandle {
    let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
    try require(fd >= 0, "Cannot open input file (check path and avoid symlinks)")
    var st = stat()
    guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else {
      close(fd)
      throw Failure("Input must be a regular file")
    }
    let flags = fcntl(fd, F_GETFL)
    if flags >= 0 { _ = fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) }
    return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
  }

  private static func runKeygenSign(
    pubFile: URL, inputFile: FileHandle, namespace: String, socketPath: String,
    onSpawn: ((pid_t) -> Void)? = nil
  ) throws -> Data {
    let p = Process()
    let outPipe = Pipe()
    let errPipe = Pipe()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
    p.arguments = ["-Y", "sign", "-f", pubFile.path, "-n", namespace]
    var env = childEnv
    env["SSH_AUTH_SOCK"] = socketPath
    p.environment = env
    p.standardInput = inputFile
    p.standardOutput = outPipe
    p.standardError = errPipe
    try p.run()
    onSpawn?(p.processIdentifier)
    final class Box: @unchecked Sendable { var data = Data() }
    let outBox = Box()
    let errBox = Box()
    let group = DispatchGroup()
    group.enter()
    DispatchQueue.global(qos: .userInitiated).async {
      outBox.data = outPipe.fileHandleForReading.readDataToEndOfFile()
      group.leave()
    }
    group.enter()
    DispatchQueue.global(qos: .userInitiated).async {
      errBox.data = errPipe.fileHandleForReading.readDataToEndOfFile()
      group.leave()
    }
    while p.isRunning && stopping == 0 {
      usleep(20_000)
    }
    if p.isRunning {
      stop(p)
      group.wait()
      throw Failure("SSH file signing interrupted")
    }
    p.waitUntilExit()
    group.wait()
    try require(
      p.terminationStatus == 0 && !outBox.data.isEmpty,
      "SSH file signing failed: " + String(decoding: errBox.data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
    return outBox.data
  }

  private final class EphemeralAgentState: @unchecked Sendable {
    private let cond = NSCondition()
    private var _done = false
    private var _childPID: pid_t = 0

    var done: Bool {
      cond.lock()
      defer { cond.unlock() }
      return _done
    }

    func markDone() {
      cond.lock()
      _done = true
      cond.broadcast()
      cond.unlock()
    }

    func setChildPID(_ pid: pid_t) {
      cond.lock()
      _childPID = pid
      cond.broadcast()
      cond.unlock()
    }

    func waitForChildPID() -> pid_t {
      cond.lock()
      defer { cond.unlock() }
      while _childPID == 0 && !_done {
        cond.wait()
      }
      return _done ? 0 : _childPID
    }
  }

  private static func isValidSSHSigSignRequest(_ packet: Data, namespace: String) -> Bool {
    guard packet.first == 13, packet.count >= 13 else { return false }
    let keyLen = SSHFrame.length(packet.dropFirst())
    guard keyLen > 0 && keyLen <= 8192 && keyLen <= packet.count - 13 else { return false }
    let tail = packet.dropFirst(5 + keyLen)
    guard tail.count >= 8 else { return false }
    let dataLen = SSHFrame.length(tail)
    guard dataLen == tail.count - 8 else { return false }
    let signedData = tail.dropFirst(4).prefix(dataLen)
    let expectedPrefix = Data("SSHSIG".utf8) + SSHFrame.field(Data(namespace.utf8))
    return signedData.starts(with: expectedPrefix)
  }

  /// Host a single-key, single-sign ephemeral SSH agent socket on `socketPath` so
  /// `ssh-keygen -Y sign` works seamlessly even when the background SSH daemon is stopped.
  /// Strictly verifies that the connecting peer is the exact `/usr/bin/ssh-keygen` child
  /// spawned for this operation and that the signed payload is a valid `SSHSIG` envelope
  /// for `namespace`.
  private static func withEphemeralAgent<T>(
    identity: SSHIdentity, namespace: String, in scratch: URL,
    signHandler: @escaping @Sendable (Data) throws -> Data,
    body: (String, @escaping (pid_t) -> Void) throws -> T
  ) throws -> T {
    let sockPath = scratch.appendingPathComponent("s.sock").path
    let listener = try AgentSocket()
    try listener.attach(sockPath, listening: true)
    try require(Darwin.listen(listener.fd, 4) == 0, "Cannot start ephemeral signing socket")
    defer { unlink(sockPath) }

    let state = EphemeralAgentState()
    let sem = DispatchSemaphore(value: 0)
    DispatchQueue.global(qos: .userInitiated).async {
      defer { sem.signal() }
      let expectedPID = state.waitForChildPID()
      guard expectedPID > 0 else { return }
      var servedSignRequest = false
      while !state.done && !servedSignRequest {
        guard (try? listener.readable()) == true else { continue }
        guard let client = try? listener.acceptClient() else { continue }
        guard let peer = try? PeerIdentity(client.fd),
          peer.pid == expectedPID,
          (try? processPath(peer.pid)) == "/usr/bin/ssh-keygen",
          (try? peer.verifiedCode()) != nil
        else { continue }
        while !state.done && !servedSignRequest {
          guard let req = try? client.packet(timeout: 5) else { break }
          if req.first == 13 {
            servedSignRequest = true
            let reply: Data
            if Self.isValidSSHSigSignRequest(req, namespace: namespace) {
              do {
                reply = try SSHFrame.route(req, keys: [identity]) { _, packet in
                  try signHandler(packet)
                }
              } catch {
                reply = Data([5])
              }
            } else {
              reply = Data([5])
            }
            _ = try? client.sendPacket(reply)
            break
          }
          let reply: Data
          do {
            reply = try SSHFrame.route(req, keys: [identity]) { _, _ in Data([5]) }
          } catch {
            reply = Data([5])
          }
          if (try? client.sendPacket(reply)) == nil { break }
        }
      }
    }
    defer {
      state.markDone()
      sem.wait()
    }
    return try body(sockPath) { pid in
      state.setChildPID(pid)
    }
  }

  static func sign(
    selector: String, filePath: String, outputPath: String? = nil, namespace: String = "file"
  ) throws {
    handleShutdown()
    try validateNamespace(namespace)
    let inv = try KeyManagerCLI.inventory(live: false)
    let key = try KeySelector.resolve(selector, in: inv.keys)
    try require(
      key.provider == .ssh || key.supportsEnclaveSSH,
      "Select an OpenSSH or Secure Enclave P-256 signing key")
    let rules = try PolicyStore.load()
    try rules.permit(key.protection + "/" + key.fingerprint)

    let pubLine: String
    if key.supportsEnclaveSSH {
      pubLine = try EnclaveSSH.publicLine(for: try EnclaveKey.read(key.name))
    } else {
      pubLine = String(decoding: try KeyManagerCLI.exported(key), as: UTF8.self)
        .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    let destination = outputPath ?? (filePath + ".sig")
    let signature: Data = try SecureScratch.withDirectory(prefix: "sshsig", in: SecureScratch.gpgParent) { scratch in
      let pubFile = scratch.appendingPathComponent("signer.pub")
      try SecureScratch.writeExclusive(Data((pubLine + "\n").utf8), to: pubFile)
      let input = try openInput(filePath)
      defer { try? input.close() }

      let sock = vault.appendingPathComponent("agent.sock").path
      if AgentService.status(.ssh) == "running" && fm.fileExists(atPath: sock) {
        return try runKeygenSign(
          pubFile: pubFile, inputFile: input, namespace: namespace, socketPath: sock)
      }
      // Fallback when background SSH service is stopped: spin up a single-key local socket.
      switch key.protection {
      case "ssh":
        let record = try SSHKeychain.read(key.name)
        return try record.withOpenedKey(for: .sign(nil)) { keyBytes in
          try PrivateAgent.withKey(keyBytes, wipeAfterWrite: true) { agentSock in
            try withEphemeralAgent(
              identity: record.identity, namespace: namespace, in: scratch,
              signHandler: { packet in
                try agentSock.sendPacket(packet)
                return try agentSock.packet()
              }
            ) { socketPath, registerChild in
              try runKeygenSign(
                pubFile: pubFile, inputFile: input, namespace: namespace, socketPath: socketPath,
                onSpawn: registerChild)
            }
          }
        }
      case "named":
        let id = try NamedSSH.read(key.name)
        return try NamedSSH.withKey(id) { agentSock in
          try withEphemeralAgent(
            identity: id, namespace: namespace, in: scratch,
            signHandler: { packet in
              try agentSock.sendPacket(packet)
              return try agentSock.packet()
            }
          ) { socketPath, registerChild in
            try runKeygenSign(
              pubFile: pubFile, inputFile: input, namespace: namespace, socketPath: socketPath,
              onSpawn: registerChild)
          }
        }
      case "enclave":
        let item = try EnclaveKey.read(key.name)
        let id = try EnclaveSSH.identity(for: item)
        return try withEphemeralAgent(
          identity: id, namespace: namespace, in: scratch,
          signHandler: { packet in
            try EnclaveSSH.sign(item, identity: id, packet: packet)
          }
        ) { socketPath, registerChild in
          try runKeygenSign(
            pubFile: pubFile, inputFile: input, namespace: namespace, socketPath: socketPath,
            onSpawn: registerChild)
        }
      default:
        throw Failure("Unsupported SSH signing key")
      }
    }

    try SSHExport.withDestination(destination) { _, write in
      try signature.withUnsafeBytes(write)
    }
    out(destination)
  }

  static func verify(
    selector: String, filePath: String, sigPath: String, namespace: String = "file"
  ) throws {
    try validateNamespace(namespace)
    let inv = try KeyManagerCLI.inventory(live: false)
    let key = try KeySelector.resolve(selector, in: inv.keys)
    try require(
      key.provider == .ssh || key.supportsEnclaveSSH,
      "Select an OpenSSH or Secure Enclave P-256 signing key")

    let pubLine: String
    if key.supportsEnclaveSSH {
      pubLine = try EnclaveSSH.publicLine(for: try EnclaveKey.read(key.name))
    } else {
      pubLine = String(decoding: try KeyManagerCLI.exported(key), as: UTF8.self)
        .trimmingCharacters(in: .whitespacesAndNewlines)
    }
    let sigBytes = try readBoundedFile(URL(fileURLWithPath: sigPath), limit: 65536)

    try SecureScratch.withDirectory(prefix: "sshsig") { scratch in
      let allowed = scratch.appendingPathComponent("allowed_signers")
      let sigCopy = scratch.appendingPathComponent("file.sig")
      try SecureScratch.writeExclusive(Data(("signer " + pubLine + "\n").utf8), to: allowed)
      try SecureScratch.writeExclusive(sigBytes, to: sigCopy)
      let input = try openInput(filePath)
      defer { try? input.close() }

      let p = Process()
      let errPipe = Pipe()
      p.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
      p.arguments = [
        "-Y", "verify", "-f", allowed.path, "-I", "signer", "-n", namespace, "-s", sigCopy.path,
      ]
      p.environment = childEnv
      p.standardInput = input
      p.standardOutput = FileHandle.nullDevice
      p.standardError = errPipe
      try p.run()
      let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
      p.waitUntilExit()
      try require(
        p.terminationStatus == 0,
        "SSH signature verification failed: " + String(decoding: errData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines))
    }
    out("Verified SSH signature for \(key.name) (\(key.fingerprint))")
  }
}
