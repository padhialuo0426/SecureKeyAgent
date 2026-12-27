// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

/// Managed `0700` scratch workspace for short-lived cryptographic staging.
/// Every regular file inside is overwritten with zeros and `fsync`'d before unlinking.
final class SecureScratch {
  let url: URL
  private var destroyed = false

  private static let stalePrefixes = [
    ".gen-", ".pem-", ".gi-", ".gp-", ".export-", ".mig-", ".gpg-", ".ska-",
    ".sshsig-", ".cert-", ".fido-", ".ct-", ".gsig-", ".genc-", ".gdec-",
  ]

  /// Parent directory for GnuPG scratch homedirs, keeping `homedir + /S.gpg-agent.browser`
  /// strictly under macOS's 104-byte `sockaddr_un.sun_path` limit.
  static var gpgParent: URL {
    vault.path.utf8.count <= 56 ? vault : URL(fileURLWithPath: "/tmp")
  }

  init(prefix: String, in parent: URL = vault) throws {
    let isVault = parent.standardizedFileURL.path == vault.standardizedFileURL.path
    if isVault {
      try secureDirectory(parent)
    }
    let suffix = String(UUID().uuidString.prefix(8).lowercased())
    let tag = isVault ? ".\(prefix)-\(getpid())-\(suffix)" : ".ska-\(prefix)-\(getpid())-\(suffix)"
    let dir = parent.appendingPathComponent(tag, isDirectory: true)
    try require(mkdir(dir.path, 0o700) == 0, "Cannot prepare secure scratch directory")
    do {
      try secureDirectory(dir)
    } catch {
      _ = rmdir(dir.path)
      throw error
    }
    url = dir
  }

  /// Atomically create a new owner-only (`0600`) regular file (refusing symlinks and overwrites)
  /// and write all bytes, retrying `EINTR` and short writes. Wipes and unlinks on failure.
  static func writeExclusive(_ data: Data, to url: URL) throws {
    let fd = open(url.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
    try require(fd >= 0, "Cannot create private scratch file")
    let wroteAll: Bool = data.withUnsafeBytes { raw in
      guard let base = raw.baseAddress else { return raw.isEmpty }
      var written = 0
      while written < raw.count {
        let n = Darwin.write(fd, base.advanced(by: written), raw.count - written)
        if n < 0 && errno == EINTR { continue }
        if n <= 0 { return false }
        written += n
      }
      return true
    }
    close(fd)
    if !wroteAll {
      wipeFile(url, remove: true)
      throw Failure("Cannot write private scratch file")
    }
  }

  deinit {
    destroy()
  }

  func destroy() {
    guard !destroyed else { return }
    destroyed = true
    Self.wipeDirectory(url)
  }

  static func withDirectory<T>(
    prefix: String, in parent: URL = vault, _ body: (URL) throws -> T
  ) throws -> T {
    let scratch = try SecureScratch(prefix: prefix, in: parent)
    defer { scratch.destroy() }
    return try body(scratch.url)
  }

  /// Overwrite a single regular file (refusing symlinks) with zeros, flush with `fsync`,
  /// and optionally unlink it. Temporarily restores `0600` on owner-owned read-only files.
  static func wipeFile(_ url: URL, remove: Bool = false) {
    var fd = open(url.path, O_RDWR | O_NOFOLLOW | O_CLOEXEC)
    if fd < 0 && errno == EACCES {
      let rfd = open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
      if rfd >= 0 {
        var rst = stat()
        if fstat(rfd, &rst) == 0, (rst.st_mode & S_IFMT) == S_IFREG, rst.st_uid == getuid() {
          _ = fchmod(rfd, 0o600)
        }
        close(rfd)
        fd = open(url.path, O_RDWR | O_NOFOLLOW | O_CLOEXEC)
      }
    }
    if fd >= 0 {
      var st = stat()
      if fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size > 0 {
        let total = Int(min(st.st_size, 16 * 1024 * 1024))
        let zeros = [UInt8](repeating: 0, count: min(total, 65536))
        var offset = 0
        while offset < total {
          let chunk = min(zeros.count, total - offset)
          let written = zeros.withUnsafeBytes { pwrite(fd, $0.baseAddress!, chunk, off_t(offset)) }
          if written < 0 && errno == EINTR { continue }
          if written <= 0 { break }
          offset += written
        }
        _ = fsync(fd)
      }
      close(fd)
    }
    if remove {
      unlink(url.path)
    }
  }

  /// Recursively zero-overwrite and remove a directory without following symbolic links.
  static func wipeDirectory(_ dir: URL) {
    var st = stat()
    guard lstat(dir.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else { return }
    if let items = try? fm.subpathsOfDirectory(atPath: dir.path) {
      for rel in items.sorted(by: { $0.count > $1.count }) {
        let entry = dir.appendingPathComponent(rel)
        var est = stat()
        guard lstat(entry.path, &est) == 0 else { continue }
        let kind = est.st_mode & S_IFMT
        if kind == S_IFREG {
          wipeFile(entry, remove: true)
        } else if kind == S_IFDIR {
          _ = rmdir(entry.path)
        } else {
          _ = unlink(entry.path)
        }
      }
    }
    _ = rmdir(dir.path)
  }

  /// Parse the owning PID from `.<prefix>-<pid>-<suffix>` or `.ska-<prefix>-<pid>-<suffix>`.
  private static func embeddedPID(in name: String) -> pid_t? {
    let parts = name.split(separator: "-")
    // ".<prefix>-<pid>-<suffix>" -> 3 parts; ".ska-<prefix>-<pid>-<suffix>" -> 4 parts
    let pidIndex = name.hasPrefix(".ska-") ? 2 : 1
    guard parts.count == pidIndex + 2, let pid = pid_t(parts[pidIndex]), pid > 1 else {
      return nil
    }
    return pid
  }

  /// Best-effort cleanup of abandoned scratch folders left by an unexpected crash or power loss.
  /// Never removes directories belonging to a live PID; sweeps both `parent` and `/tmp`
  /// when called with default arguments.
  static func sweepStale(in parent: URL? = nil, olderThan seconds: TimeInterval = 600) {
    let dirs: [(URL, [String])]
    if let parent {
      dirs = [(parent, stalePrefixes)]
    } else {
      dirs = [
        (vault, stalePrefixes),
        (URL(fileURLWithPath: "/tmp"), [".ska-"]),
      ]
    }
    let cutoff = Date().timeIntervalSince1970 - seconds
    for (dir, prefixes) in dirs {
      guard let names = try? fm.contentsOfDirectory(atPath: dir.path) else { continue }
      for name in names where prefixes.contains(where: { name.hasPrefix($0) }) {
        let entry = dir.appendingPathComponent(name)
        var st = stat()
        guard lstat(entry.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR,
          st.st_uid == getuid(), (st.st_mode & 0o077) == 0
        else { continue }
        if let pid = embeddedPID(in: name) {
          // If the owning process is still alive (or inaccessible EPERM), never touch its scratch.
          if kill(pid, 0) == 0 || errno != ESRCH { continue }
          wipeDirectory(entry)
        } else if Double(st.st_mtimespec.tv_sec) < cutoff {
          wipeDirectory(entry)
        }
      }
    }
  }
}
