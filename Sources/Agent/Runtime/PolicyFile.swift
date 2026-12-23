// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

// File identity is measured on the open descriptor. It is never read from JSON.
// Replaying old settings cannot restore an earlier in-memory approval.
struct PolicyStamp: Equatable {
  let device: dev_t
  let inode: ino_t
  let seconds: Int
  let nanos: Int
  init(_ s: stat) {
    device = s.st_dev
    inode = s.st_ino
    seconds = s.st_ctimespec.tv_sec
    nanos = s.st_ctimespec.tv_nsec
  }
}
enum PolicyFile {
  static func read(_ url: URL, maximum: Int = 4096) throws -> (Data, PolicyStamp) {
    let fd = open(url.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
    try require(fd >= 0, "Cannot open policy")
    defer { close(fd) }
    var s = stat()
    try require(
      fstat(fd, &s) == 0 && s.st_mode & S_IFMT == S_IFREG && s.st_mode & 0o077 == 0
        && s.st_uid == getuid() && s.st_nlink == 1 && s.st_size > 0 && s.st_size <= maximum,
      "Unsafe policy file")
    let stamp = PolicyStamp(s)
    var bytes = Data(count: Int(s.st_size))
    let n = bytes.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress!, $0.count) }
    try require(
      n == bytes.count && fstat(fd, &s) == 0 && stamp == PolicyStamp(s) && lstat(url.path, &s) == 0
        && stamp == PolicyStamp(s), "Policy changed during read")
    return (bytes, stamp)
  }
  static func write(_ value: SigningWindow, to url: URL) throws {
    try secureDirectory(url.deletingLastPathComponent())
    let data = try JSONEncoder().encode(value)
    // The test runner and other library callers may have a different umask from main().
    let staging = url.deletingLastPathComponent().appendingPathComponent("." + UUID().uuidString)
    let fd = open(staging.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
    try require(fd >= 0, "Cannot stage policy update")
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    defer { unlink(staging.path) }
    try handle.write(contentsOf: data)
    try handle.close()
    try require(rename(staging.path, url.path) == 0, "Cannot publish policy update")
    try require(read(url).0 == data, "Policy update failed")
  }
}
