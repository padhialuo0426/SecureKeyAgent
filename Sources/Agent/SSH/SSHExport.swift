// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

/// Export is a local CLI action, never an SSH agent request.
enum SSHExport {
  static func export(name: String, path: String) throws {
    try SSHIdentity.validateName(name)
    try withDestination(path) { destination, save in
      let record = try SSHKeychain.read(name)
      warn(
        "Exporting the original SSH private key. Anyone who can read an unprotected copy can use it without macOS approval."
      )
      warn("Key: \(name) · \(record.identity.fingerprint)\nFile: \(destination)")
      warn("Type EXPORT PLAINTEXT to confirm the private key export")
      try require(isatty(0) == 1 && isatty(2) == 1 && readLine() == "EXPORT PLAINTEXT", "Canceled")
      try record.withOpenedKey(for: .export(destination)) { bytes in
        try save(UnsafeRawBufferPointer(bytes))
      }
    }
    out(
      "Private key file created (0600). Original OpenSSH passphrase protection, if any, is unchanged."
    )
  }

  /// Pin the directory before approval. No file is opened for writing until
  /// authentication and AES-GCM verification have both succeeded.
  static func withDestination(
    _ path: String,
    _ operation: (String, (UnsafeRawBufferPointer) throws -> Void) throws -> Void
  ) throws {
    try require(
      !path.isEmpty && path != "-" && !path.hasSuffix("/")
        && !path.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }),
      "Specify a new local file, not standard output")
    let target = URL(fileURLWithPath: path)
    let leaf = target.lastPathComponent
    try require(!leaf.isEmpty && leaf != "." && leaf != "..", "Invalid file name")
    let parent = target.deletingLastPathComponent().resolvingSymlinksInPath()
    let directory = open(parent.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
    try require(directory >= 0, "Cannot open output directory")
    defer { close(directory) }
    let display = parent.appendingPathComponent(leaf).path
    var info = stat()
    try require(
      !display.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) })
        && fstatat(directory, leaf, &info, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT,
      "Destination must be a new file; existing files and symlinks are refused")
    try operation(display) { bytes in
      try require(!bytes.isEmpty, "Empty key")
      let fd = openat(directory, leaf, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
      try require(fd >= 0, "Cannot create private output file")
      var complete = false
      var created = stat()
      defer {
        if !complete {
          var current = stat()
          if fstatat(directory, leaf, &current, AT_SYMLINK_NOFOLLOW) == 0
            && current.st_dev == created.st_dev && current.st_ino == created.st_ino
          {
            unlinkat(directory, leaf, 0)
          }
        }
        close(fd)
      }
      try require(
        fstat(fd, &created) == 0 && created.st_mode & S_IFMT == S_IFREG
          && created.st_uid == getuid() && created.st_nlink == 1
          && created.st_mode & 0o777 == 0o600,
        "Destination must support owner-only permissions (0600)")
      // Remove inherited extended ACLs before placing any private content on disk.
      guard let empty = acl_init(0) else { throw Failure("Cannot initialize output ACL") }
      defer { acl_free(UnsafeMutableRawPointer(empty)) }
      try require(
        acl_set_fd_np(fd, empty, ACL_TYPE_EXTENDED) == 0, "Cannot secure output ACL")
      var position = 0
      while position < bytes.count {
        let n = write(fd, bytes.baseAddress!.advanced(by: position), bytes.count - position)
        if n < 0 && errno == EINTR { continue }
        try require(n > 0, "Cannot write private key")
        position += n
      }
      try require(fsync(fd) == 0, "Cannot flush output")
      var final = stat()
      try require(
        fstatat(directory, leaf, &final, AT_SYMLINK_NOFOLLOW) == 0 && final.st_dev == created.st_dev
          && final.st_ino == created.st_ino && final.st_size == bytes.count && final.st_nlink == 1
          && final.st_mode & 0o777 == 0o600,
        "Output changed while exporting")
      complete = true
    }
  }
}
