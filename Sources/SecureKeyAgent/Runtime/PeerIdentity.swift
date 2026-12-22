import Darwin
// SPDX-License-Identifier: Apache-2.0
import Foundation

struct PeerIdentity {
  let pid: pid_t
  let token: Data
  init(_ fd: Int32) throws {
    var audit = audit_token_t()
    var size = socklen_t(MemoryLayout.size(ofValue: audit))
    try require(
      getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &audit, &size) == 0
        && size == MemoryLayout.size(ofValue: audit) && audit_token_to_pidversion(audit) != 0,
      "Missing peer audit token")
    pid = audit_token_to_pid(audit)
    try require(pid > 0 && (pid == 1 || audit_token_to_euid(audit) == geteuid()), "Untrusted peer")
    token = withUnsafeBytes(of: audit) { Data($0) }
  }
  func verifiedCode() throws -> ProcessSecurity {
    try ProcessSecurity.inspect(pid: pid, audit: token)
  }
  func matchesCurrentBuild() throws -> Bool {
    try verifiedCode().hash == ProcessSecurity.inspect().hash
  }
}
