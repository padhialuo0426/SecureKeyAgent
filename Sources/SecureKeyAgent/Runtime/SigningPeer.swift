// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

final class SigningPeer {
  let pid: pid_t
  let terminal: TerminalSession?
  private let queue: Int32
  init?(_ client: AgentSocket) {
    var audit = audit_token_t()
    var size = socklen_t(MemoryLayout.size(ofValue: audit))
    guard getsockopt(client.fd, SOL_LOCAL, LOCAL_PEERTOKEN, &audit, &size) == 0,
      size == MemoryLayout.size(ofValue: audit), audit_token_to_euid(audit) == geteuid(),
      audit_token_to_pidversion(audit) != 0
    else { return nil }
    let id = audit_token_to_pid(audit)
    guard id > 1 else { return nil }
    let q = kqueue()
    guard q >= 0 else { return nil }
    var event = kevent(
      ident: UInt(id), filter: Int16(EVFILT_PROC), flags: UInt16(EV_ADD | EV_ENABLE),
      fflags: NOTE_EXIT | UInt32(NOTE_EXEC), data: 0, udata: nil)
    guard fcntl(q, F_SETFD, FD_CLOEXEC) == 0, kevent(q, &event, 1, nil, 0, nil) == 0 else {
      close(q)
      return nil
    }
    pid = id
    terminal = TerminalSession.identify(id)
    queue = q
  }
  private var invalidated = false
  var alive: Bool {
    if invalidated { return false }
    var event = kevent()
    var timeout = timespec()
    if kevent(queue, nil, 0, &event, 1, &timeout) != 0 { invalidated = true }
    return !invalidated
  }
  var session: TerminalSession? {
    guard let terminal, alive, TerminalSession.identify(pid) == terminal, alive else { return nil }
    return terminal
  }
  deinit { close(queue) }
}
