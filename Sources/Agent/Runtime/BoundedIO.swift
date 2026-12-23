import Darwin
// SPDX-License-Identifier: Apache-2.0
import Foundation

enum BoundedIO {
  static func nonblocking(_ fd: Int32) throws {
    let flags = fcntl(fd, F_GETFL)
    try require(
      flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0, "Cannot bound descriptor I/O")
  }
  static func wait(_ fd: Int32, event: Int16, until: ContinuousClock.Instant) throws {
    var f = pollfd(fd: fd, events: event, revents: 0)
    while stopping == 0 && ContinuousClock.now < until {
      let n = poll(&f, 1, 100)
      if n > 0 {
        try require(f.revents & event != 0, "Channel closed")
        return
      }
      if n < 0 && errno != EINTR { throw Failure("Channel poll failed") }
    }
    throw Failure("I/O timed out")
  }
  static func send(_ bytes: UnsafeRawBufferPointer, to fd: Int32, until: ContinuousClock.Instant)
    throws
  {
    var offset = 0
    while offset < bytes.count {
      try wait(fd, event: Int16(POLLOUT), until: until)
      let n = write(fd, bytes.baseAddress!.advanced(by: offset), bytes.count - offset)
      if n < 0 && (errno == EINTR || errno == EAGAIN) { continue }
      try require(n > 0, "Channel write failed")
      offset += n
    }
  }
  static func writeLine(_ line: Data, to fd: Int32) throws {
    let deadline = ContinuousClock.now.advanced(by: .seconds(5))
    try line.withUnsafeBytes { try send($0, to: fd, until: deadline) }
    var newline: UInt8 = 10
    try withUnsafeBytes(of: &newline) { try send($0, to: fd, until: deadline) }
  }
}
