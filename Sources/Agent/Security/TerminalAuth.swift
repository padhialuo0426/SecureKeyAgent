// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation
import OpenDirectory

/// Terminal-native authentication for interactive CLI and remote SSH sessions,
/// where macOS GUI Touch ID / LocalAuthentication sheets are not visible.
enum TerminalAuth {
  static var isInteractiveTTY: Bool {
    isatty(STDIN_FILENO) == 1 && isatty(STDERR_FILENO) == 1
  }

  /// Resolves the actual local username from UID via getpwuid (never trusts $USER).
  static func currentUsername() throws -> String {
    guard let pw = getpwuid(getuid()), let cName = pw.pointee.pw_name else {
      throw Failure("Cannot resolve current macOS user")
    }
    return String(cString: cName)
  }

  /// Reads a secret line from the controlling terminal with echo disabled,
  /// wiping the raw buffer before returning.
  static func withPromptedSecret<T>(
    prompt: String,
    _ body: (UnsafeRawBufferPointer) throws -> T
  ) throws -> T {
    let ttyFD = open("/dev/tty", O_RDWR | O_CLOEXEC)
    let readFD = ttyFD >= 0 ? ttyFD : STDIN_FILENO
    let writeFD = ttyFD >= 0 ? ttyFD : STDERR_FILENO
    defer { if ttyFD >= 0 { close(ttyFD) } }

    var original = termios()
    let hasTermios = tcgetattr(readFD, &original) == 0
    if hasTermios {
      var noEcho = original
      noEcho.c_lflag &= ~tcflag_t(ECHO)
      _ = tcsetattr(readFD, TCSANOW, &noEcho)
    }
    defer {
      if hasTermios { _ = tcsetattr(readFD, TCSANOW, &original) }
    }

    let promptBytes = Array(prompt.utf8)
    _ = promptBytes.withUnsafeBytes { write(writeFD, $0.baseAddress, $0.count) }

    return try LockedMemory.withBytes(count: 1025) { buffer in
      var count = 0
      var byte: UInt8 = 0
      while count < buffer.count {
        let n = read(readFD, &byte, 1)
        if n < 0 && errno == EINTR { continue }
        if n <= 0 { break }
        if byte == 10 || byte == 13 { break }
        buffer[count] = byte
        count += 1
      }
      byte = 0
      var nl: UInt8 = 10
      _ = write(writeFD, &nl, 1)
      try require(count <= 1024, "Password too long")
      return try body(UnsafeRawBufferPointer(rebasing: buffer.prefix(count)))
    }
  }

  /// Verifies the current macOS account's login password via OpenDirectory.
  static func verifyOwnerPassword(reason: String) throws {
    let username = try currentUsername()
    let session = ODSession.default()
    let node = try ODNode(session: session, type: ODNodeType(kODNodeTypeLocalNodes))
    let record = try node.record(
      withRecordType: kODRecordTypeUsers, name: username, attributes: nil)
    let t = PromptLanguage.current.text
    warn(
      t(
        "Authorization required: ", "需要验证身份：", "需要驗證身分：", "認証が必要です: ", "인증이 필요합니다: ") + reason)
    let prompt =
      t(
        "macOS password for \(username): ", "请输入 \(username) 的 macOS 密码：",
        "請輸入 \(username) 的 macOS 密碼：", "\(username) の macOS パスワード: ",
        "\(username)의 macOS 암호: ")
    for attempt in 1...3 {
      let verified = try withPromptedSecret(prompt: prompt) { raw -> Bool in
        guard !raw.isEmpty else { return false }
        var bytes = Data(raw)
        defer { bytes.withUnsafeMutableBytes { LockedMemory.wipe($0) } }
        guard let candidate = String(data: bytes, encoding: .utf8) else { return false }
        do {
          try record.verifyPassword(candidate)
          return true
        } catch {
          return false
        }
      }
      if verified { return }
      if attempt < 3 {
        warn(
          t(
            "Incorrect password. Try again.", "密码不正确，请重试。", "密碼不正確，請重試。",
            "パスワードが正しくありません。やり直してください。", "암호가 올바르지 않습니다. 다시 시도하세요."))
      }
    }
    throw Failure(
      t(
        "Password authentication failed", "密码验证失败", "密碼驗證失敗", "パスワード認証に失敗しました", "암호 인증에 실패했습니다"))
  }
}
