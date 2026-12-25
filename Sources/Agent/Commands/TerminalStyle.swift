// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

/// Usage / argument parsing error (exits with code 2 per POSIX / clig.dev).
struct UsageError: Error, CustomStringConvertible {
  let message: String
  let hint: String?
  let topic: String?

  init(_ message: String, hint: String? = nil, topic: String? = nil) {
    self.message = message
    self.hint = hint
    self.topic = topic
  }

  var description: String {
    var parts = [message]
    if let hint { parts.append("  " + hint) }
    if let topic {
      parts.append("Run 'skamgr \(topic) --help' for details.")
    } else {
      parts.append("Run 'skamgr --help' for usage.")
    }
    return parts.joined(separator: "\n")
  }
}

enum TerminalStyle {
  nonisolated(unsafe) static var forceNoColor = false

  static func supportsColor(fd: Int32) -> Bool {
    if forceNoColor { return false }
    let env = ProcessInfo.processInfo.environment
    if env["NO_COLOR"] != nil { return false }
    if env["TERM"] == "dumb" { return false }
    return isatty(fd) == 1
  }

  static var stdoutColor: Bool { supportsColor(fd: STDOUT_FILENO) }
  static var stderrColor: Bool { supportsColor(fd: STDERR_FILENO) }

  static func wrap(_ text: String, code: String, color: Bool) -> String {
    color ? "\u{001B}[\(code)m\(text)\u{001B}[0m" : text
  }

  static func bold(_ text: String, color: Bool = stdoutColor) -> String {
    wrap(text, code: "1", color: color)
  }
  static func dim(_ text: String, color: Bool = stdoutColor) -> String {
    wrap(text, code: "2", color: color)
  }
  static func red(_ text: String, color: Bool = stdoutColor) -> String {
    wrap(text, code: "31", color: color)
  }
  static func yellow(_ text: String, color: Bool = stdoutColor) -> String {
    wrap(text, code: "33", color: color)
  }
  static func green(_ text: String, color: Bool = stdoutColor) -> String {
    wrap(text, code: "32", color: color)
  }
  static func cyan(_ text: String, color: Bool = stdoutColor) -> String {
    wrap(text, code: "36", color: color)
  }
  static func boldRed(_ text: String, color: Bool = stdoutColor) -> String {
    wrap(text, code: "1;31", color: color)
  }
  static func boldYellow(_ text: String, color: Bool = stdoutColor) -> String {
    wrap(text, code: "1;33", color: color)
  }
  static func redBanner(_ text: String, color: Bool = stderrColor) -> String {
    wrap(text, code: "1;97;41", color: color)
  }
  static func yellowBanner(_ text: String, color: Bool = stderrColor) -> String {
    wrap(text, code: "1;30;43", color: color)
  }

  /// Strips ANSI SGR sequences to compute true visible column width.
  static func visibleLength(_ text: String) -> Int {
    var count = 0
    var escaping = false
    for ch in text {
      if escaping {
        if ch == "m" { escaping = false }
        continue
      }
      if ch == "\u{001B}" {
        escaping = true
        continue
      }
      // Approximate wide CJK characters as 2 terminal cells for clean alignment.
      let scalar = ch.unicodeScalars.first?.value ?? 0
      if (0x1100...0x115F).contains(scalar) || (0x2E80...0xA4CF).contains(scalar)
        || (0xAC00...0xD7A3).contains(scalar) || (0xF900...0xFAFF).contains(scalar)
        || (0xFE10...0xFE6F).contains(scalar) || (0xFF00...0xFF60).contains(scalar)
      {
        count += 2
      } else {
        count += 1
      }
    }
    return count
  }

  static func pad(_ text: String, to width: Int) -> String {
    let len = visibleLength(text)
    guard len < width else { return text }
    return text + String(repeating: " ", count: width - len)
  }

  static func table(
    headers: [String],
    rows: [[String]],
    plain: Bool,
    color: Bool = stdoutColor
  ) -> String {
    if plain {
      return rows.map { $0.map(stripANSI).joined(separator: "\t") }.joined(separator: "\n")
    }
    var widths = headers.map(visibleLength)
    for row in rows {
      for (i, cell) in row.enumerated() where i < widths.count {
        widths[i] = max(widths[i], visibleLength(cell))
      }
    }
    var lines: [String] = []
    let headerLine = headers.enumerated().map { i, h in
      let padded = i + 1 == headers.count ? h : pad(h, to: widths[i])
      return dim(bold(padded, color: color), color: color)
    }.joined(separator: "  ")
    lines.append(headerLine)
    for row in rows {
      let line = row.enumerated().map { i, cell in
        i + 1 == row.count ? cell : pad(cell, to: widths[i])
      }.joined(separator: "  ")
      lines.append(line)
    }
    return lines.joined(separator: "\n")
  }

  static func stripANSI(_ text: String) -> String {
    var result = ""
    var escaping = false
    for ch in text {
      if escaping {
        if ch == "m" { escaping = false }
        continue
      }
      if ch == "\u{001B}" {
        escaping = true
        continue
      }
      result.append(ch)
    }
    return result
  }

  static func l0WarningBox(
    target: String,
    persistent: Bool,
    language: PromptLanguage = .current,
    color: Bool = stderrColor
  ) -> String {
    let t = language.text
    let badgeText =
      persistent
      ? " " + t("HIGH RISK · L0 UNATTENDED (PERSISTENT)", "高危 · L0 无人值守（永久）", "高危 · L0 無人值守（永久）", "高リスク · L0 無人利用（永続）", "고위험 · L0 무인 사용(영구)") + " "
      : " " + t("CAUTION · L0 UNATTENDED (TEMPORARY)", "注意 · L0 无人值守（临时）", "注意 · L0 無人值守（暫時）", "注意 · L0 無人利用（一時的）", "주의 · L0 무인 사용(임시)") + " "
    let badge = persistent ? redBanner(badgeText, color: color) : yellowBanner(badgeText, color: color)
    let borderColor: (String) -> String = persistent
      ? { boldRed($0, color: color) }
      : { boldYellow($0, color: color) }

    let rule1 =
      "• "
      + t(
        "Any local process with socket access can use this key without approval.",
        "任何可访问本地套接字的进程都将无需确认直接使用此密钥。",
        "任何可存取本機通訊端的程序都將無須確認直接使用此金鑰。",
        "ソケットにアクセスできるローカルプロセスが確認なしで鍵を使用できます。",
        "소켓에 접근할 수 있는 로컬 프로세스가 승인 없이 이 키를 사용할 수 있습니다.")
    let rule2 =
      "• "
      + (persistent
        ? t(
          "Persists across restarts. 'skamgr lock' does NOT disable it.",
          "重启电脑或服务后依然生效，'skamgr lock' 不会撤销此权限。",
          "重新啟動後依然生效，'skamgr lock' 不會撤銷此權限。",
          "再起動後も継続します。'skamgr lock' では解除されません。",
          "재시작 후에도 유지됩니다. 'skamgr lock'으로 해제되지 않습니다.")
        : t(
          "Ends automatically on 'skamgr lock' or service restart.",
          "执行 'skamgr lock' 或重启后台服务后自动失效。",
          "執行 'skamgr lock' 或重啟背景服務後自動失效。",
          "'skamgr lock' またはサービス再起動で自動終了します。",
          "'skamgr lock' 또는 서비스 재시작 시 자동 종료됩니다."))

    let line = String(repeating: "─", count: 66)
    return [
      "",
      borderColor("╭" + line + "╮"),
      borderColor("│") + "  " + badge,
      borderColor("├" + line + "┤"),
      borderColor("│") + "  " + bold(t("Target: ", "目标密钥：", "目標金鑰：", "対象: ", "대상: "), color: color) + target,
      borderColor("│"),
      borderColor("│") + "  " + rule1,
      borderColor("│") + "  " + rule2,
      borderColor("╰" + line + "╯"),
    ].joined(separator: "\n")
  }

  static func notifyHardwareApprovalIfInteractive() {
    guard TerminalAuth.isInteractiveTTY else { return }
    let t = PromptLanguage.current.text
    let env = ProcessInfo.processInfo.environment
    let isRemote = env["SSH_CONNECTION"] != nil || env["SSH_CLIENT"] != nil
    if isRemote {
      warn(
        boldYellow(
          t(
            "Note: This operation unlocks an Apple Secure Enclave hardware key and requires local macOS Touch ID / password approval on the Mac.",
            "提示：此操作需要解封 Apple 安全隔区硬件密钥，必须由 Mac 本机完成系统 Touch ID 或密码验证，无法仅通过远程终端完成。",
            "提示：此操作需要解封 Apple 安全隔離區硬體金鑰，必須在 Mac 本機完成系統驗證。",
            "注意: この操作は Apple Secure Enclave のハードウェア鍵を解除するため、Mac 本体での Touch ID / パスワード認証が必要です。",
            "참고: 이 작업은 Apple Secure Enclave 하드웨어 키를 해제하므로 Mac 본체에서 시스템 인증이 필요합니다."),
          color: stderrColor))
    } else {
      warn(
        dim(
          t(
            "Waiting for macOS Touch ID / system approval…",
            "正在等待 macOS Touch ID 或系统密码验证…",
            "正在等待 macOS Touch ID 或系統密碼驗證…",
            "macOS の Touch ID / システム認証を待っています…",
            "macOS Touch ID 또는 시스템 승인을 기다리는 중…"),
          color: stderrColor))
    }
  }
}
