// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation
import KeyModel

enum ShellKind: String, CaseIterable, Identifiable, Sendable {
  case zsh, bash, fish

  var id: String { rawValue }

  var displayName: String {
    switch self {
    case .zsh: "Zsh"
    case .bash: "Bash"
    case .fish: "Fish"
    }
  }

  var envRelativePath: String {
    switch self {
    case .zsh: ".zshenv"
    case .bash: ".bash_profile"
    case .fish: ".config/fish/conf.d/ska.fish"
    }
  }

  var completionRelativePath: String? {
    self == .zsh ? ".zshrc" : nil
  }

  static func detectCurrent() -> ShellKind {
    if let pw = getpwuid(getuid()), let shellPtr = pw.pointee.pw_shell {
      let path = String(cString: shellPtr)
      let name = URL(fileURLWithPath: path).lastPathComponent.lowercased()
      if let matched = ShellKind(rawValue: name) { return matched }
    }
    if let env = ProcessInfo.processInfo.environment["SHELL"] {
      let name = URL(fileURLWithPath: env).lastPathComponent.lowercased()
      if let matched = ShellKind(rawValue: name) { return matched }
    }
    return .zsh
  }
}

struct ShellStatus: Equatable, Sendable {
  enum State: Equatable, Sendable {
    case notConfigured
    case configured
    case outdated
    case symlinkBlocked(target: String)
    case unwritable
  }

  let shell: ShellKind
  let envFile: URL
  let state: State
  let manualConflicts: [String]
  let completionFile: URL?
  let completionState: State?
}

enum ShellIntegrationError: LocalizedError, Equatable {
  case symlinkBlocked(path: String, target: String)
  case unwritable(path: String)
  case unsupportedCompletion(ShellKind)
  case ioFailure(String)

  var errorDescription: String? {
    switch self {
    case .symlinkBlocked(let path, let target):
      tr(
        "\(path) is a symbolic link (→ \(target)). Update your dotfiles manually instead.",
        "\(path) 是符号链接（指向 \(target)）。为避免破坏你的 dotfiles，请手动复制配置。",
        "\(path) 是符號連結（指向 \(target)）。為避免破壞你的 dotfiles，請手動複製設定。",
        "\(path) はシンボリックリンク（→ \(target)）です。dotfiles を保護するため手動で設定してください。",
        "\(path)은(는) 심볼릭 링크(→ \(target))입니다. dotfiles 보호를 위해 수동으로 설정하세요.")
    case .unwritable(let path):
      tr(
        "Cannot write to \(path). Check file permissions.",
        "无法写入 \(path)，请检查文件权限。",
        "無法寫入 \(path)，請檢查檔案權限。",
        "\(path) に書き込めません。アクセス権を確認してください。",
        "\(path)에 쓸 수 없습니다. 파일 권한을 확인하세요.")
    case .unsupportedCompletion(let shell):
      tr(
        "Automatic completion setup is not available for \(shell.displayName).",
        "\(shell.displayName) 暂不支持自动写入命令补全。",
        "\(shell.displayName) 暫不支援自動寫入命令補全。",
        "\(shell.displayName) の自動補完設定には未対応です。",
        "\(shell.displayName) 자동 완성 설정은 지원되지 않습니다.")
    case .ioFailure(let reason):
      reason
    }
  }
}

enum ShellIntegration {
  static let envStart = "# >>> SecureKeyAgent >>>"
  static let envEnd = "# <<< SecureKeyAgent <<<"
  static let completionStart = "# >>> SecureKeyAgent Completion >>>"
  static let completionEnd = "# <<< SecureKeyAgent Completion <<<"

  static func envBlock(shell: ShellKind, helpersFolder: URL, directory: String = ManagerBuild.mainDirectory) -> String {
    let escapedFolder = escapeSingleQuoted(helpersFolder.path)
    switch shell {
    case .zsh, .bash:
      return [
        envStart,
        "export PATH='\(escapedFolder)':\"$PATH\"",
        "export SSH_AUTH_SOCK=\"$HOME/\(directory)/agent.sock\"",
        "export GNUPGHOME=\"$HOME/\(directory)/gpg\"",
        envEnd,
      ].joined(separator: "\n")
    case .fish:
      return [
        envStart,
        "fish_add_path '\(escapedFolder)'",
        "set -gx SSH_AUTH_SOCK \"$HOME/\(directory)/agent.sock\"",
        "set -gx GNUPGHOME \"$HOME/\(directory)/gpg\"",
        envEnd,
      ].joined(separator: "\n")
    }
  }

  static func completionBlock(shell: ShellKind) -> String? {
    guard shell == .zsh else { return nil }
    return [
      completionStart,
      "if command -v skamgr >/dev/null 2>&1; then",
      "  source <(skamgr completion zsh)",
      "fi",
      completionEnd,
    ].joined(separator: "\n")
  }

  static func inspect(
    shell: ShellKind,
    home: URL = .homeDirectory,
    helpersFolder: URL = Backend.tool.deletingLastPathComponent(),
    directory: String = ManagerBuild.mainDirectory
  ) -> ShellStatus {
    let envFile = home.appendingPathComponent(shell.envRelativePath)
    let expectedEnv = envBlock(shell: shell, helpersFolder: helpersFolder, directory: directory)
    let (envState, envContent) = inspectFile(
      envFile, home: home, start: envStart, end: envEnd, expectedBlock: expectedEnv)
    let conflicts = envContent.map {
      detectManualConflicts(in: $0, shell: shell, start: envStart, end: envEnd)
    } ?? []

    let completionFile = shell.completionRelativePath.map { home.appendingPathComponent($0) }
    let completionState: ShellStatus.State?
    if let completionFile, let expectedComp = completionBlock(shell: shell) {
      completionState = inspectFile(
        completionFile, home: home, start: completionStart, end: completionEnd,
        expectedBlock: expectedComp
      ).0
    } else {
      completionState = nil
    }

    return ShellStatus(
      shell: shell,
      envFile: envFile,
      state: envState,
      manualConflicts: conflicts,
      completionFile: completionFile,
      completionState: completionState
    )
  }

  static func installEnv(
    shell: ShellKind,
    home: URL = .homeDirectory,
    helpersFolder: URL = Backend.tool.deletingLastPathComponent(),
    directory: String = ManagerBuild.mainDirectory
  ) throws {
    let file = home.appendingPathComponent(shell.envRelativePath)
    let block = envBlock(shell: shell, helpersFolder: helpersFolder, directory: directory)
    try upsertManagedBlock(in: file, home: home, start: envStart, end: envEnd, block: block)
  }

  static func removeEnv(shell: ShellKind, home: URL = .homeDirectory) throws {
    let file = home.appendingPathComponent(shell.envRelativePath)
    try removeManagedBlock(
      in: file, home: home, start: envStart, end: envEnd, removeFileIfEmpty: shell == .fish)
  }

  static func installCompletion(shell: ShellKind, home: URL = .homeDirectory) throws {
    guard let relative = shell.completionRelativePath, let block = completionBlock(shell: shell) else {
      throw ShellIntegrationError.unsupportedCompletion(shell)
    }
    let file = home.appendingPathComponent(relative)
    try upsertManagedBlock(
      in: file, home: home, start: completionStart, end: completionEnd, block: block)
  }

  static func removeCompletion(shell: ShellKind, home: URL = .homeDirectory) throws {
    guard let relative = shell.completionRelativePath else {
      throw ShellIntegrationError.unsupportedCompletion(shell)
    }
    let file = home.appendingPathComponent(relative)
    try removeManagedBlock(
      in: file, home: home, start: completionStart, end: completionEnd, removeFileIfEmpty: false)
  }

  static func detectManualConflicts(
    in content: String,
    shell: ShellKind,
    start: String = envStart,
    end: String = envEnd
  ) -> [String] {
    let stripped = stripManagedBlocks(from: content, start: start, end: end)
    var found: [String] = []
    for rawLine in stripped.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline) {
      let line = rawLine.trimmingCharacters(in: .whitespaces)
      if line.isEmpty || line.hasPrefix("#") { continue }
      for variable in ["SSH_AUTH_SOCK", "GNUPGHOME"] {
        if !found.contains(variable) && lineAssigns(variable, in: line, shell: shell) {
          found.append(variable)
        }
      }
    }
    return found
  }

  private static func lineAssigns(_ variable: String, in line: String, shell: ShellKind) -> Bool {
    if shell == .fish {
      if line.hasPrefix("set ") {
        let tokens = line.split(whereSeparator: \.isWhitespace)
        return tokens.contains(Substring(variable))
      }
    }
    if line.hasPrefix(variable + "=") { return true }
    if line.hasPrefix("export ") || line.hasPrefix("typeset ") || line.hasPrefix("declare ") {
      let tokens = line.split(whereSeparator: \.isWhitespace)
      return tokens.contains { $0.hasPrefix(variable + "=") || $0 == Substring(variable) }
    }
    return false
  }

  private static func inspectFile(
    _ file: URL,
    home: URL,
    start: String,
    end: String,
    expectedBlock: String
  ) -> (ShellStatus.State, String?) {
    if let target = symlinkTargetInPath(file, relativeTo: home) {
      return (.symlinkBlocked(target: target), nil)
    }
    let fm = FileManager.default
    guard fm.fileExists(atPath: file.path) else {
      let parent = nearestExistingParent(of: file, stopAt: home)
      return fm.isWritableFile(atPath: parent.path) ? (.notConfigured, nil) : (.unwritable, nil)
    }
    guard fm.isWritableFile(atPath: file.path) else {
      return (.unwritable, try? String(contentsOf: file, encoding: .utf8))
    }
    guard let content = try? String(contentsOf: file, encoding: .utf8) else {
      return (.unwritable, nil)
    }
    guard let existing = extractManagedBlock(from: content, start: start, end: end) else {
      return (.notConfigured, content)
    }
    return (existing == expectedBlock ? .configured : .outdated, content)
  }

  private static func upsertManagedBlock(
    in file: URL,
    home: URL,
    start: String,
    end: String,
    block: String
  ) throws {
    if let target = symlinkTargetInPath(file, relativeTo: home) {
      throw ShellIntegrationError.symlinkBlocked(path: displayPath(file, home: home), target: target)
    }
    let fm = FileManager.default
    let parent = file.deletingLastPathComponent()
    if !fm.fileExists(atPath: parent.path) {
      try fm.createDirectory(at: parent, withIntermediateDirectories: true)
    }
    guard fm.isWritableFile(atPath: parent.path) else {
      throw ShellIntegrationError.unwritable(path: displayPath(file, home: home))
    }
    let existingContent: String
    var mode: mode_t = 0o644
    if fm.fileExists(atPath: file.path) {
      guard fm.isWritableFile(atPath: file.path) else {
        throw ShellIntegrationError.unwritable(path: displayPath(file, home: home))
      }
      var st = stat()
      if lstat(file.path, &st) == 0 {
        if (st.st_mode & S_IFMT) == S_IFLNK {
          throw ShellIntegrationError.symlinkBlocked(
            path: displayPath(file, home: home), target: readlinkTarget(file.path) ?? "symlink")
        }
        mode = st.st_mode & 0o777
      }
      existingContent = try String(contentsOf: file, encoding: .utf8)
    } else {
      existingContent = ""
    }

    let updated = replaceOrAppendBlock(in: existingContent, start: start, end: end, block: block)
    try atomicWrite(updated, to: file, permissions: mode)
  }

  private static func removeManagedBlock(
    in file: URL,
    home: URL,
    start: String,
    end: String,
    removeFileIfEmpty: Bool
  ) throws {
    if let target = symlinkTargetInPath(file, relativeTo: home) {
      throw ShellIntegrationError.symlinkBlocked(path: displayPath(file, home: home), target: target)
    }
    let fm = FileManager.default
    guard fm.fileExists(atPath: file.path) else { return }
    guard fm.isWritableFile(atPath: file.path) else {
      throw ShellIntegrationError.unwritable(path: displayPath(file, home: home))
    }
    var st = stat()
    var mode: mode_t = 0o644
    if lstat(file.path, &st) == 0 {
      if (st.st_mode & S_IFMT) == S_IFLNK {
        throw ShellIntegrationError.symlinkBlocked(
          path: displayPath(file, home: home), target: readlinkTarget(file.path) ?? "symlink")
      }
      mode = st.st_mode & 0o777
    }
    let content = try String(contentsOf: file, encoding: .utf8)
    let stripped = stripManagedBlocks(from: content, start: start, end: end)
    if removeFileIfEmpty && stripped.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
      try fm.removeItem(at: file)
      return
    }
    try atomicWrite(stripped, to: file, permissions: mode)
  }

  private static func extractManagedBlock(from content: String, start: String, end: String) -> String? {
    let lines = content.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).map(String.init)
    guard let sIdx = lines.firstIndex(where: { $0.trimmingCharacters(in: .whitespaces) == start }),
      let eIdx = lines[sIdx...].firstIndex(where: { $0.trimmingCharacters(in: .whitespaces) == end }),
      eIdx > sIdx
    else { return nil }
    return lines[sIdx...eIdx].joined(separator: "\n")
  }

  private static func stripManagedBlocks(from content: String, start: String, end: String) -> String {
    let lines = content.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).map(String.init)
    var kept: [String] = []
    var inside = false
    var removedAny = false
    for line in lines {
      let trimmed = line.trimmingCharacters(in: .whitespaces)
      if !inside && trimmed == start {
        inside = true
        removedAny = true
        if kept.last?.isEmpty == true { kept.removeLast() }
        continue
      }
      if inside {
        if trimmed == end { inside = false }
        continue
      }
      kept.append(line)
    }
    guard removedAny else { return content }
    while kept.first?.isEmpty == true { kept.removeFirst() }
    while kept.last?.isEmpty == true { kept.removeLast() }
    return kept.isEmpty ? "" : kept.joined(separator: "\n") + "\n"
  }

  private static func replaceOrAppendBlock(
    in content: String,
    start: String,
    end: String,
    block: String
  ) -> String {
    let lines = content.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).map(String.init)
    if let sIdx = lines.firstIndex(where: { $0.trimmingCharacters(in: .whitespaces) == start }),
      let eIdx = lines[sIdx...].firstIndex(where: { $0.trimmingCharacters(in: .whitespaces) == end }),
      eIdx > sIdx
    {
      var updated = Array(lines[..<sIdx])
      updated.append(contentsOf: block.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).map(String.init))
      if eIdx + 1 < lines.count {
        updated.append(contentsOf: lines[(eIdx + 1)...])
      }
      while updated.last?.isEmpty == true { updated.removeLast() }
      return updated.joined(separator: "\n") + "\n"
    }

    let trimmed = content.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.isEmpty {
      return block + "\n"
    }
    let normalized = content.hasSuffix("\n") ? content : content + "\n"
    let separator = normalized.hasSuffix("\n\n") ? "" : "\n"
    return normalized + separator + block + "\n"
  }

  private static func atomicWrite(_ text: String, to file: URL, permissions: mode_t) throws {
    let parent = file.deletingLastPathComponent()
    let temp = parent.appendingPathComponent(".ska-shell-\(UUID().uuidString).tmp")
    let data = Data(text.utf8)
    let fd = open(temp.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, permissions)
    guard fd >= 0 else {
      throw ShellIntegrationError.ioFailure(String(cString: strerror(errno)))
    }
    var closed = false
    defer {
      if !closed { close(fd) }
      if FileManager.default.fileExists(atPath: temp.path) {
        try? FileManager.default.removeItem(at: temp)
      }
    }
    try data.withUnsafeBytes { raw in
      guard let base = raw.baseAddress else { return }
      var written = 0
      while written < raw.count {
        let n = write(fd, base.advanced(by: written), raw.count - written)
        if n < 0 {
          if errno == EINTR { continue }
          throw ShellIntegrationError.ioFailure(String(cString: strerror(errno)))
        }
        written += n
      }
    }
    _ = fchmod(fd, permissions)
    _ = fsync(fd)
    close(fd)
    closed = true
    if rename(temp.path, file.path) != 0 {
      throw ShellIntegrationError.ioFailure(String(cString: strerror(errno)))
    }
  }

  private static func symlinkTargetInPath(_ file: URL, relativeTo home: URL) -> String? {
    let homeStd = home.standardizedFileURL.path
    let fileStd = file.standardizedFileURL.path
    guard fileStd.hasPrefix(homeStd) else {
      return readlinkTarget(fileStd)
    }
    var rel = String(fileStd.dropFirst(homeStd.count))
    if rel.hasPrefix("/") { rel.removeFirst() }
    var current = home.standardizedFileURL
    for component in rel.split(separator: "/") {
      current.appendPathComponent(String(component))
      if let target = readlinkTarget(current.path) {
        return target
      }
    }
    return nil
  }

  private static func readlinkTarget(_ path: String) -> String? {
    var st = stat()
    guard lstat(path, &st) == 0, (st.st_mode & S_IFMT) == S_IFLNK else { return nil }
    var buf = [CChar](repeating: 0, count: Int(PATH_MAX))
    let len = readlink(path, &buf, buf.count - 1)
    guard len > 0 else { return "symlink" }
    return String(decoding: buf.prefix(len).map { UInt8(bitPattern: $0) }, as: UTF8.self)
  }

  private static func nearestExistingParent(of file: URL, stopAt home: URL) -> URL {
    var current = file.deletingLastPathComponent()
    let fm = FileManager.default
    let homePath = home.standardizedFileURL.path
    while !fm.fileExists(atPath: current.path) && current.standardizedFileURL.path.count > homePath.count {
      current.deleteLastPathComponent()
    }
    return current
  }

  private static func displayPath(_ file: URL, home: URL) -> String {
    let homePath = home.standardizedFileURL.path
    let filePath = file.standardizedFileURL.path
    if filePath.hasPrefix(homePath + "/") {
      return "~/" + filePath.dropFirst(homePath.count + 1)
    }
    return filePath
  }

  private static func escapeSingleQuoted(_ value: String) -> String {
    value.replacingOccurrences(of: "'", with: "'\\''")
  }
}
