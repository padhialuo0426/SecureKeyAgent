// SPDX-License-Identifier: Apache-2.0
import CryptoKit
import Foundation
import KeyModel
import Security

private final class GitHubRedirects: NSObject, URLSessionTaskDelegate, Sendable {
  static func allowed(_ url: URL?) -> Bool {
    guard let url, url.scheme == "https", url.port == nil, url.user == nil, url.password == nil,
      let host = url.host
    else { return false }
    return [
      "api.github.com", "github.com", "release-assets.githubusercontent.com",
      "objects.githubusercontent.com",
    ].contains(host)
  }
  func urlSession(
    _ session: URLSession, task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void
  ) {
    completionHandler(Self.allowed(request.url) ? request : nil)
  }
}

enum UpdateClient {
  static func fetch(_ url: URL, limit: Int) async throws -> Data {
    guard GitHubRedirects.allowed(url), limit > 0 else { throw UpdateError.download }
    let config = URLSessionConfiguration.ephemeral
    config.httpShouldSetCookies = false
    config.urlCredentialStorage = nil
    config.timeoutIntervalForRequest = 30
    config.timeoutIntervalForResource = 600
    let session = URLSession(configuration: config, delegate: GitHubRedirects(), delegateQueue: nil)
    defer { session.invalidateAndCancel() }
    var request = URLRequest(url: url)
    request.setValue("SecureKeyAgent-macOS", forHTTPHeaderField: "User-Agent")
    if url == GitHubRelease.endpoint {
      request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
    }
    let (file, response) = try await session.download(for: request)
    defer { try? FileManager.default.removeItem(at: file) }
    guard let http = response as? HTTPURLResponse, http.statusCode == 200,
      GitHubRedirects.allowed(http.url),
      let count = try file.resourceValues(forKeys: [.fileSizeKey]).fileSize,
      count > 0, count <= limit
    else { throw UpdateError.download }
    return try Data(contentsOf: file)
  }

  static func download(_ url: URL, to destination: URL, limit: Int) async throws -> (Int, String) {
    guard GitHubRedirects.allowed(url), limit > 0 else { throw UpdateError.download }
    let config = URLSessionConfiguration.ephemeral
    config.httpShouldSetCookies = false
    config.urlCredentialStorage = nil
    config.timeoutIntervalForRequest = 30
    config.timeoutIntervalForResource = 600
    let session = URLSession(configuration: config, delegate: GitHubRedirects(), delegateQueue: nil)
    defer { session.invalidateAndCancel() }
    var request = URLRequest(url: url)
    request.setValue("SecureKeyAgent-macOS", forHTTPHeaderField: "User-Agent")
    let (file, response) = try await session.download(for: request)
    defer { try? FileManager.default.removeItem(at: file) }
    guard let http = response as? HTTPURLResponse, http.statusCode == 200,
      GitHubRedirects.allowed(http.url),
      let count = try file.resourceValues(forKeys: [.fileSizeKey]).fileSize,
      count > 0, count <= limit
    else { throw UpdateError.download }
    let handle = try FileHandle(forReadingFrom: file)
    defer { try? handle.close() }
    var hasher = SHA256()
    var total = 0
    while let chunk = try handle.read(upToCount: 1024 * 1024), !chunk.isEmpty {
      total += chunk.count
      guard total <= limit else { throw UpdateError.download }
      hasher.update(data: chunk)
    }
    try handle.close()
    try FileManager.default.moveItem(at: file, to: destination)
    let digest = hasher.finalize().map { String(format: "%02x", $0) }.joined()
    return (total, digest)
  }

  static func latest(installed: AppVersion) async throws -> UpdatePackage? {
    let response = try await fetch(GitHubRelease.endpoint, limit: 2_000_000)
    let release = try JSONDecoder().decode(GitHubRelease.self, from: response)
    return try release.newer(than: installed)
  }
}

enum UpdateTools {
  static func run(
    _ executable: String, _ args: [String], input: Data? = nil,
    failure: UpdateError = .bundle
  ) throws {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: executable)
    process.arguments = args
    process.environment = ["PATH": "/usr/bin:/bin", "HOME": NSHomeDirectory()]
    process.standardOutput = FileHandle.nullDevice
    process.standardError = FileHandle.nullDevice
    let pipe = Pipe()
    if input != nil {
      process.standardInput = pipe
    } else {
      process.standardInput = FileHandle.nullDevice
    }
    try process.run()
    if let input {
      try pipe.fileHandleForWriting.write(contentsOf: input)
      try pipe.fileHandleForWriting.close()
    }
    process.waitUntilExit()
    guard process.terminationReason == .exit, process.terminationStatus == 0 else { throw failure }
  }

  static func workspace(in directory: URL) throws -> URL {
    let work = directory.appendingPathComponent(
      ".ska-update-" + UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(
      at: work, withIntermediateDirectories: false,
      attributes: [.posixPermissions: 0o700])
    return work
  }
}

extension UpdatePackage {
  func verifySignature(signers: URL) throws {
    let dir = try UpdateTools.workspace(in: .temporaryDirectory)
    defer { try? FileManager.default.removeItem(at: dir) }
    let sig = dir.appendingPathComponent("signature")
    try signature.write(to: sig, options: .withoutOverwriting)
    try UpdateTools.run(
      "/usr/bin/ssh-keygen",
      [
        "-Y", "verify", "-I", "securekeyagent-release", "-n", "securekeyagent-update-v1",
        "-f", signers.path, "-s", sig.path,
      ], input: manifest, failure: .signature)
  }

  func verifyImage(_ data: Data) throws {
    guard data.count == size,
      SHA256.hash(data: data).map({ String(format: "%02x", $0) }).joined() == digest
    else { throw UpdateError.download }
  }

  func stage(
    in work: URL, signers: URL,
    fetch: @Sendable (URL, Int) async throws -> Data = UpdateClient.fetch
  ) async throws -> URL {
    try verifySignature(signers: signers)
    let data = try await fetch(url, size)
    return try unpack(data, in: work, signers: signers)
  }

  func stageDownload(in work: URL, signers: URL) async throws -> URL {
    try verifySignature(signers: signers)
    let disk = work.appendingPathComponent("release.dmg")
    let (count, hash) = try await UpdateClient.download(url, to: disk, limit: size)
    guard count == size, hash == digest else {
      try? FileManager.default.removeItem(at: disk)
      throw UpdateError.download
    }
    return try unpackImage(at: disk, in: work)
  }

  func unpack(_ data: Data, in work: URL, signers: URL) throws -> URL {
    try verifySignature(signers: signers)
    try verifyImage(data)
    let disk = work.appendingPathComponent("release.dmg")
    try data.write(to: disk, options: .withoutOverwriting)
    return try unpackImage(at: disk, in: work)
  }

  private func unpackImage(at disk: URL, in work: URL) throws -> URL {
    let mount = work.appendingPathComponent("image", isDirectory: true)
    try FileManager.default.createDirectory(at: mount, withIntermediateDirectories: false)
    try UpdateTools.run(
      "/usr/bin/hdiutil",
      ["attach", "-readonly", "-nobrowse", "-noautoopen", "-mountpoint", mount.path, disk.path])
    let next = work.appendingPathComponent("SecureKeyAgent.app", isDirectory: true)
    do {
      let source = mount.appendingPathComponent("SecureKeyAgent.app", isDirectory: true)
      try verifyBundle(source)
      try UpdateTools.run("/usr/bin/ditto", [source.path, next.path])
    } catch {
      try? UpdateTools.run("/usr/bin/hdiutil", ["detach", mount.path])
      throw error
    }
    try UpdateTools.run("/usr/bin/hdiutil", ["detach", mount.path])
    try verifyBundle(next)
    return next
  }

  private static func inspectMachOSignature(_ url: URL) throws -> (
    adHoc: Bool, hardened: Bool, teamID: String?
  ) {
    var code: SecStaticCode?
    let flags = SecCSFlags(rawValue: 0)
    guard SecStaticCodeCreateWithPath(url as CFURL, flags, &code) == errSecSuccess,
      let code,
      SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSCheckAllArchitectures), nil)
        == errSecSuccess
    else { throw UpdateError.bundle }
    var details: CFDictionary?
    guard
      SecCodeCopySigningInformation(
        code, SecCSFlags(rawValue: kSecCSSigningInformation), &details) == errSecSuccess,
      let values = details as? [String: Any],
      let options = values[kSecCodeInfoFlags as String] as? NSNumber
    else { throw UpdateError.bundle }
    let adHoc = options.uint32Value & 0x2 != 0
    let hardened = options.uint32Value & 0x10000 != 0
    let team = values[kSecCodeInfoTeamIdentifier as String] as? String
    return (adHoc, hardened, (team?.isEmpty == false) ? team : nil)
  }

  private static func currentTeamID() -> String? {
    guard Bundle.main.bundleIdentifier == ManagerBuild.identifier else { return nil }
    var me: SecCode?
    var image: SecStaticCode?
    var details: CFDictionary?
    guard SecCodeCopySelf(SecCSFlags(rawValue: 0), &me) == errSecSuccess, let me,
      SecCodeCopyStaticCode(me, SecCSFlags(rawValue: 0), &image) == errSecSuccess, let image,
      SecCodeCopySigningInformation(
        image, SecCSFlags(rawValue: kSecCSSigningInformation), &details) == errSecSuccess,
      let values = details as? [String: Any],
      let options = values[kSecCodeInfoFlags as String] as? NSNumber,
      options.uint32Value & 0x2 == 0,
      let team = values[kSecCodeInfoTeamIdentifier as String] as? String, !team.isEmpty
    else { return nil }
    return team
  }

  func verifyBundle(_ app: URL) throws {
    guard app.resolvingSymlinksInPath().standardizedFileURL.path == app.standardizedFileURL.path
    else { throw UpdateError.bundle }
    try UpdateTools.run("/usr/bin/codesign", ["--verify", "--strict", "--deep", app.path])
    let expectedTeam = Self.currentTeamID()
    let appSig = try Self.inspectMachOSignature(app)
    guard appSig.hardened else { throw UpdateError.bundle }
    if let expectedTeam {
      guard !appSig.adHoc && appSig.teamID == expectedTeam else { throw UpdateError.bundle }
    }
    let contents = app.appendingPathComponent("Contents")
    let signersFile = contents.appendingPathComponent("Resources/UpdateSigners")
    guard
      signersFile.resolvingSymlinksInPath().standardizedFileURL.path
        == signersFile.standardizedFileURL.path,
      FileManager.default.isReadableFile(atPath: signersFile.path)
    else { throw UpdateError.bundle }
    let data = try Data(contentsOf: contents.appendingPathComponent("Info.plist"))
    guard
      let info = try PropertyListSerialization.propertyList(from: data, format: nil)
        as? [String: Any],
      info["CFBundleIdentifier"] as? String == "local.SecureKeyAgent.manager",
      info["CFBundleExecutable"] as? String == "KeyManager",
      info["CFBundleShortVersionString"] as? String == version.description,
      let floor = info["LSMinimumSystemVersion"] as? String,
      let minimum = AppVersion(floor.split(separator: ".").count == 2 ? floor + ".0" : floor)
    else { throw UpdateError.bundle }
    let os = ProcessInfo.processInfo.operatingSystemVersion
    guard let current = AppVersion("\(os.majorVersion).\(os.minorVersion).\(os.patchVersion)"),
      current >= minimum
    else { throw UpdateError.bundle }
    // Support both legacy secure-key-agent-manager and future skamgr helper names
    // so 1.4.0 can seamlessly OTA-upgrade to skamgr in a subsequent release.
    let helperCandidates = ["secure-key-agent-manager", "skamgr"]
    guard
      let helperName = helperCandidates.first(where: { candidate in
        let url = contents.appendingPathComponent("Helpers/" + candidate)
        return url.resolvingSymlinksInPath().standardizedFileURL.path == url.standardizedFileURL.path
          && FileManager.default.isExecutableFile(atPath: url.path)
      })
    else { throw UpdateError.bundle }
    for name in ["MacOS/KeyManager", "Helpers/" + helperName] {
      let exe = contents.appendingPathComponent(name)
      guard exe.resolvingSymlinksInPath().standardizedFileURL.path == exe.standardizedFileURL.path,
        FileManager.default.isExecutableFile(atPath: exe.path)
      else { throw UpdateError.bundle }
      try UpdateTools.run(
        "/usr/bin/codesign", ["--verify", "--strict", "--arch", "arm64", exe.path])
      let sig = try Self.inspectMachOSignature(exe)
      guard sig.hardened else { throw UpdateError.bundle }
      if let expectedTeam {
        guard !sig.adHoc && sig.teamID == expectedTeam else { throw UpdateError.bundle }
      }
    }
    for tool in ["Helpers/gpg", "Helpers/gpg-agent"] {
      let exe = contents.appendingPathComponent(tool)
      guard FileManager.default.fileExists(atPath: exe.path) else { continue }
      guard exe.resolvingSymlinksInPath().standardizedFileURL.path == exe.standardizedFileURL.path,
        FileManager.default.isExecutableFile(atPath: exe.path)
      else { throw UpdateError.bundle }
      let sig = try Self.inspectMachOSignature(exe)
      if !appSig.adHoc {
        guard !sig.adHoc && sig.hardened else { throw UpdateError.bundle }
      }
      if let expectedTeam {
        guard sig.teamID == expectedTeam else { throw UpdateError.bundle }
      }
    }
    for agent in BackgroundAgent.allCases {
      let plist = contents.appendingPathComponent("Library/LaunchAgents/\(agent.label).plist")
      guard
        let job = try PropertyListSerialization.propertyList(
          from: Data(contentsOf: plist), format: nil) as? [String: Any],
        job["Label"] as? String == agent.label,
        job["BundleProgram"] as? String == "Contents/Helpers/" + helperName,
        job["ProgramArguments"] as? [String] == [
          helperName, "_service", "run", agent.rawValue,
        ]
      else { throw UpdateError.bundle }
    }
  }
}
