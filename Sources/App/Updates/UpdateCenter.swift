// SPDX-License-Identifier: Apache-2.0
import AppKit
import Foundation
import KeyModel
import ServiceManagement
import SwiftUI

@MainActor @Observable
final class UpdateCenter {
  static let shared = UpdateCenter()
  private let services = ServiceController()
  private let defaults: UserDefaults
  init(defaults: UserDefaults = .standard) {
    self.defaults = defaults
    lastAttempt = defaults.object(forKey: "lastUpdateAttempt") as? Date
    lastCheck = defaults.object(forKey: "lastUpdateCheck") as? Date
    let checks = defaults.object(forKey: "automaticUpdateChecks") as? Bool ?? true
    automatic = checks
    automaticInstall = checks && defaults.bool(forKey: "automaticUpdateInstall")
    skipped = defaults.string(forKey: "skippedUpdate")
  }
  private let journalKey = "servicesPendingUpdate"
  private let buildKey = "lastServiceBuild"
  private var didStart = false
  private var lastAttempt: Date?
  private var automaticTask: Task<Void, Never>?
  var available: UpdatePackage?
  var checking = false
  var installing = false
  var restoring = false
  var needsApproval = false
  var failures: [BackgroundAgent] = []
  private var errors = [BackgroundAgent: String]()
  var serviceMessage: String {
    failures.compactMap { agent in errors[agent].map { agent.rawValue.uppercased() + " · " + $0 } }
      .joined(separator: "\n")
  }
  func resolved(_ agent: BackgroundAgent) {
    failures.removeAll { $0 == agent }
    errors[agent] = nil
  }
  var message = ""
  var showWindow = false
  var lastCheck: Date?
  var automaticInstall: Bool {
    didSet {
      defaults.set(automaticInstall, forKey: "automaticUpdateInstall")
      if !automaticInstall {
        countdown = nil
      } else if countdown == nil, automatic, available != nil, !busy, !checking,
        failures.isEmpty, !needsApproval, recoveryCopy == nil
      {
        countdown = 60
      }
    }
  }
  var countdown: Int?
  private(set) var skipped: String?
  var recoveryCopy: URL?

  func postpone(skip: Bool) {
    guard !busy, let package = available else { return }
    countdown = nil
    if skip {
      skipped = package.version.description
      defaults.set(skipped, forKey: "skippedUpdate")
    }
    available = nil
    message = ""
  }

  /// The view's countdown task ends when this returns true. Installation
  /// has its own lifetime so dismissing the timer cannot cancel the download.
  func tick() -> Bool {
    guard let remaining = countdown, automatic, automaticInstall, available != nil, !busy, !checking
    else { return false }
    if remaining > 1 {
      countdown = remaining - 1
      return false
    }
    countdown = nil
    return failures.isEmpty && !needsApproval && recoveryCopy == nil
  }

  var automatic: Bool {
    didSet {
      defaults.set(automatic, forKey: "automaticUpdateChecks")
      if !automatic { automaticInstall = false }
      schedule()
    }
  }
  var busy: Bool { installing || restoring }
  weak var library: Library?
  private var signers: URL {
    get throws {
      guard let url = Bundle.main.url(forResource: "UpdateSigners", withExtension: nil) else {
        throw UpdateError.signature
      }
      let trusted = try String(contentsOf: url, encoding: .utf8)
      guard
        trusted.split(whereSeparator: \.isNewline).contains(where: {
          $0.hasPrefix("securekeyagent-release ")
        })
      else {
        throw RequestError(
          tr(
            "This local build has no release key. Install the first signed build manually.",
            "本地构建未配置发布公钥，请手动安装首个签署更新的正式版。", "本機版本未設定發布公鑰，請手動安裝正式版。",
            "公開鍵がありません。正式版を手動でインストールしてください。", "릴리스 키가 없습니다. 정식 버전을 직접 설치하세요."))
      }
      return url
    }
  }

  func start() {
    guard !didStart, ManagerBuild.production else { return }
    didStart = true
    Task {
      await recoverOnLaunch()
      schedule()
    }
  }

  private func schedule() {
    guard didStart else { return }
    automaticTask?.cancel()
    guard automatic, ManagerBuild.production else { return }
    automaticTask = Task {
      while !Task.isCancelled {
        if lastAttempt.map({ Date.now.timeIntervalSince($0) >= 86400 || $0 > .now }) ?? true {
          await check(manual: false)
        }
        do { try await Task.sleep(for: .seconds(3600)) } catch { return }
      }
    }
  }

  func check(manual: Bool) async {
    guard !checking, !busy, recoveryCopy == nil, ManagerBuild.production,
      let installed = AppVersion(AboutView.release)
    else { return }
    countdown = nil
    checking = true
    lastAttempt = .now
    defaults.set(lastAttempt, forKey: "lastUpdateAttempt")
    defer { checking = false }
    message = ""
    available = nil
    do {
      let package = try await UpdateClient.latest(installed: installed)
      if let package {
        let trusted = try signers
        try await Task.detached { try package.verifySignature(signers: trusted) }.value
      }
      try Task.checkCancellation()
      lastCheck = .now
      defaults.set(lastCheck, forKey: "lastUpdateCheck")
      if let package {
        let action = UpdatePolicy.action(
          version: package.version.description, manual: manual, checks: automatic,
          automaticInstall: automaticInstall, skipped: skipped)
        guard action != .ignore else { return }
        available = package
        if action == .countdown && failures.isEmpty && !needsApproval { countdown = 60 }
        if !manual { showWindow = true }
      } else {
        message = tr("You’re up to date.", "已是最新版本。", "已是最新版本。", "最新のバージョンです。", "최신 버전입니다.")
      }
    } catch is CancellationError {
      return
    } catch {
      message = error.localizedDescription
      if !manual, case UpdateError.signature = error { showWindow = true }
    }
  }

  @discardableResult private func remember(_ enabled: [BackgroundAgent]) -> Bool {
    if enabled.isEmpty {
      defaults.removeObject(forKey: journalKey)
    } else {
      defaults.set(enabled.map(\.rawValue), forKey: journalKey)
    }
    return true
  }

  private func recoverOnLaunch() async {
    guard UpdateInstaller.installed else { return }
    let build =
      AboutView.release + "-" + (Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "")
    let pending = (defaults.stringArray(forKey: journalKey) ?? []).compactMap(
      BackgroundAgent.init(rawValue:))
    let changed = defaults.string(forKey: buildKey) != build
    guard changed || !pending.isEmpty else { return }
    restoring = true
    defer { restoring = false }
    await refreshApproval()
    let targets = await ServiceRecovery.plan(using: services, changed: changed, pending: pending)
    guard remember(targets) else {
      message = tr(
        "Cannot save service state.", "无法保存服务状态。", "無法儲存服務狀態。", "状態を保存できません。", "상태 저장 실패")
      showWindow = true
      return
    }
    defaults.set(build, forKey: buildKey)
    await restore(targets, resuming: !pending.isEmpty)
    if needsApproval || !failures.isEmpty { showWindow = true }
  }

  func refreshApproval() async {
    guard ManagerBuild.production, UpdateInstaller.installed else { return }
    for agent in BackgroundAgent.allCases
    where await services.registration(agent) == .requiresApproval {
      needsApproval = true
      return
    }
    needsApproval = false
  }

  private func restore(_ targets: [BackgroundAgent], resuming: Bool = false) async {
    errors = [:]
    var remaining = targets
    for agent in targets {
      defer {
        remaining.removeAll { $0 == agent }
        remember(remaining)
      }
      if resuming, let report = try? await services.diagnose(agent), report.state == .running {
        continue
      }
      let result = await ServiceRecovery.restore([agent], using: services)
      needsApproval = needsApproval || !result.approval.isEmpty
      errors[agent] = result.failures[agent]
    }
    failures = targets.filter { errors[$0] != nil }
    // A failed operation can be retried explicitly. Never re-enable a service
    // indefinitely on future launches after the user has disabled it.
    remember([])
  }

  func retryServices() async {
    guard !busy, !failures.isEmpty else { return }
    restoring = true
    await refreshApproval()
    await restore(failures, resuming: true)
    restoring = false
  }

  private func ensureIdle() throws {
    guard NSApp.modalWindow == nil, library?.busy != true,
      !NSApp.windows.contains(where: { $0.attachedSheet != nil })
    else { throw UpdateError.busy }
  }

  func install() async {
    guard let package = available, !busy, !checking, failures.isEmpty, recoveryCopy == nil else {
      return
    }
    countdown = nil
    installing = true
    defer { installing = false }
    message = ""
    do {
      guard UpdateInstaller.installed else { throw UpdateError.location }
      try ensureIdle()
      let current = Bundle.main.bundleURL
      let folder = current.deletingLastPathComponent()
      try UpdatePolicy.preflight(
        size: package.size,
        available: (try? folder.resourceValues(forKeys: [
          .volumeAvailableCapacityForImportantUsageKey
        ]))?.volumeAvailableCapacityForImportantUsage,
        writable: FileManager.default.isWritableFile(atPath: folder.path)
          && FileManager.default.isWritableFile(atPath: current.path))
      let work = try UpdateTools.workspace(in: folder)
      var safeToRemove = true
      defer {
        // A failed rollback must never remove the recovery copy or a mounted image.
        if safeToRemove,
          !FileManager.default.fileExists(
            atPath: work.appendingPathComponent("image/SecureKeyAgent.app").path)
        {
          try? FileManager.default.removeItem(at: work)
        }
      }
      let trusted = try signers
      let candidate = try await package.stageDownload(in: work, signers: trusted)
      try ensureIdle()
      let enabled = await ServiceRecovery.enabled(services)
      guard remember(enabled) else {
        throw RequestError(
          tr("Cannot save service state.", "无法保存服务状态。", "無法儲存服務狀態。", "状態を保存できません。", "상태 저장 실패"))
      }
      var stopped: [BackgroundAgent] = []
      do {
        for agent in enabled {
          stopped.append(agent)
          try await services.unregisterForUpdate(agent)
        }
        try package.verifyBundle(candidate)
        safeToRemove = false
        try await UpdateInstaller.replace(
          current: current, candidate: candidate, launch: UpdateInstaller.relaunch)
        safeToRemove = true
      } catch {
        if case UpdateError.rollback(let path) = error {
          recoveryCopy = URL(fileURLWithPath: path)
          // The old bundle is now in the workspace. Do not run a helper from
          // an uncertain location or clear the pending service journal.
          throw error
        }
        safeToRemove = true
        await restore(stopped, resuming: true)
        throw error
      }
      try? FileManager.default.removeItem(at: work)
      NSApp.terminate(nil)
    } catch {
      message = error.localizedDescription
      showWindow = true
    }
  }
}
