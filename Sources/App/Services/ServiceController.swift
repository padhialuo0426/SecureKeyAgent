// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel
import ServiceManagement

enum AgentState: Equatable, Sendable {
  case off, approval, starting, running, occupied
}

actor ServiceController {
  private func service(_ agent: BackgroundAgent) -> SMAppService {
    SMAppService.agent(plistName: agent.label + ".plist")
  }

  private func query(_ action: String, _ agent: BackgroundAgent) async throws -> String {
    let data = try await Backend.call(["_service", action, agent.rawValue])
    return String(decoding: data, as: UTF8.self).trimmingCharacters(in: .newlines)
  }

  func selection() async throws -> String { try await query("source", .ssh) }

  func state(_ agent: BackgroundAgent) async throws -> AgentState {
    let status = service(agent).status
    if status == .requiresApproval { return .approval }
    let socket = try await query("status", agent)
    if status == .enabled { return socket == "running" ? .running : .starting }
    return ["other", "running"].contains(socket) ? .occupied : .off
  }

  private func waitFor(_ agent: BackgroundAgent, running: Bool) async throws {
    for _ in 0..<65 {
      let result = try await query("status", agent)
      if running ? result == "running" : result != "running" { return }
      try await Task.sleep(for: .milliseconds(220))
    }
    throw RequestError(
      "Could not verify \(agent.rawValue.uppercased()) service. Check Login Items and the socket.")
  }

  func disable(_ agent: BackgroundAgent) async throws {
    let job = service(agent)
    if job.status == .enabled || job.status == .requiresApproval {
      try await job.unregister()
    }
    try await waitFor(agent, running: false)
  }

  func enable(_ agent: BackgroundAgent, source: String) async throws {
    guard ManagerBuild.production, Bundle.main.bundleIdentifier == ManagerBuild.identifier else {
      throw RequestError("Use the main SecureKeyAgent application.")
    }
    let location = Bundle.main.bundleURL
    guard try location.resourceValues(forKeys: [.volumeIsReadOnlyKey]).volumeIsReadOnly == false,
      !location.path.contains("/AppTranslocation/")
    else {
      throw RequestError(
        tr(
          "Move SecureKeyAgent to Applications and reopen it.", "请把应用拖入“应用程序”后重新打开。",
          "請移至「應用程式」後重新開啟。", "アプリケーションに移動し、開き直してください。", "응용 프로그램으로 이동한 후 다시 여세요."))
    }
    guard try await state(agent) == .off else {
      throw RequestError("Service status changed. Refresh and try again.")
    }
    let args = ["_service", "prepare", agent.rawValue] + (agent == .ssh ? [source] : [])
    _ = try await Backend.call(args)
    let job = service(agent)
    if job.status != .enabled { try job.register() }
    if job.status == .requiresApproval { return }
    guard job.status == .enabled else { throw RequestError("Service registration incomplete.") }
    do {
      try await waitFor(agent, running: true)
    } catch {
      let reason = error.localizedDescription
      do { try await disable(agent) } catch {
        throw RequestError(reason + "\n" + error.localizedDescription)
      }
      throw RequestError(reason)
    }
  }
}
