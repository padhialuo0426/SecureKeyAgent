// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel
import ServiceManagement

struct RecoveryResult: Sendable {
  var restored: [BackgroundAgent] = []
  var approval: [BackgroundAgent] = []
  var failures: [BackgroundAgent: String] = [:]
}

protocol RegistrationClient: Sendable {
  func registration(_ agent: BackgroundAgent) async -> SMAppService.Status
  func unregisterForUpdate(_ agent: BackgroundAgent) async throws
  func registerForUpdate(_ agent: BackgroundAgent) async throws
  func confirmRunning(_ agent: BackgroundAgent) async throws
}

enum ServiceRecovery {
  static func enabled(_ client: some RegistrationClient) async -> [BackgroundAgent] {
    var result: [BackgroundAgent] = []
    for agent in BackgroundAgent.allCases where await client.registration(agent) == .enabled {
      result.append(agent)
    }
    return result
  }

  // A manual upgrade can infer only registrations still visible to macOS.
  // An in-app upgrade also knows about services stopped before the swap.
  static func plan(using client: some RegistrationClient, changed: Bool, pending: [BackgroundAgent])
    async -> [BackgroundAgent]
  {
    var targets = Set(pending)
    if changed { targets.formUnion(await enabled(client)) }
    return BackgroundAgent.allCases.filter(targets.contains)
  }

  /// Do not rewrite the SSH selection or policy files during an upgrade.
  /// A registered service is ready only once the new helper recognizes its peer.
  static func restore(_ agents: [BackgroundAgent], using client: some RegistrationClient) async
    -> RecoveryResult
  {
    var result = RecoveryResult()
    for agent in BackgroundAgent.allCases where agents.contains(agent) {
      for attempt in 0..<2 {
        do {
          let status = await client.registration(agent)
          if status == .requiresApproval {
            result.approval.append(agent)
            break
          }
          if status == .enabled { try await client.unregisterForUpdate(agent) }
          if await client.registration(agent) != .requiresApproval {
            try await client.registerForUpdate(agent)
          }
          if await client.registration(agent) == .requiresApproval {
            result.approval.append(agent)
            break
          }
          try await client.confirmRunning(agent)
          result.restored.append(agent)
          break
        } catch {
          if await client.registration(agent) == .requiresApproval {
            result.approval.append(agent)
            break
          }
          if attempt == 1 { result.failures[agent] = error.localizedDescription }
        }
      }
    }
    return result
  }
}

extension ServiceController: RegistrationClient {
  func registration(_ agent: BackgroundAgent) -> SMAppService.Status {
    service(agent).status
  }

  func unregisterForUpdate(_ agent: BackgroundAgent) async throws {
    let job = service(agent)
    guard job.status == .enabled else { return }
    try await job.unregister()
    for attempt in 0..<50 {
      if job.status != .enabled, try await query("status", agent) != "running" { return }
      try await Task.sleep(for: .milliseconds(attempt < 15 ? 40 : 125))
    }
    throw RequestError("Could not stop " + agent.rawValue.uppercased())
  }

  func registerForUpdate(_ agent: BackgroundAgent) throws {
    let job = service(agent)
    guard job.status != .requiresApproval else { return }
    try job.register()
  }

  func confirmRunning(_ agent: BackgroundAgent) async throws {
    try await waitFor(agent, running: true)
    guard service(agent).status == .enabled else { throw RequestError("Registration incomplete") }
  }
}
