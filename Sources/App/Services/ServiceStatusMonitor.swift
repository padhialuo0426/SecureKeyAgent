// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel
import SwiftUI

@MainActor @Observable
final class ServiceStatusMonitor {
  private let controller = ServiceController()
  var diagnostics: [BackgroundAgent: ServiceDiagnostic] = [:]
  var checking = false

  var states: [BackgroundAgent: AgentState] {
    diagnostics.mapValues(\.state)
  }

  func state(for agent: BackgroundAgent) -> AgentState? {
    diagnostics[agent]?.state
  }

  func update(_ agent: BackgroundAgent, report: ServiceDiagnostic?) {
    diagnostics[agent] = report
  }

  func refresh(_ only: BackgroundAgent? = nil) {
    guard ManagerBuild.production, !checking else { return }
    checking = true
    Task {
      defer { checking = false }
      let agents = BackgroundAgent.allCases.filter { only == nil || only == $0 }
      let reports = await withTaskGroup(of: (BackgroundAgent, ServiceDiagnostic?).self) { group in
        for agent in agents {
          group.addTask {
            let report = try? await self.controller.diagnose(agent)
            return (agent, report)
          }
        }
        var collected: [BackgroundAgent: ServiceDiagnostic?] = [:]
        for await (agent, report) in group {
          collected[agent] = report
        }
        return collected
      }
      for (agent, report) in reports {
        diagnostics[agent] = report
        if report?.state == .running {
          UpdateCenter.shared.resolved(agent)
        }
      }
    }
  }
}

extension AgentState {
  var indicatorColor: Color {
    switch self {
    case .running: .green
    case .approval, .starting, .occupied: .orange
    case .off: .secondary.opacity(0.45)
    }
  }
}
