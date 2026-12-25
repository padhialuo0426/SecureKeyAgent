// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel
import notify

/// Event-driven Mach-port observer (via Darwin notifyd) that wakes the GUI
/// immediately when CLI commands or background agents change policies or keys.
/// Zero timers or polling while idle.
@MainActor
final class VaultChangeObserver {
  private let name: String
  private let debounce: Duration
  private let onChange: @MainActor () -> Void
  private let queue = DispatchQueue(label: "local.SecureKeyAgent.vaultObserver")
  private var token: Int32 = NOTIFY_TOKEN_INVALID
  private var pending: Task<Void, Never>?

  init(
    name: String = ManagerBuild.vaultChangedNotification,
    debounce: Duration = .milliseconds(200),
    onChange: @escaping @MainActor () -> Void
  ) {
    self.name = name
    self.debounce = debounce
    self.onChange = onChange
  }

  func start() {
    guard token == NOTIFY_TOKEN_INVALID else { return }
    token = Self.register(name: name, queue: queue) { [weak self] in
      Task { @MainActor [weak self] in
        self?.schedule()
      }
    }
  }

  func stop() {
    pending?.cancel()
    pending = nil
    if token != NOTIFY_TOKEN_INVALID {
      notify_cancel(token)
      token = NOTIFY_TOKEN_INVALID
    }
  }

  private func schedule() {
    pending?.cancel()
    let delay = debounce
    let handler = onChange
    pending = Task { @MainActor in
      do { try await Task.sleep(for: delay) } catch { return }
      guard !Task.isCancelled else { return }
      handler()
    }
  }

  private nonisolated static func register(
    name: String,
    queue: DispatchQueue,
    handler: @escaping @Sendable () -> Void
  ) -> Int32 {
    var registered: Int32 = NOTIFY_TOKEN_INVALID
    let status = notify_register_dispatch(name, &registered, queue) { _ in
      handler()
    }
    return status == NOTIFY_STATUS_OK ? registered : NOTIFY_TOKEN_INVALID
  }

  deinit {
    let activeToken = token
    if activeToken != NOTIFY_TOKEN_INVALID {
      notify_cancel(activeToken)
    }
  }
}
