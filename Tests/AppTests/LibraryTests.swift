// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel
import Testing

@testable import KeyManager

private func sample(_ names: [String]) throws -> Data {
  let keys = names.map {
    KeyInfo("named:" + $0, .ssh, $0, "Ed25519", "example", ["sign"], "named", "always")
  }
  return try JSONEncoder().encode(
    Inventory(
      keys: keys, algorithms: [:], warnings: [],
      sshMinutes: 10, gpgMinutes: 10, defaultLevel: "session"))
}

@MainActor @Test func selectCreatedKeyByReceipt() async throws {
  let store = Library { args in
    if args == ["ls", "--json"] { return try sample(["another", "requested"]) }
    #expect(args == ["ssh", "new", "requested", "ed25519", "0"])
    return Data("named:requested\n".utf8)
  }
  store.filter = .gpg
  store.search = "old"
  store.create(["ssh", "new", "requested", "ed25519", "0"])
  while store.busy { await Task.yield() }
  #expect(store.problem == nil)
  #expect(store.current?.id == "named:requested")
  #expect(store.selected == "named:requested")
}

@MainActor @Test func refreshFailureAfterCreation() async throws {
  let store = Library { args in
    if args == ["ls", "--json"] { throw RequestError("test refresh error") }
    return Data("named:requested\n".utf8)
  }
  store.inventory = try JSONDecoder().decode(Inventory.self, from: sample(["stale"]))
  store.create(["ssh", "new", "requested", "ed25519", "0"])
  while store.busy { await Task.yield() }
  #expect(store.inventory == nil)
  #expect(store.problem?.contains("test refresh error") == true)
  #expect(store.problem != "test refresh error")
  #expect(store.notice.isEmpty)
}

@MainActor @Test func missingReceiptDoesNotSelectUnrelatedAddition() async {
  let store = Library { args in
    if args == ["ls", "--json"] { return try sample(["another"]) }
    return Data("named:requested\n".utf8)
  }
  store.create(["ssh", "new", "requested", "ed25519", "0"])
  while store.busy { await Task.yield() }
  #expect(
    store.problem != nil && store.notice.isEmpty && store.selected == nil && store.current == nil)
}
