// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel
import Testing
import notify

@testable import KeyManager

@MainActor
@Test func vaultChangeObserverWakesOnKernelNotificationAndDebouncesBursts() async throws {
  let channel = "local.SecureKeyAgent.test.\(UUID().uuidString)"
  var triggers = 0
  let observer = VaultChangeObserver(name: channel, debounce: .milliseconds(60)) {
    triggers += 1
  }
  observer.start()
  defer { observer.stop() }

  // Burst 3 kernel notifications rapidly; debounce must coalesce them into 1 reload.
  notify_post(channel)
  notify_post(channel)
  notify_post(channel)

  for _ in 0..<40 where triggers < 1 {
    try await Task.sleep(for: .milliseconds(50))
  }
  try await Task.sleep(for: .milliseconds(100))
  #expect(triggers == 1)

  // A subsequent notification after settle triggers a second reload.
  notify_post(channel)
  for _ in 0..<40 where triggers < 2 {
    try await Task.sleep(for: .milliseconds(50))
  }
  try await Task.sleep(for: .milliseconds(100))
  #expect(triggers == 2)
}

@MainActor
@Test func keyPolicyIndicatorMatchesFourSecurityTiers() {
  var l0Temp = KeyInfo("ssh:a", .ssh, "a", "Ed25519", "SHA256:a", ["sign"], "ssh", "auto")
  l0Temp.temporaryGrant = true
  let indTemp = KeyPolicyIndicator.forKey(l0Temp)
  #expect(indTemp == .l0Temporary)
  #expect(indTemp.symbolName == "lock.open.fill")

  let l0Perm = KeyInfo("ssh:b", .ssh, "b", "Ed25519", "SHA256:b", ["sign"], "ssh", "auto")
  let indPerm = KeyPolicyIndicator.forKey(l0Perm)
  #expect(indPerm == .l0Persistent)
  #expect(indPerm.symbolName == "lock.open.fill")

  let l1 = KeyInfo("ssh:c", .ssh, "c", "Ed25519", "SHA256:c", ["sign"], "ssh", "session")
  let indL1 = KeyPolicyIndicator.forKey(l1)
  #expect(indL1 == .protected("session"))
  #expect(indL1.symbolName == "lock.shield.fill")

  let l2 = KeyInfo("ssh:d", .ssh, "d", "Ed25519", "SHA256:d", ["sign"], "ssh", "always")
  let indL2 = KeyPolicyIndicator.forKey(l2)
  #expect(indL2 == .protected("always"))
  #expect(indL2.symbolName == "lock.shield.fill")

  let l3 = KeyInfo("ssh:e", .ssh, "e", "Ed25519", "SHA256:e", ["sign"], "ssh", "deny")
  let indL3 = KeyPolicyIndicator.forKey(l3)
  #expect(indL3 == .blocked)
  #expect(indL3.symbolName == "lock.fill")
}
