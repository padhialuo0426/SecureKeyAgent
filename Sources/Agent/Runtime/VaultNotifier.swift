// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation
import notify

#if canImport(KeyModel)
  import KeyModel
#endif

/// Posts an empty kernel notification (no payload, zero sensitive data) so any
/// running SecureKeyAgent GUI wakes up immediately and reloads authoritative
/// state via its signed helper.
enum VaultNotifier {
  static func post(_ name: String = ManagerBuild.vaultChangedNotification) {
    _ = notify_post(name)
  }
}
