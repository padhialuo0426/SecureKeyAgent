// SPDX-License-Identifier: Apache-2.0
import Foundation

enum UpdatePolicy {
  enum Action { case ignore, offer, countdown }

  static func action(
    version: String, manual: Bool, checks: Bool, automaticInstall: Bool, skipped: String?
  ) -> Action {
    if manual { return .offer }
    guard checks, skipped != version else { return .ignore }
    return automaticInstall ? .countdown : .offer
  }

  static func preflight(size: Int, available: Int64?, writable: Bool) throws {
    guard writable else { throw UpdateError.location }
    // Reserve room for the download, staging image and app. Actual copy
    // errors still abort before either service is touched.
    if let available, available < Int64(size) * 3 + 64 * 1024 * 1024 { throw UpdateError.space }
  }
}
