// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel
import SwiftUI
import UserNotifications

struct ExpiringKeyItem: Identifiable, Sendable {
  enum Severity: Int, Comparable, Sendable {
    case soon = 0
    case urgent = 1
    case expired = 2
    static func < (lhs: Self, rhs: Self) -> Bool { lhs.rawValue < rhs.rawValue }
  }
  let id: String
  let key: KeyInfo
  let kind: String
  let expiresAt: Date
  let severity: Severity
  let daysRemaining: Int
}

@MainActor @Observable final class ExpiryMonitor {
  nonisolated static let enabledKey = "expiryNotificationsEnabled"
  nonisolated static let leadDaysKey = "expiryWarningDays"
  nonisolated static let leadDayChoices = [7, 14, 30, 60]

  private(set) var items: [ExpiringKeyItem] = []
  private var notifiedKeys = Set<String>()

  var urgentCount: Int { items.filter { $0.severity >= .urgent }.count }
  var hasWarnings: Bool { !items.isEmpty }

  static func evaluate(
    keys: [KeyInfo], leadDays: Int = 30, now: Date = .now
  ) -> [ExpiringKeyItem] {
    let clampedLead = max(1, leadDays)
    var found = [ExpiringKeyItem]()
    for key in keys where !key.isRevoked && !key.isPublicContact {
      if key.provider == .gpg, let exp = key.expires, exp > 0 {
        let date = Date(timeIntervalSince1970: Double(exp))
        let days = Int(floor(date.timeIntervalSince(now) / 86400))
        if days <= clampedLead {
          let sev: ExpiringKeyItem.Severity = days < 0 ? .expired : (days <= 7 ? .urgent : .soon)
          found.append(
            ExpiringKeyItem(
              id: "gpg:" + key.fingerprint, key: key, kind: "OpenPGP",
              expiresAt: date, severity: sev, daysRemaining: days))
        }
      }
      if let cert = key.sshCertificate, cert.validBefore > 0 {
        let date = Date(timeIntervalSince1970: Double(cert.validBefore))
        let days = Int(floor(date.timeIntervalSince(now) / 86400))
        if days <= clampedLead {
          let sev: ExpiringKeyItem.Severity = days < 0 ? .expired : (days <= 7 ? .urgent : .soon)
          found.append(
            ExpiringKeyItem(
              id: "sshcert:" + key.fingerprint, key: key, kind: "SSH Certificate",
              expiresAt: date, severity: sev, daysRemaining: days))
        }
      }
    }
    return found.sorted {
      if $0.severity != $1.severity { return $0.severity > $1.severity }
      return $0.expiresAt < $1.expiresAt
    }
  }

  nonisolated static func leadDays(defaults: UserDefaults = .standard) -> Int {
    let value =
      defaults.object(forKey: Self.leadDaysKey) != nil
      ? defaults.integer(forKey: Self.leadDaysKey) : 30
    return max(1, value)
  }

  func update(from keys: [KeyInfo], defaults: UserDefaults = .standard) {
    items = Self.evaluate(keys: keys, leadDays: Self.leadDays(defaults: defaults))
    guard defaults.bool(forKey: Self.enabledKey) else { return }
    deliverNotificationsIfBundled()
  }

  func requestAuthorizationIfNeeded() {
    guard Bundle.main.bundleURL.pathExtension == "app" else { return }
    UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
  }

  private func deliverNotificationsIfBundled() {
    guard Bundle.main.bundleURL.pathExtension == "app" else { return }
    let center = UNUserNotificationCenter.current()
    for item in items {
      let token = "\(item.id):\(item.severity.rawValue)"
      guard notifiedKeys.insert(token).inserted else { continue }
      let content = UNMutableNotificationContent()
      content.title =
        item.severity == .expired
        ? tr("Key or Certificate Expired", "密钥或证书已过期", "金鑰或憑證已過期", "鍵または証明書が期限切れです", "키 또는 인증서가 만료되었습니다")
        : tr("Key Expiring Soon", "密钥即将过期", "金鑰即將過期", "鍵の有効期限が近づいています", "키 만료 임박")
      let detail: String
      if item.severity == .expired {
        detail = tr(
          "\(item.key.name) (\(item.kind)) has expired.",
          "\(item.key.name)（\(item.kind)）已过期，请及时续期或轮换。",
          "\(item.key.name)（\(item.kind)）已過期，請及時續期或輪替。",
          "\(item.key.name)（\(item.kind)）の有効期限が切れました。",
          "\(item.key.name)(\(item.kind))가 만료되었습니다.")
      } else if item.daysRemaining == 0 {
        detail = tr(
          "\(item.key.name) (\(item.kind)) expires today.",
          "\(item.key.name)（\(item.kind)）今天到期。",
          "\(item.key.name)（\(item.kind)）今天到期。",
          "\(item.key.name)（\(item.kind)）は本日が有効期限です。",
          "\(item.key.name)(\(item.kind))가 오늘 만료됩니다.")
      } else {
        let days = item.daysRemaining
        detail = tr(
          days == 1
            ? "\(item.key.name) (\(item.kind)) expires in 1 day."
            : "\(item.key.name) (\(item.kind)) expires in \(days) days.",
          "\(item.key.name)（\(item.kind)）将在 \(days) 天内到期。",
          "\(item.key.name)（\(item.kind)）將於 \(days) 天內到期。",
          "\(item.key.name)（\(item.kind)）はあと \(days) 日で期限切れです。",
          "\(item.key.name)(\(item.kind))가 \(days)일 후 만료됩니다.")
      }
      content.body = detail
      content.sound = .default
      let request = UNNotificationRequest(identifier: "ska.expiry.\(token)", content: content, trigger: nil)
      center.add(request)
    }
  }
}
