// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel

enum SettingsTab: String, CaseIterable, Identifiable, Hashable, Sendable {
  case general
  case services
  case shell
  case security
  case updates

  var id: String { rawValue }

  var title: String {
    switch self {
    case .general:
      tr("General", "通用", "一般", "一般", "일반")
    case .services:
      tr("Services", "后台服务", "背景服務", "サービス", "백그라운드 서비스")
    case .shell:
      tr("Shell", "终端集成", "終端整合", "シェル", "터미널 통합")
    case .security:
      tr("Security", "安全与策略", "安全與政策", "セキュリティ", "보안 및 정책")
    case .updates:
      tr("Updates", "更新", "更新", "アップデート", "업데이트")
    }
  }

  var icon: String {
    switch self {
    case .general: "gearshape"
    case .services: "gearshape.2"
    case .shell: "terminal"
    case .security: "lock.shield"
    case .updates: "arrow.down.circle"
    }
  }
}

@MainActor @Observable
final class SettingsNavigation {
  var selectedTab: SettingsTab = .general

  func open(_ tab: SettingsTab) {
    selectedTab = tab
  }
}

enum AppLanguageOption: String, CaseIterable, Identifiable, Sendable {
  case system = "system"
  case en = "en"
  case zhHans = "zh-Hans"
  case zhHant = "zh-Hant"
  case ja = "ja"
  case ko = "ko"

  var id: String { rawValue }

  var title: String {
    switch self {
    case .system:
      tr("Follow System", "跟随系统", "跟隨系統", "システムに従う", "시스템 설정 따르기")
    case .en: "English"
    case .zhHans: "简体中文"
    case .zhHant: "繁體中文"
    case .ja: "日本語"
    case .ko: "한국어"
    }
  }
}
