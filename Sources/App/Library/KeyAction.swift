// SPDX-License-Identifier: Apache-2.0
import KeyModel
import SwiftUI

struct KeyAction: Identifiable {
  enum Kind { case delete, temporary, persistent }
  let id = UUID()
  let key: KeyInfo
  var kind: Kind
  let children: [String]
  init(_ kind: Kind, key: KeyInfo, keys: [KeyInfo]) {
    self.key = key
    self.kind = kind
    children =
      key.provider == .gpg && key.parent == nil
      ? keys.filter { $0.parent == key.fingerprint }.map(\.fingerprint).sorted() : []
  }
  var blocked: String? {
    if kind == .delete {
      if key.provider == .ssh && key.temporaryAvailable == true {
        return tr(
          "Stop SSH in Background Services before deleting an active identity.",
          "请先在“后台服务”停用 SSH，再删除正在提供的密钥。", "請先在背景服務停用 SSH。", "SSH サービスを先に停止してください。",
          "먼저 SSH 서비스를 중지하세요.")
      }
      return nil
    }
    if key.hasPrivateMaterial == false {
      return tr(
        "Only public material is available.", "本机只有对应公钥。", "此處只有公開金鑰。", "公開鍵のみです。", "공개 키만 있습니다.")
    }
    if key.level == "deny" && key.protection != "job" {
      return tr(
        "Re-enable this key first.", "请先解除这把密钥的禁用状态。", "請先解除金鑰禁用。", "先にこの鍵を有効にしてください。",
        "먼저 키를 활성화하세요.")
    }
    if key.level == "auto" && key.temporaryGrant != true {
      return tr(
        "Persistent access is already enabled. Select a different level before switching.",
        "永久授权已生效。请先切换到其他等级再重新设置。", "永久授權已生效，請先切換等級。", "永続許可を先に解除してください。", "영구 허용을 먼저 해제하세요.")
    }
    if kind == .temporary && key.provider != .enclave && key.temporaryAvailable != true {
      if key.protection == "job" {
        return tr(
          "Automation jobs require persistent access.", "自动化任务只支持永久授权。", "自動化工作僅支援永久授權。",
          "ジョブは永続許可のみです。", "작업은 영구 허용만 지원합니다.")
      }
      return key.provider == .ssh
        ? tr(
          "In Background Services, select this SSH identity and enable SSH first.",
          "请先在“后台服务”中选择此 SSH 身份并启用服务。", "請在背景服務選取此 SSH 身分並啟用服務。",
          "バックグラウンドサービスでこの SSH 鍵を有効にしてください。", "백그라운드 서비스에서 이 SSH 키를 먼저 활성화하세요.")
        : tr(
          "Enable GPG in Background Services first.", "请先在“后台服务”中启用 GPG。", "請先啟用 GPG 背景服務。",
          "先に GPG を有効にしてください。", "먼저 GPG 서비스를 활성화하세요.")
    }
    return nil
  }
  var challenge: String {
    switch kind {
    case .delete: String(key.fingerprint.suffix(8))
    case .persistent: "AUTO PERSISTENT"
    case .temporary: "AUTO TEMPORARY"
    }
  }
  func arguments(_ text: String) -> [String]? {
    guard blocked == nil, text == challenge else { return nil }
    if kind == .delete { return ["_delete", key.id, key.fingerprint] + children }
    guard let group = key.policyGroup, let name = key.policyName else { return nil }
    return [
      "_grant", group, name, key.fingerprint, kind == .persistent ? "persistent" : "temporary",
      text,
    ]
  }
  enum Severity { case caution, danger }

  var severity: Severity {
    switch kind {
    case .delete: .danger
    case .temporary: .caution
    case .persistent: key.provider == .enclave ? .caution : .danger
    }
  }
  var title: String {
    if kind == .delete { return tr("Delete key", "删除密钥", "刪除金鑰", "鍵を削除", "키 삭제") }
    return tr("Allow unattended use", "开启无人值守", "開啟無人值守", "無人利用を許可", "무인 사용 허용")
  }
  var confirmTitle: String {
    switch kind {
    case .delete: title
    case .temporary: tr("Allow Temporarily", "临时开启无人值守", "暫時開啟無人值守", "一時的に許可", "임시 허용")
    case .persistent: tr("Allow Persistently", "永久开启无人值守", "永久開啟無人值守", "永続的に許可", "영구 허용")
    }
  }
  var warningHeadline: String {
    switch kind {
    case .delete:
      return tr(
        "This permanently removes the local key", "此操作将永久移除本机密钥", "此操作將永久移除本機金鑰",
        "ローカルの鍵を完全に削除します", "로컬 키를 영구적으로 삭제합니다")
    case .temporary:
      if key.provider == .enclave {
        return tr(
          "Approval will be reused in this app session", "当前应用会话内将免重复确认使用此密钥",
          "目前應用程式工作階段將免重複確認使用此金鑰", "このアプリセッション中は承認が再利用されます",
          "현재 앱 세션에서 승인이 재사용됩니다")
      }
      return tr(
        "Local processes can use this key without approval", "本机进程可无需批准直接使用这把密钥",
        "本機程序可無需核准直接使用此金鑰", "ローカルプロセスが承認なしでこの鍵を使用できます",
        "로컬 프로세스가 승인 없이 이 키를 사용할 수 있습니다")
    case .persistent:
      if key.provider == .enclave {
        return tr(
          "L0 policy will be remembered for this app", "本应用将记住这把密钥的 L0 策略",
          "本應用程式將記住此金鑰的 L0 政策", "このアプリの L0 設定が記憶されます", "이 앱에 대해 L0 정책이 기억됩니다")
      }
      return tr(
        "Unattended access stays active after restarts", "重启后仍将免审批使用这把密钥",
        "重新啟動後仍將免核准使用此金鑰", "再起動後も承認なしでこの鍵を使用できます",
        "재시작 후에도 승인 없이 이 키를 사용할 수 있습니다")
    }
  }
  var warning: String {
    switch kind {
    case .delete:
      let base = tr(
        "Back it up first. Remote copies are not revoked.",
        "删除前请先备份。远端副本不会被吊销。",
        "刪除前請先備份。遠端副本不會撤銷。",
        "先にバックアップしてください。外部の鍵は失効しません。",
        "먼저 백업하세요. 원격 키는 폐기되지 않습니다.")
      if key.provider == .gpg && key.parent != nil {
        return base + "\n"
          + tr(
            "Only this subkey will be removed. The primary key stays in the library.",
            "只删除此子密钥，保留主密钥。", "僅刪除此子金鑰，保留主金鑰。", "この副鍵だけが削除されます。", "이 하위 키만 삭제합니다.")
      }
      guard !children.isEmpty else { return base }
      return base + "\n"
        + tr("Also deletes these subkeys", "将同时删除以下子密钥", "將同時刪除以下子金鑰", "次の副鍵も削除", "다음 하위 키도 삭제")
        + " (\(children.count))"
    case .temporary, .persistent:
      if key.provider == .enclave {
        return kind == .persistent
          ? tr(
            "macOS still requires authentication after relaunch and may ask again. Hardware protection is unchanged.",
            "重新打开后首次使用仍需认证，macOS 也可能再次验证。硬件保护保持不变。",
            "重新開啟後首次使用仍須認證，系統可能再次驗證。硬體保護保持不變。",
            "アプリ再起動後の初回使用には再認証が必要で、macOS が再度求める場合があります。ハードウェア保護は変わりません。",
            "앱 재시작 후 처음 사용할 때 다시 인증해야 하며 macOS가 재인증을 요청할 수 있습니다. 하드웨어 보호는 유지됩니다.")
          : tr(
            "This key’s approval is reused until you quit the app or end hardware approvals. macOS can request authentication again. Hardware protection is unchanged.",
            "在退出应用或结束硬件授权前将复用这把密钥的授权。macOS 仍可要求重新认证，硬件保护保持不变。",
            "在結束應用程式或撤銷硬體授權前會重用授權。macOS 仍可要求重新認證，硬體保護不變。",
            "アプリ終了または承認終了まで再利用されます。macOS が再認証を求める場合があります。ハードウェア保護は変わりません。",
            "앱을 종료하거나 하드웨어 승인을 끝낼 때까지 재사용됩니다. macOS가 재인증을 요청할 수 있으며 하드웨어 보호는 유지됩니다.")
      }
      let scope = tr(
        "Any local process with socket access can use this key across terminals without prompts.",
        "能访问代理套接字的任意本机进程都可跨终端静默使用这把密钥，无需逐次批准。",
        "能存取代理通訊端的任意本機程序皆可跨終端靜默使用此金鑰，無需逐次核准。",
        "ソケットに接続できるローカルプロセスは端末を問わず承認なしでこの鍵を使用できます。",
        "소켓에 접근할 수 있는 로컬 프로세스가 터미널에 관계없이 승인 없이 이 키를 사용할 수 있습니다.")
      return scope + "\n"
        + (kind == .temporary
          ? tr(
            "Ends on lock, policy change or service restart. The L1 timer does not apply.",
            "锁定、策略变化或重启服务后结束，不受 L1 时限约束。", "鎖定、變更政策或重新啟動服務後結束，不受 L1 時限限制。",
            "ロック、ポリシー変更、再起動で終了。L1 の制限時間は適用されません。", "잠금, 정책 변경 또는 재시작 시 종료됩니다. L1 시간 제한은 적용되지 않습니다.")
          : tr(
            "Lock does not revoke it. Change this key’s policy to stop unattended signing.",
            "锁定不会撤销此授权。只有修改这把密钥的策略才能停止无人值守签名。", "鎖定不會撤銷此授權。請變更此金鑰的政策以停止無人值守簽章。",
            "ロックでは解除されません。停止するにはこの鍵のポリシーを変更してください。", "잠금으로 해제되지 않습니다. 중지하려면 이 키의 정책을 변경하세요."))
    }
  }
}
