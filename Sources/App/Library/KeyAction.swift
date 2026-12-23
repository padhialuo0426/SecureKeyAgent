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
  var title: String {
    if kind == .delete { return tr("Delete key", "删除密钥", "刪除金鑰", "鍵を削除", "키 삭제") }
    return tr("Allow unattended use", "开启无人值守", "開啟無人值守", "無人利用を許可", "무인 사용 허용")
  }
  var warning: String {
    switch kind {
    case .delete:
      let base = tr(
        "This permanently removes the local key. Back it up first. Remote copies are not revoked.",
        "将永久移除本机密钥，请先备份。远端副本不会被吊销。",
        "將永久移除本機金鑰，請先備份。遠端副本不會撤銷。",
        "ローカルの鍵を完全に削除します。先にバックアップしてください。外部の鍵は失効しません。",
        "로컬 키를 영구 삭제합니다. 먼저 백업하세요. 원격 키는 폐기되지 않습니다.")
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
            "Remember L0 for this app. macOS requires authentication after relaunch and may require it again. Hardware protection is unchanged.",
            "永久记住本应用的 L0 策略。重新打开后首次使用仍需认证，macOS 也可能再次验证。硬件保护保持不变。",
            "永久記住 L0。重新開啟後首次使用仍須認證，系統可能再次驗證。", "設定のみ永続化します。アプリ再起動後は再認証が必要です。",
            "설정만 유지합니다. 앱 재시작 후 다시 인증해야 합니다.")
          : tr(
            "Reuse this key’s approval in the current app session. macOS can request authentication again.",
            "仅在当前应用会话复用这把密钥的授权。macOS 仍可要求重新认证。", "僅本次開啟期間重用授權，系統仍可要求認證。",
            "このアプリでのみ承認を再利用します。再認証を求められる場合があります。", "현재 앱 세션에서만 승인을 재사용합니다. 재인증이 필요할 수 있습니다.")
      }
      let scope = tr(
        "Local processes with socket access can use this key without approval across terminals.",
        "能访问代理套接字的本机进程可跨终端使用这把密钥，无需逐次批准。",
        "能存取代理通訊端的本機程序可跨終端使用此金鑰，無需逐次核准。",
        "ソケットに接続できるローカルプロセスは端末を問わず承認なしでこの鍵を使用できます。",
        "소켓에 접근할 수 있는 로컬 프로세스가 터미널에 관계없이 승인 없이 이 키를 사용할 수 있습니다.")
      return scope + "\n"
        + (kind == .temporary
          ? tr(
            "Ends on lock, policy change or service restart. The L1 timer does not apply.",
            "锁定、策略变化或重启服务后结束，不受 L1 时限约束。", "鎖定、變更政策或重新啟動服務後結束，不受 L1 時限限制。",
            "ロック、ポリシー変更、再起動で終了。L1 の制限時間は適用されません。", "잠금, 정책 변경 또는 재시작 시 종료됩니다. L1 시간 제한은 적용되지 않습니다.")
          : tr(
            "Persists across restarts. Lock does not revoke it. Change this key’s policy to stop unattended signing.",
            "重启后仍然生效，锁定不会撤销。需要修改这把密钥的策略才能停止无人值守签名。", "重新啟動後仍生效，鎖定不會撤銷。請變更此金鑰的政策。",
            "再起動後も有効です。ロックでは解除されません。ポリシーを変更してください。", "재시작해도 유지됩니다. 잠금으로 해제되지 않으므로 정책을 변경하세요."))
    }
  }
}
