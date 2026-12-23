// SPDX-License-Identifier: Apache-2.0
import Foundation

enum Help {
  static let topics = ["keys", "policy", "ssh", "gpg", "auth", "sign", "completion", "diagnostics"]
  static func render(_ topic: String? = nil, language: PromptLanguage = .current) -> String {
    let t = language.text
    var lines = [
      "SecureKeyAgent · macOS",
      t("Usage", "用法", "用法", "使い方", "사용법") + "  secure-key-agent <command> [args]",
    ]
    func group(_ name: String, _ summary: String, _ items: [String]) {
      guard topic == nil || topic == name else { return }
      lines += ["", "\(name)  ·  " + summary]
      lines += items.map { "  secure-key-agent " + $0 }
    }
    group(
      "keys", t("Generate and inspect keys", "生成和查看密钥", "產生和檢視金鑰", "鍵の生成と確認", "키 생성 및 조회"),
      [
        "keys catalog", "keys list", "keys public ID", "keys check ID",
        "keys ssh NAME ALGORITHM BITS", "keys serve NAME", "keys socket NAME",
        "keys gpg UID ALGORITHM BITS USAGE EXPIRY",
        "keys subkey PRIMARY_FINGERPRINT ALGORITHM BITS USAGE EXPIRY",
        "keys enclave NAME ALGORITHM", "keys sign NAME FILE SIGNATURE",
        "keys verify NAME FILE SIGNATURE",
      ])
    group(
      "policy", t("Manage access by key", "按密钥管理访问策略", "依金鑰管理存取政策", "鍵ごとのアクセス設定", "키별 접근 정책"),
      [
        "policy list", "policy default [session|always|deny]", "policy timeout [1|2|5|10|30]",
        "policy set ssh NAME session|always|deny",
        "policy set ssh NAME auto [temporary|persistent]",
        "policy set gpg FINGERPRINT session|always|deny|auto [temporary]",
        "policy set job NAME auto|deny", "policy set native signing always|deny",
        "policy set local identity always|deny",
        "policy set named|enclave NAME always|deny",
        "policy reset ssh|gpg|native|local|named|enclave KEY",
      ])
    if topic == nil || topic == "policy" {
      lines += [
        "  L0 auto     ⚠ "
          + t(
            "Unattended. Explicit opt-in only.", "无人值守，仅可单独开启。", "無人值守，僅能個別啟用。", "無人利用。個別に許可。",
            "무인 사용. 개별 설정 필요."),
        "  L1 session   "
          + t(
            "Terminal + key, 10 min by default", "终端会话和密钥，默认 10 分钟", "終端機工作階段與金鑰，預設 10 分鐘",
            "端末と鍵ごと、既定は10分", "터미널과 키별, 기본 10분"),
        "  L2 always    " + t("Ask every time", "每次验证", "每次驗證", "毎回認証", "항상 인증"),
        "  L3 deny      "
          + t(
            "Reject private operations without prompting", "拒绝私钥操作，不弹窗", "拒絕私鑰操作，不顯示提示",
            "秘密鍵の操作を拒否", "개인 키 작업 거부"),
        t(
          "Personal auto defaults to temporary. Only SSH supports persistent auto. Exports require fresh approval.",
          "个人密钥 auto 默认临时，仅 SSH 可选持久。导出始终单独验证。", "個人金鑰 auto 預設暫時，僅 SSH 可永久啟用。匯出須另行驗證。",
          "個人鍵の auto は既定で一時的です。永続化は SSH のみ。書き出しは毎回認証します。",
          "개인 키 auto는 기본적으로 임시입니다. SSH만 영구 설정할 수 있으며 내보낼 때마다 인증합니다."),
      ]
    }
    group(
      "ssh",
      t(
        "Import, sign and manage SSH identities", "导入、签名与管理 SSH 密钥", "匯入、簽署與管理 SSH 金鑰",
        "SSH 鍵の管理と署名", "SSH 키 관리 및 서명"),
      [
        "ssh import NAME PRIVATE_KEY_FILE", "ssh list", "ssh public NAME", "ssh serve [NAME ...]",
        "ssh timeout [1|2|5|10|30]", "ssh lock", "ssh export NAME --output NEW_FILE",
        "ssh remove NAME SHA256:FINGERPRINT",
        "ssh generate mldsa44-ed25519|ecdsa", "ssh serve-local",
        "ssh generate NAME --algorithm mldsa44-ed25519|ed25519|ecdsa --policy auto",
        "ssh serve-auto NAME", "ssh auto-socket NAME", "ssh auto-public NAME",
      ])
    group(
      "gpg",
      t(
        "GnuPG · separate approvals for signing and decryption", "GnuPG · 签名与解密独立授权",
        "GnuPG · 簽署與解密分別授權", "GnuPG · 署名と復号を個別に承認", "GnuPG · 서명과 복호화 별도 승인"),
      ["gpg init", "gpg serve", "gpg timeout [1|2|5|10|30]", "gpg lock", "gpg ARGS..."])
    if topic == "ssh" || topic == "gpg" {
      let cmd = topic!
      lines += [
        "  timeout  "
          + t(
            "Fixed minutes from approval, no extension", "首次批准后固定计时，不续期", "首次核准後固定計時，不延長",
            "初回承認から固定、延長なし", "최초 승인부터 고정, 연장 없음"),
        "  lock     "
          + t(
            "Revoke temporary grants. Persistent auto stays active.", "撤销临时授权，不停用持久 auto。",
            "撤銷暫時授權，持久 auto 仍有效。", "一時承認のみ取り消します。", "임시 승인만 취소합니다."),
        "  " + t("Example", "示例", "範例", "例", "예시") + "  secure-key-agent " + cmd + " timeout 10",
      ]
    }
    group(
      "auth",
      t(
        "Check or upgrade hardware protection", "查看或升级硬件保护", "查看或升級硬體保護", "ハードウェア保護の確認・更新",
        "하드웨어 보호 확인 및 업그레이드"),
      ["auth status", "auth upgrade ssh NAME", "auth upgrade gpg", "auth upgrade local-ssh"])
    group(
      "sign",
      t(
        "Secure Enclave · ML-DSA-87 file signatures", "安全隔区 · ML-DSA-87 文件签名",
        "安全隔離區 · ML-DSA-87 檔案簽署", "Secure Enclave · ML-DSA-87 ファイル署名",
        "Secure Enclave · ML-DSA-87 파일 서명"),
      ["keygen", "sign FILE SIGNATURE", "verify PUB FILE SIGNATURE"])
    group(
      "diagnostics",
      t(
        "Check the installation and hardware", "检查运行环境与硬件", "檢查執行環境與硬體", "環境とハードウェアの確認",
        "설치 및 하드웨어 확인"), ["vault-path", "security-status", "probe", "check"])
    group(
      "completion",
      t(
        "Print a shell completion script", "输出命令补全脚本", "輸出指令補全腳本", "シェル補完スクリプトを出力",
        "셸 자동 완성 스크립트 출력"), ["completion zsh|bash|fish", "help [TOPIC]"])
    if let topic {
      let header = t("Example", "示例", "範例", "例", "예시")
      let detail: String?
      switch topic {
      case "keys":
        detail = t(
          "Use 0 for a fixed size. Expiry accepts 0 or a number with d, w, m or y. See keys catalog for algorithms.",
          "固定位数填 0，有效期填 0 或数字加 d、w、m、y。算法见 keys catalog。",
          "固定位元填 0，有效期限填 0 或數字加 d、w、m、y。演算法見 keys catalog。",
          "固定長は 0。期限は 0 または数字に d、w、m、y を付けます。方式は keys catalog を参照。",
          "고정 길이는 0, 만료는 0 또는 숫자와 d, w, m, y를 사용하세요. 알고리즘은 keys catalog에서 확인하세요.")
        lines += [
          "", header, "  secure-key-agent keys ssh demo ed25519 0",
          "  secure-key-agent keys enclave files mldsa87",
          "  secure-key-agent keys gpg 'Demo <demo@example.invalid>' ed25519 0 cert,sign 1y",
        ]
      case "policy":
        detail = t(
          "Reducing protection requires macOS approval. L0 also needs typed confirmation. A per-key rule overrides the default.",
          "降低保护等级需要系统认证，L0 还需手动输入确认文字。单独策略优先于默认值。", "降低保護等級需要系統認證，L0 另需輸入確認文字。個別設定優先。",
          "保護を緩めるには認証が必要です。L0 は文字入力でも確認します。個別設定が優先されます。",
          "보호 수준을 낮추려면 시스템 인증이 필요합니다. L0는 확인 문구도 필요합니다. 키별 규칙이 우선합니다.")
        lines += [
          "", header, "  secure-key-agent policy set ssh demo always",
          "  secure-key-agent policy reset ssh demo",
        ]
      case "completion":
        detail = t(
          "Run the matching command in your shell. Initialize compinit first in zsh.",
          "在对应的 Shell 运行以下命令。Zsh 需先初始化 compinit。", "在對應的 Shell 執行指令。Zsh 請先初始化 compinit。",
          "使用中のシェルで実行します。zsh では先に compinit を初期化してください。",
          "셸에 맞는 명령을 실행하세요. zsh는 먼저 compinit을 초기화하세요.")
        lines += [
          "", "  zsh   source <(secure-key-agent completion zsh)",
          "  bash  source <(secure-key-agent completion bash)",
          "  fish  secure-key-agent completion fish | source",
        ]
      case "ssh":
        detail = t(
          "serve-auto uses a dedicated socket. Never pass it to an untrusted process.",
          "serve-auto 使用独立套接字。不要提供给不受信任的进程。", "serve-auto 使用獨立通訊端，請勿交給不受信任的程序。",
          "serve-auto は専用ソケットを使います。信頼できるプロセスにのみ渡してください。", "serve-auto 전용 소켓은 신뢰할 수 있는 프로세스에만 제공하세요."
        )
      case "gpg":
        detail = t(
          "Use the full fingerprint of each subkey. Persistent auto is unavailable.",
          "请使用各子密钥完整指纹。GPG 不提供持久 auto。", "請使用各子金鑰完整指紋。GPG 不提供持久 auto。",
          "副鍵の完全な指紋を指定してください。永続 auto は利用できません。", "각 하위 키의 전체 지문을 사용하세요. 영구 auto는 지원하지 않습니다.")
      default: detail = nil
      }
      if let detail { lines += ["", detail] }
    }
    return lines.joined(separator: "\n")
  }
  static func show(_ args: [String]) throws {
    let aliases = [
      "keygen": "sign", "verify": "sign", "security-status": "diagnostics",
      "vault-path": "diagnostics", "check": "diagnostics", "probe": "diagnostics",
    ]
    let first = args.first.map { aliases[$0] ?? $0 }
    if let first { try require(topics.contains(first), "Unknown help topic") }
    out(render(first))
  }
}
