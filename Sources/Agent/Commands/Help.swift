// SPDX-License-Identifier: Apache-2.0
import Foundation

#if canImport(KeyModel)
  import KeyModel
#endif

enum Help {
  static let topics = [
    "ls", "status", "pub", "policy", "lock", "meta", "ssh", "gpg", "enclave", "doctor", "completion",
  ]

  static func render(_ topic: String? = nil, language: PromptLanguage = .current) -> String {
    let t = language.text
    guard let topic else {
      return [
        "SecureKeyAgent \(ManagerBuild.version) · "
          + t(
            "macOS key manager (SSH, OpenPGP, Secure Enclave)",
            "macOS 密钥管理器（SSH、OpenPGP、安全隔区）",
            "macOS 金鑰管理器（SSH、OpenPGP、安全隔離區）",
            "macOS 鍵マネージャー（SSH / OpenPGP / Secure Enclave）",
            "macOS 키 관리자 (SSH, OpenPGP, Secure Enclave)"),
        "",
        t("USAGE", "用法", "用法", "使い方", "사용법"),
        "  skamgr <command> [args] [flags]",
        "",
        t("CORE COMMANDS", "常用命令", "常用指令", "基本コマンド", "기본 명령"),
        "  ls              " + t("List keys (table, --json, --plain)", "列出密钥（表格 / --json / --plain）", "列出金鑰（表格 / --json / --plain）", "鍵を一覧表示（表 / --json / --plain）", "키 목록 조회 (표 / --json / --plain)"),
        "  status          " + t("Show services, policies, and active sessions", "查看服务状态、默认策略与活跃会话", "檢視服務狀態、預設政策與活躍工作階段", "サービス状態と有効セッションを表示", "서비스 상태 및 활성 세션 표시"),
        "  pub <key>       " + t("Print a key's public key", "输出指定密钥的公钥", "輸出指定金鑰的公鑰", "公開鍵を出力", "공개 키 출력"),
        "  policy          " + t("View or update key access policies (L0–L3)", "查看或修改密钥访问策略（L0–L3）", "檢視或修改金鑰存取政策（L0–L3）", "アクセス方針（L0–L3）を確認・変更", "접근 정책(L0–L3) 조회 및 변경"),
        "  lock [scope]    " + t("Revoke temporary approvals (all | ssh | gpg)", "撤销活跃临时授权（all | ssh | gpg）", "撤銷活躍暫時授權（all | ssh | gpg）", "一時承認を取り消す（all | ssh | gpg）", "임시 승인 취소 (all | ssh | gpg)"),
        "  meta <key>      " + t("View or edit key notes and deployed hosts", "查看或编辑密钥备注与部署主机清单", "檢視或編輯金鑰備註與部署主機清單", "鍵のメモと配備先ホストを確認・編集", "키 메모 및 배포 호스트 조회·편집"),
        "",
        t("MANAGEMENT", "密钥与环境管理", "金鑰與環境管理", "管理コマンド", "관리 명령"),
        "  ssh             " + t("Import, create, export, or serve SSH keys", "导入、新建、导出或代理 SSH 密钥", "匯入、建立、匯出或代理 SSH 金鑰", "SSH 鍵の読み込み・作成・書き出し・起動", "SSH 키 가져오기·생성·내보내기·실행"),
        "  gpg             " + t("Import, create, or run managed GnuPG", "导入、新建或运行受管 GnuPG", "匯入、建立或執行受管 GnuPG", "管理下の GnuPG を操作", "관리형 GnuPG 실행 및 관리"),
        "  enclave         " + t("Create hardware keys or sign/verify files", "新建安全隔区密钥或签署/验签文件", "建立安全隔離區金鑰或簽署/驗簽檔案", "Secure Enclave 鍵の作成とファイル署名", "Secure Enclave 키 생성 및 파일 서명"),
        "  doctor          " + t("Check installation, hardware, and vault health", "检查安装、硬件保护与密钥库健康度", "檢查安裝、硬體保護與金鑰庫健康度", "環境・ハードウェア・保管庫を診断", "설치·하드웨어·보관함 상태 점검"),
        "  completion      " + t("Print shell completion script (zsh | bash | fish)", "输出终端补全脚本（zsh | bash | fish）", "輸出終端補全腳本（zsh | bash | fish）", "補完スクリプトを出力（zsh | bash | fish）", "셸 자동 완성 스크립트 출력 (zsh | bash | fish)"),
        "",
        t("EXAMPLES", "常用示例", "常用範例", "例", "예시"),
        "  skamgr ls",
        "  skamgr policy id_ecdsa l2",
        "  skamgr lock",
        "",
        t(
          "Run 'skamgr <command> --help' for subcommand usage and flags.",
          "运行 'skamgr <命令> --help' 查看详细参数与示例。",
          "執行 'skamgr <指令> --help' 查看詳細參數與範例。",
          "詳細は 'skamgr <command> --help' を実行してください。",
          "자세한 사용법은 'skamgr <command> --help'를 실행하세요."),
      ].joined(separator: "\n")
    }

    switch topic {
    case "ls":
      return [
        "skamgr ls — " + t("List all managed keys", "列出所有受管密钥", "列出所有受管金鑰", "管理中の鍵を一覧表示", "관리 중인 모든 키 목록"),
        "",
        t("USAGE", "用法", "用法", "使い方", "사용법"),
        "  skamgr ls [--ssh | --gpg | --enclave] [--json | --plain] [--no-color]",
        "",
        t("EXAMPLES", "示例", "範例", "例", "예시"),
        "  skamgr ls",
        "  skamgr ls --ssh",
        "  skamgr ls --json",
      ].joined(separator: "\n")
    case "status":
      return [
        "skamgr status — " + t("Show service status and active approvals", "查看服务状态与活跃授权", "檢視服務狀態與活躍授權", "サービス状態と有効な承認を表示", "서비스 상태 및 활성 승인 표시"),
        "",
        t("USAGE", "用法", "用法", "使い方", "사용법"),
        "  skamgr status [--json]",
      ].joined(separator: "\n")
    case "pub":
      return [
        "skamgr pub — " + t("Print a key's public key", "输出密钥公钥", "輸出金鑰公鑰", "公開鍵を出力", "공개 키 출력"),
        "",
        t("USAGE", "用法", "用法", "使い方", "사용법"),
        "  skamgr pub <key> [--raw]",
        "",
        t(
          "<key> accepts a key name, full ID (ssh:name), or unique fingerprint suffix.",
          "<key> 支持密钥名称、完整 ID（如 ssh:name）或唯一指纹后缀。",
          "<key> 支援金鑰名稱、完整 ID 或唯一指紋後綴。",
          "<key> には鍵名、完全 ID、または一意な指紋末尾を指定できます。",
          "<key>에는 키 이름, 전체 ID 또는 고유한 지문 끝부분을 사용할 수 있습니다."),
        "",
        t("EXAMPLES", "示例", "範例", "例", "예시"),
        "  skamgr pub id_ecdsa",
        "  skamgr pub hw_ssh | pbcopy",
      ].joined(separator: "\n")
    case "policy":
      return [
        "skamgr policy — " + t("View or update key access policies", "查看或修改密钥访问策略", "檢視或修改金鑰存取政策", "鍵のアクセス方針を確認・変更", "키 접근 정책 조회 및 변경"),
        "",
        t("USAGE", "用法", "用法", "使い方", "사용법"),
        "  skamgr policy [ls] [--plain]",
        "  skamgr policy <key> <l0|l1|l2|l3> [--persistent]",
        "  skamgr policy <key> --reset",
        "  skamgr policy default [l1|l2|l3]",
        "  skamgr policy timeout [1|2|5|10|30] [--ssh | --gpg]",
        "",
        t("LEVELS", "安全等级", "安全等級", "レベル", "보안 수준"),
        "  l0 (auto)     ⚠ " + t("Unattended. Defaults to temporary; pass --persistent for cross-restart.", "无人值守。默认临时，加 --persistent 跨重启生效。", "無人值守。預設暫時，加 --persistent 跨重啟生效。", "無人利用。既定は一時的、--persistent で永続化。", "무인 사용. 기본은 임시, --persistent로 영구 적용."),
        "  l1 (session)    " + t("Terminal session + key (default 10 min).", "终端会话 + 密钥（默认 10 分钟）。", "終端工作階段 + 金鑰（預設 10 分鐘）。", "端末セッション + 鍵（既定 10 分）。", "터미널 세션 + 키 (기본 10분)."),
        "  l2 (always)     " + t("Ask for approval every time.", "每次使用都请求验证。", "每次使用都請求驗證。", "使用ごとに承認を要求。", "사용할 때마다 승인 요청."),
        "  l3 (deny)       " + t("Block all private operations.", "禁止全部私钥操作。", "禁止全部私鑰操作。", "すべての秘密鍵操作を拒否。", "모든 개인 키 작업 차단."),
        "",
        t("EXAMPLES", "示例", "範例", "例", "예시"),
        "  skamgr policy id_ecdsa l2",
        "  skamgr policy id_ecdsa l0 --persistent",
        "  skamgr policy id_ecdsa --reset",
        "  skamgr policy timeout 30 --ssh",
      ].joined(separator: "\n")
    case "lock":
      return [
        "skamgr lock — " + t("Revoke active temporary approvals", "撤销活跃临时授权", "撤銷活躍暫時授權", "一時承認を取り消す", "임시 승인 취소"),
        "",
        t("USAGE", "用法", "用法", "使い方", "사용법"),
        "  skamgr lock [all | ssh | gpg]",
        "",
        t(
          "Ends L1 sessions and temporary L0 grants. Persistent L0 stays active.",
          "立即结束所有 L1 会话与临时 L0 授权，不影响永久 L0。",
          "立即結束所有 L1 工作階段與暫時 L0 授權，不影響永久 L0。",
          "L1 セッションと一時 L0 を終了します。永続 L0 には影響しません。",
          "모든 L1 세션과 임시 L0를 종료합니다. 영구 L0는 유지됩니다."),
      ].joined(separator: "\n")
    case "meta":
      return [
        "skamgr meta — " + t("View or edit key notes and deployed hosts", "查看或编辑密钥备注与部署主机", "檢視或編輯金鑰備註與部署主機", "鍵のメモと配備先ホストを管理", "키 메모 및 배포 호스트 관리"),
        "",
        t("USAGE", "用法", "用法", "使い方", "사용법"),
        "  skamgr meta <key>",
        "  skamgr meta <key> [--note <text>] [--add-host <host>] [--rm-host <host>] [--clear]",
      ].joined(separator: "\n")
    case "ssh":
      return [
        "skamgr ssh — " + t("Import, create, sign, or manage SSH keys & certificates", "导入、新建、签文件或管理 SSH 密钥与证书", "匯入、建立、簽檔或管理 SSH 金鑰與憑證", "SSH 鍵・証明書・ファイル署名の管理", "SSH 키·인증서·파일 서명 관리"),
        "",
        t("USAGE", "用法", "用法", "使い方", "사용법"),
        "  skamgr ssh import <name> <file> [--passphrase-stdin]",
        "  skamgr ssh new <name> <algorithm> [bits]",
        "  skamgr ssh export <name> --output <new-file>",
        "  skamgr ssh rm <name> <SHA256:fingerprint>",
        "  skamgr ssh cert <key> [set <cert-path> | rm | show]",
        "  skamgr ssh sign <key> <file> [-o <sig>] [-n <namespace>]",
        "  skamgr ssh verify <key> <file> <sig> [-n <namespace>]",
        "  skamgr ssh fido-import [--prefix <name>]",
        "  skamgr ssh migrate [name | --all]",
        "  skamgr ssh serve",
      ].joined(separator: "\n")
    case "gpg":
      return [
        "skamgr gpg — " + t("Managed OpenPGP keyring, contacts, and file crypto", "受管 OpenPGP 密钥环、联系人公钥与文件加解密", "受管 OpenPGP 金鑰庫、聯絡人公鑰與檔案加解密", "管理下の OpenPGP 鍵束・連絡先・ファイル暗号化", "관리형 OpenPGP 키링·연락처·파일 암호화"),
        "",
        t("USAGE", "用法", "用法", "使い方", "사용법"),
        "  skamgr gpg init",
        "  skamgr gpg import <file> [--passphrase-stdin]",
        "  skamgr gpg import-contact <public-file>",
        "  skamgr gpg remove-contact <fingerprint>",
        "  skamgr gpg new <uid> <algorithm> <bits> <usage> <expiry>",
        "  skamgr gpg subkey <primary-fpr> <algorithm> <bits> <usage> <expiry>",
        "  skamgr gpg sign-file <key> <file> [-o <sig>] [--binary]",
        "  skamgr gpg verify-file <file> <sig>",
        "  skamgr gpg encrypt-file -r <key> <file> [-o <out>] [--binary]",
        "  skamgr gpg decrypt-file <file> <output>",
        "  skamgr gpg serve",
        "  skamgr gpg <gpg-args...>",
      ].joined(separator: "\n")
    case "enclave":
      return [
        "skamgr enclave — " + t("Apple Secure Enclave hardware keys and file signing", "Apple 安全隔区硬件密钥与文件签名", "Apple 安全隔離區硬體金鑰與檔案簽署", "Secure Enclave ハードウェア鍵とファイル署名", "Secure Enclave 하드웨어 키 및 파일 서명"),
        "",
        t("USAGE", "用法", "用法", "使い方", "사용법"),
        "  skamgr enclave new <name> <algorithm>",
        "  skamgr enclave check <key>",
        "  skamgr enclave sign <key> <file> <signature>",
        "  skamgr enclave verify <key> <file> <signature>",
      ].joined(separator: "\n")
    case "doctor":
      return [
        "skamgr doctor — " + t("Diagnose installation, hardware protection, and vault", "检查安装完整性、硬件保护与密钥库", "檢查安裝完整性、硬體保護與金鑰庫", "インストール・ハードウェア・保管庫を診断", "설치·하드웨어·보관함 진단"),
        "",
        t("USAGE", "用法", "用法", "使い方", "사용법"),
        "  skamgr doctor [--json | --probe | --check | --vault-path | --security-only]",
      ].joined(separator: "\n")
    case "completion":
      return [
        "skamgr completion — " + t("Print shell completion script", "输出终端自动补全脚本", "輸出終端自動補全腳本", "シェル補完スクリプトを出力", "셸 자동 완성 스크립트 출력"),
        "",
        t("USAGE", "用法", "用法", "使い方", "사용법"),
        "  skamgr completion <zsh | bash | fish>",
        "",
        t("EXAMPLES", "示例", "範例", "例", "예시"),
        "  zsh:  source <(skamgr completion zsh)",
        "  bash: source <(skamgr completion bash)",
        "  fish: skamgr completion fish | source",
      ].joined(separator: "\n")
    default:
      return render(nil, language: language)
    }
  }

  static func show(_ args: [String]) throws {
    guard let first = args.first else {
      out(render())
      return
    }
    guard topics.contains(first) else {
      throw UsageError("Unknown help topic '\(first)'", hint: "Available topics: " + topics.joined(separator: ", "))
    }
    out(render(first))
  }
}
