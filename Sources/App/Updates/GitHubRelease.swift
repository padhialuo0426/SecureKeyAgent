// SPDX-License-Identifier: Apache-2.0
import Foundation

struct AppVersion: Comparable, CustomStringConvertible, Sendable {
  private let components: [Int]
  init?(_ text: String) {
    let fields = text.split(separator: ".", omittingEmptySubsequences: false)
    guard fields.count == 3 else { return nil }
    var parts = [Int]()
    for field in fields {
      guard let value = Int(field), value >= 0, String(value) == field else { return nil }
      parts.append(value)
    }
    components = parts
  }
  static func < (lhs: Self, rhs: Self) -> Bool {
    lhs.components.lexicographicallyPrecedes(rhs.components)
  }
  var description: String { components.map(String.init).joined(separator: ".") }
}

enum UpdateError: LocalizedError {
  case release, signature, download, bundle, location, launch, busy, space
  case rollback(String)
  var errorDescription: String? {
    switch self {
    case .release:
      tr(
        "No compatible stable release was found.", "未找到兼容的正式版。", "找不到相容的正式版。", "対応する正式版がありません。",
        "호환되는 정식 버전이 없습니다.")
    case .signature:
      tr(
        "Update signature missing or invalid. Installation blocked.", "更新签名缺失或无效，已阻止安装。",
        "更新簽章遺失或無效，已阻止安裝。", "更新署名を検証できません。", "업데이트 서명을 확인할 수 없습니다.")
    case .download:
      tr(
        "Download failed or file integrity check failed.", "下载失败或文件完整性校验失败。", "下載或檔案完整性檢查失敗。",
        "ダウンロードまたは検証に失敗しました。", "다운로드 또는 무결성 검사에 실패했습니다.")
    case .bundle:
      tr(
        "Check the app signature, version and macOS requirements.", "应用签名、版本或系统兼容性检查未通过。",
        "應用程式簽章、版本或相容性檢查失敗。", "アプリの署名、バージョン、互換性を確認してください。", "앱 서명, 버전 및 호환성을 확인하세요.")
    case .space:
      tr(
        "Free up disk space and try again.", "可用磁盘空间不足，请清理后重试。", "磁碟空間不足。", "ディスク容量が不足しています。",
        "저장 공간이 부족합니다.")
    case .rollback(let path):
      tr(
        "Rollback failed. Quit and restore the previous app from Finder at ",
        "回退失败。请退出应用，在访达中从以下位置恢复旧版应用 ", "回復失敗，請結束並從此處還原 ", "復元できません。終了して次から復元してください ",
        "복원 실패. 종료 후 다음 위치에서 복원하세요 ") + path
    case .location:
      tr(
        "Install SecureKeyAgent in a writable Applications folder first.", "请先将应用移至可写的“应用程序”目录。",
        "請先將應用程式移至可寫入的「應用程式」資料夾。", "書き込み可能なアプリケーションフォルダに移動してください。", "쓰기 가능한 응용 프로그램 폴더에 설치하세요.")
    case .launch:
      tr(
        "The new app failed to launch. The previous version was restored.", "新版启动失败，已恢复原版本。",
        "新版啟動失敗，已還原原版本。", "起動に失敗し、以前の版に戻しました。", "시작에 실패하여 이전 버전을 복원했습니다.")
    case .busy:
      tr(
        "Finish current key operations and close any sheets before updating.", "请先结束密钥操作并关闭弹窗。",
        "請先結束金鑰操作並關閉對話框。", "操作を完了してダイアログを閉じてください。", "작업을 완료하고 대화상자를 닫으세요.")
    }
  }
}

struct GitHubRelease: Decodable, Sendable {
  static let project = "padhialuo0426/SecureKeyAgent"
  static let endpoint = URL(string: "https://api.github.com/repos/\(project)/releases/latest")!
  static let website = URL(string: "https://github.com/\(project)")!
  static let maxSize = 512 * 1024 * 1024
  struct Asset: Decodable, Sendable {
    let name: String
    let size: Int
    let digest: String?
    let state: String
    let browser_download_url: String
  }
  let tag_name: String
  let draft: Bool
  let prerelease: Bool
  let body: String?
  let assets: [Asset]

  func newer(than installed: AppVersion) throws -> UpdatePackage? {
    guard !draft, !prerelease, tag_name.first == "v",
      let version = AppVersion(String(tag_name.dropFirst()))
    else { throw UpdateError.release }
    guard version > installed else { return nil }
    let filename = "SecureKeyAgent-\(version)-macOS-arm64.dmg"
    let candidates = assets.filter { $0.name == filename }
    let url = Self.website.appendingPathComponent("releases/download/\(tag_name)/\(filename)")
    guard candidates.count == 1, let asset = candidates.first, asset.state == "uploaded",
      (1...Self.maxSize).contains(asset.size), asset.browser_download_url == url.absoluteString,
      let digest = asset.digest, digest.wholeMatch(of: /sha256:[0-9a-f]{64}/) != nil
    else { throw UpdateError.release }
    let markers = (body ?? "").split(whereSeparator: \.isNewline).filter {
      $0.hasPrefix("<!-- SecureKeyAgent-Update-v1:")
    }
    guard markers.count == 1, let marker = markers.first, marker.hasSuffix(" -->"),
      marker.utf8.count < 4096,
      let signature = Data(
        base64Encoded: String(marker.dropFirst("<!-- SecureKeyAgent-Update-v1:".count).dropLast(4))),
      signature.starts(with: Data("-----BEGIN SSH SIGNATURE-----".utf8))
    else { throw UpdateError.signature }
    return UpdatePackage(
      version: version, url: url, size: asset.size, digest: String(digest.dropFirst(7)),
      signature: signature)
  }
}

struct UpdatePackage: Sendable {
  let version: AppVersion
  let url: URL
  let size: Int
  let digest: String
  let signature: Data
  var releasePage: URL { GitHubRelease.website.appendingPathComponent("releases/tag/v\(version)") }
  var manifest: Data {
    Data(
      "\(GitHubRelease.project)\nv\(version)\n\(url.lastPathComponent)\n\(size)\n\(digest)\n".utf8)
  }
}
