# 参与 SecureKeyAgent 开发

[English](CONTRIBUTING.md) · **简体中文** · [中文首页](README.zh-CN.md)

## 在隔离环境中运行

构建机需要 Apple 芯片、Xcode 27、Swift 6.4、Python 3，以及位于 `/opt/homebrew` 的 Homebrew GnuPG。Swift 包以 macOS 26 为部署目标。应用实际最低系统版本取决于所有内置组件中要求最高的一项。此次 1.3.0 映像需要 macOS 27。

执行 `make preview`，打开 `.build/SecureKeyAgent Preview.app`，用临时身份测试。开发预览版使用独立的钥匙串服务和 `~/Library/Application Support/SecureKeyAgent Preview`。多个预览副本共用该目录。首次使用后请保持位置不变。预览版不能注册正式登录服务。

[Argon2 参考实现](Sources/ThirdParty/Argon2/)静态编入辅助程序，无需在用户机器另装运行库。归档测试使用固定的 2 GiB Argon2id 参数，请预留足够内存。

## 查找源码

| 位置 | 职责 |
| --- | --- |
| [App](Sources/App/) | SwiftUI 窗口、[密钥库与备份](Sources/App/Library/)、[后台服务控制](Sources/App/Services/) |
| [Agent](Sources/Agent/) | 内置辅助程序、SSH 与 GPG 服务、用户认证、密钥操作和同机备份 |
| [Shared](Sources/Shared/) | 密钥清单、算法、语言和不同构建的密钥库路径 |
| [Resources](Resources/) | Icon Composer 图层和应用内登录服务定义 |
| [Tests](Tests/) | 界面模型与代理单元测试、隔离集成测试 |
| [Scripts](Scripts/) | 应用组装、发布打包、磁盘映像校验 |

图形界面将请求交给应用包内的辅助程序。密钥操作和策略检查集中在辅助程序中。避免在 SwiftUI 视图布局代码中处理系统认证和文件读写。禁止在分发目标中启用模拟授权。

## 选择验证方式

| 构建目标 | 结果 |
| --- | --- |
| `make unit` | 运行界面模型和代理测试。 |
| `make integration` | 使用临时身份、模拟授权、系统 OpenSSH 和构建机 GnuPG 验证工作流程。 |
| `make test-app` | 构建应用，在隔离环境中验证随包 GnuPG。 |
| `make keychain` | 在本机钥匙串中写入、验证并移除临时条目。 |
| `make test-auth` | 用临时身份验证真实授权、复用、撤销和取消。 |
| `make dmg` | 生成并验证磁盘映像，将映像和 SHA-256 校验值放入 `.build/dist/`。 |
| `make test-update` | 在 `make dmg` 之后，使用临时签名密钥和隔离目录验证更新签名、替换和启动失败回退。 |

更改服务或备份逻辑时，请在专用测试账户中检查首次启动、拒绝授权、重启和空库恢复。核对指纹并实测签名验签、加密解密。验证通过前保留原身份。

## 隔离更新演练

使用两个独立的测试构建。将同一把临时更新公钥打入两个映像，签署最终测试版 1.3.0 的更新清单。将 1.2.0 和 1.3.0 的 DMG 及 1.3.0 的 `.dmg.update.md` 放入同一目录。运行 `SKA_OTA_PAIR="/path/to/pair" swift test --filter isolatedOTAPair`。测试从旧版映像读取信任公钥，模拟 GitHub 返回值，验证新映像、失败回退和实际文件交换。它只运行新版辅助程序的自检，不启动 GUI 或注册正式登录服务。严禁将临时公钥版本作为正式更新发布。

## 准备发布

在 [package-app.sh](Scripts/Build/package-app.sh) 更新版本号和构建号，磁盘映像文件名会读取已签名应用的版本。首次打包在 `.build/dmg-tools` 安装指定版本的工具。打包脚本对照 Homebrew 清单校验上游源码和补丁，将其放入 **Sources**，并在推出映像后测试复制出来的应用。

对外分发时，通过 `SIGN_IDENTITY` 指定 Developer ID Application 证书。完成 [Apple 公证](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow)，装订、验证票据后重新计算最终校验值。构建不会自动上传应用或发布版本。

### 签署应用内更新

发布签名工具 [EnclaveSigner.swift](Scripts/Release/EnclaveSigner.swift) 使用独立的安全隔区 P-256 密钥和 OpenSSH 签名格式。只在首次建立独立发布渠道时运行 `swift -swift-version 6 Scripts/Release/EnclaveSigner.swift create`。使用 `sh Scripts/Release/configure-signer.sh /path/to/update-p256.pub` 配置公钥后重新构建。工具将设备绑定句柄与公钥保存在 `~/Library/Application Support/SecureKeyAgent Release/`，与个人密钥库分开。妥善保留句柄以及原 Mac。迁移设备前先用旧身份签发信任新公钥的过渡版本。

1. 使用 `make dmg` 打包，最终映像确定后运行 `make sign-update`，核对系统认证提示中的版本和摘要。也可用 `make release` 连续执行两步。签名工具核对本机密钥、内置的公钥文件和最终签名。显式设置 `UPDATE_SIGNING_KEY` 可选择独立 OpenSSH 身份用于隔离测试，不会回退到 Git 密钥。
2. 将 `.build/dist/*.dmg.update.md` 中对应版本的完整注释单独放在 GitHub Release 正文末尾，保留原始 Markdown。发布标签使用 `vX.Y.Z`，附件为 `SecureKeyAgent-X.Y.Z-macOS-arm64.dmg`。重新打包或装订后必须重新签署。
3. 将正式版设为最新版本。从前一版打开“检查更新”，验证版本、安装和服务恢复。缺少签名、摘要不符或预发布版本均不能通过应用内安装。

中英文文档请保持一致，使用相对链接，截图只展示示例身份。涉及安全问题时遵循[私密报告指南](SECURITY.zh-CN.md)。提交前排除实际密钥、备份归档、运行状态和构建产物。
