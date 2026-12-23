# 参与 SecureKeyAgent 开发

[English](CONTRIBUTING.md) · **简体中文** · [中文首页](README.zh-CN.md)

## 在隔离环境中运行

构建机需要 Apple 芯片、Xcode 27、Swift 6.4、Python 3，以及位于 `/opt/homebrew` 的 Homebrew GnuPG。Swift 包以 macOS 26 为部署目标。应用实际最低系统版本取决于所有内置组件中要求最高的一项。此次 1.1.0 映像需要 macOS 27。

执行 `make preview`，打开 `.build/SecureKeyAgent Preview.app`，用临时身份测试。开发预览版使用独立的钥匙串服务和 `~/Library/Application Support/SecureKeyAgent Preview`。多个预览副本共用该目录。首次使用后请保持位置不变。预览版不能注册正式登录服务。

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

更改服务或备份逻辑时，请在专用测试账户中检查首次启动、拒绝授权、重启和空库恢复。核对指纹并实测签名验签、加密解密。验证通过前保留原身份。

## 准备发布

在 [package-app.sh](Scripts/Build/package-app.sh) 更新版本号和构建号，磁盘映像文件名会读取已签名应用的版本。首次打包在 `.build/dmg-tools` 安装指定版本的工具。打包脚本对照 Homebrew 清单校验上游源码和补丁，将其放入 **Sources**，并在推出映像后测试复制出来的应用。

对外分发时，通过 `SIGN_IDENTITY` 指定 Developer ID Application 证书。完成 [Apple 公证](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow)，装订、验证票据后重新计算最终校验值。构建不会自动上传应用或发布版本。

中英文文档请保持一致，使用相对链接，截图只展示示例身份。涉及安全问题时遵循[私密报告指南](SECURITY.zh-CN.md)。提交前排除实际密钥、备份归档、运行状态和构建产物。
