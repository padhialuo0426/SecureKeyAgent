# 参与 SecureKeyAgent 开发

[English](CONTRIBUTING.md) · **简体中文** · [中文首页](README.zh-CN.md)

欢迎参与 SecureKeyAgent 的开发！这份文档会帮你快速搭好隔离的本地开发环境，了解代码结构、测试命令以及正式版的打包和签名流程。

## 开发环境准备

构建需要一台 **Apple 芯片 Mac**，并安装以下工具：
- Xcode 27 与 Swift 6.4
- Python 3
- 位于 `/opt/homebrew` 的 Homebrew GnuPG

Swift Package 本身以 **macOS 26** 为部署目标，而最终打包出来的应用最低系统要求取决于所有内置组件里要求最高的一项（目前正式版 DMG 为 **macOS 27**）。

### 运行隔离的开发预览版

```sh
make preview
open ".build/SecureKeyAgent Preview.app"
```

调试时请一律使用临时测试密钥。预览版使用独立的钥匙串服务和目录 `~/Library/Application Support/SecureKeyAgent Preview`，不会碰你的正式密钥库。注意，所有预览版副本共用这个目录，建好后请固定在一个位置运行；预览版也不会注册正式的登录项或触发软件更新检查。

[Argon2 参考实现](Sources/ThirdParty/Argon2/)会直接静态编译进辅助程序，不需要额外安装运行库。由于备份归档测试使用固定的 **2 GiB** Argon2id 参数，跑测试时请确保机器有足够的可用内存。

## 代码结构

| 目录 | 职责 |
| --- | --- |
| [Sources/App/](Sources/App/) | SwiftUI 主界面、[密钥库与备份界面](Sources/App/Library/)、[后台服务控制](Sources/App/Services/) |
| [Sources/Agent/](Sources/Agent/) | 内置辅助程序（helper）、SSH/GPG 代理服务、系统认证、密钥操作与加密备份 |
| [Sources/Shared/](Sources/Shared/) | 共享数据模型、算法清单、多语言工具以及区分构建环境的密钥库路径 |
| [Resources/](Resources/) | Icon Composer 图标源文件、内置更新公钥以及应用内 LaunchAgent 配置 |
| [Tests/](Tests/) | 界面与代理的单元测试，以及隔离运行的集成测试脚本 |
| [Scripts/](Scripts/) | 应用打包、DMG 封装、校验脚本和 OTA 更新签名工具 |

**架构约定：** 图形界面只负责展示和发请求，所有私钥操作、访问策略校验、系统认证以及文件读写都必须放在应用包内置的 helper（`Sources/Agent/`）里，不要写进 SwiftUI 视图布局代码。任何可分发构建都严禁开启模拟授权。

## 常用构建与测试命令

| 命令 | 说明 |
| --- | --- |
| `make unit` | 运行界面模型（`KeyManagerTests`）与后台代理（`SecureKeyAgentTests`）单元测试。 |
| `make integration` | 用临时密钥、模拟授权、系统自带 OpenSSH 和本机 GnuPG 跑通端到端流程。 |
| `make test-app` | 打包 `SecureKeyAgent.app`，并在隔离环境中验证随包内置的 GnuPG。 |
| `make keychain` | 在本机钥匙串里写入、验证并自动清理临时测试条目。 |
| `make test-auth` | 用临时密钥实测真实的 macOS 系统认证、会话复用、撤销与取消流程。 |
| `make dmg` | 组装并校验正式版 DMG，同时在 `.build/dist/` 生成 SHA-256 校验文件。 |
| `make test-update` | 在 `make dmg` 之后，用临时签名密钥和隔离目录验证更新验签、应用替换与启动失败回滚。 |

如果你改动了**后台服务**或**备份恢复**逻辑，建议在专用的 macOS 测试账号下把关键路径走一遍：首次启动、拒绝系统授权、重启登录、空库恢复、指纹逐一核对，以及真实的签名验签与加解密往返测试。全部验证通过前，请先留着旧密钥别删。

## 隔离演练应用内升级

想在不动正式环境的情况下验证两个 DMG 之间的升级流程：

1. 将同一把临时更新公钥打进一旧一新两个测试构建，并给新版 DMG 签署更新清单。
2. 把旧版 DMG、新版 DMG 以及新版对应的 `.dmg.update.md` 放进同一个目录。
3. 运行：
   ```sh
   SKA_OTA_PAIR="/path/to/pair" swift test --filter isolatedOTAPair
   ```

测试会从旧版 DMG 提取信任根、模拟 GitHub Release 返回数据，然后完整校验新版镜像、演练失败回滚和实际文件交换（只跑新版 helper 自检，不拉起界面，也不会动正式登录项）。切记不要把包含临时公钥的构建作为正式版发布。

## 打包与发布流程

1. 在 [Scripts/Build/package-app.sh](Scripts/Build/package-app.sh) 中更新 `CFBundleShortVersionString` 和 `CFBundleVersion`（DMG 文件名会自动读取已签名应用的版本号）。
2. 运行 `make dmg`。首次打包会在 `.build/dmg-tools` 安装锁定版本的辅助工具；打包脚本会对照 Homebrew 清单校验上游 GnuPG 源码与补丁、把它们收进 **Sources** 目录，并在推出镜像后实测拷出来的应用包。
3. 如果要用 Developer ID 证书对外分发，可通过 `SIGN_IDENTITY="Developer ID Application: …"` 指定证书，完成 [Apple 公证](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow)、装订并验证票据后重新计算最终校验值。（所有构建脚本都不会自动上传产物或创建 Release。）

### 签署应用内更新

[Scripts/Release/EnclaveSigner.swift](Scripts/Release/EnclaveSigner.swift) 使用独立的安全隔区 P-256 密钥，以 OpenSSH 签名格式签发更新清单。

仅在首次搭建独立的发布渠道时，需要初始化并配置发布公钥：
```sh
swift -swift-version 6 Scripts/Release/EnclaveSigner.swift create
sh Scripts/Release/configure-signer.sh /path/to/update-p256.pub
```
硬件句柄与公钥保存在 `~/Library/Application Support/SecureKeyAgent Release/`，和个人密钥库完全隔离。请妥善保管该目录和原 Mac；如果以后要更换发布机，务必先用旧密钥签发一版包含新公钥的过渡版本。

日常发版步骤：

1. 先跑 `make dmg` 产出最终 DMG，再执行 `make sign-update`（也可以用 `make release` 一键串行完成），并在系统认证弹窗里仔细核对版本号和 SHA-256 摘要。脚本会自动校对本机签名密钥、内置的 `allowed_signers` 与最终签名。（隔离测试可通过环境变量 `UPDATE_SIGNING_KEY` 指定临时 OpenSSH 密钥，脚本绝不会回退到你的 Git 签名密钥。）
2. 在 GitHub 上以 `vX.Y.Z` 标签创建 Release，上传 `SecureKeyAgent-X.Y.Z-macOS-arm64.dmg`，并把生成的 `.build/dist/*.dmg.update.md` 注释另起一行附在 Release 原始 Markdown 正文末尾。只要重新打包或装订过公证票据，就必须重新签名。
3. 将正式版设为 **Latest**，再从上一版本打开“检查更新”实测发现、安装和服务恢复。缺少签名、摘要不一致或标为预发布（prerelease）的版本都会被应用内更新拒绝。

## 提交 PR 注意事项

- 改动用户可见功能时，请同步更新中英文文档。
- 文档内统一使用相对路径链接，截图里只保留测试用的示例身份。
- 提交前确认没有混入真实密钥、`.skalibrary` 备份、运行期 socket/状态文件或 `.build/` 产物。
- 涉及安全漏洞请走 [SECURITY.zh-CN.md](SECURITY.zh-CN.md) 中的私密报告渠道。
