<p align="center">
  <img src="docs/assets/icon.png" width="112" alt="SecureKeyAgent">
</p>

<h1 align="center">SecureKeyAgent</h1>

<p align="center">
  一款专为 macOS 打造的原生密钥管理工具，把 SSH、OpenPGP 和安全隔区密钥收进同一个窗口。
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong>
</p>

---

SecureKeyAgent 可以帮你统一管理本机的 SSH 身份、OpenPGP 证书和 Apple 安全隔区（Secure Enclave）密钥。你不用再手动翻找私钥文件、折腾后台代理进程，只要在一个界面里就能核对指纹、决定哪些密钥对终端开放，并在需要签名或解密时通过 Touch ID、Apple Watch 或系统密码直接确认。

**当前版本：** `v1.3.4` · Apple 芯片 · 正式版 DMG 需要 macOS 27 或更高版本

## 核心功能

- **统一密钥库**：在一个地方管理 OpenSSH、GnuPG（OpenPGP）和 Apple 安全隔区密钥，支持主流椭圆曲线及部分后量子混合算法。
- **细粒度访问控制**：支持按单把密钥设定 `L0`（无人值守）、`L1`（终端限时会话）、`L2`（每次验证）和 `L3`（禁止使用）四个等级，敏感操作由 macOS 原生认证把关。
- **按需启停后台服务**：内置 SSH 与 GnuPG 代理作为系统登录项运行，用到哪个再开哪个，退出主界面后依然能在后台工作。
- **完整的生命周期管理**：涵盖密钥轮换、OpenPGP 续期与吊销、SSH 吊销列表（`.krl`）、基于 Argon2id 的加密备份（`.skalibrary`）以及本地操作审计日志。

## 安装与上手

前往 [GitHub Releases](https://github.com/padhialuo0426/SecureKeyAgent/releases/latest) 下载最新的 DMG 安装包：

1. 打开 `SecureKeyAgent-1.3.4-macOS-arm64.dmg`，将 **SecureKeyAgent** 拖进“应用程序”文件夹，随后推出镜像。
2. 首次启动后点击 **打开密钥库**。如果 macOS 弹出钥匙串访问请求，请先核对发起请求的是应用内置的辅助程序，再允许访问。
3. 按 `⌘N` 创建你的第一把密钥；如果手头已有同机备份，请趁密钥库还是空的，先按[备份与恢复指南](docs/zh-CN/backup.md)完成恢复。
4. 需要接入终端或 Git 时，打开 **设置（`⌘,`）→ 后台服务** 按需启用 SSH 或 GPG，并在 **设置 → 终端集成** 中一键写入环境变量。

> [!NOTE]
> 应用已经内置了 GnuPG，OpenSSH 则直接调用 macOS 自带版本。目前的本地构建仅使用 ad hoc 签名，尚未经过 Apple 公证；如果系统 Gatekeeper 拦截打开，请先核实安装包来源与校验值后再放行。

> [!IMPORTANT]
> **从旧版本升级前请注意：**
> - 如果你正在使用 `1.1.0`，或未内置正式更新公钥的早期 `1.2.0` 版本，请先手动覆盖安装一次正式版；之后就可以直接在应用菜单或“关于”窗口里点[检查更新](docs/zh-CN/services.md#软件更新)。
> - 从 `1.3.0` 起，应用只支持读取 **Argon2id v1** 格式的 `.skalibrary` 备份，更早试验版本生成的归档无法直接恢复。在确认新备份可用之前，请务必保留原有密钥库。

## 使用文档

| 你想做什么 | 对应指南 |
| --- | --- |
| 创建第一把 SSH 密钥并完成登录验证 | [快速上手](docs/zh-CN/start.md) |
| 了解各类密钥差异、添加 OpenPGP 子密钥或给文件签名 | [密钥类型与日常操作](docs/zh-CN/keys.md) |
| 为 OpenPGP 证书续期、吊销，或导出 SSH 吊销列表 | [吊销与续期](docs/zh-CN/keys.md#openpgp-吊销与续期) |
| 平滑替换旧密钥，避免把自己锁在门外 | [轮换密钥](docs/zh-CN/keys.md#轮换密钥) |
| 启用 SSH/GPG 后台服务、配置终端或排查状态警告 | [后台服务与软件更新](docs/zh-CN/services.md) |
| 搞懂 `L0`–`L3` 访问策略、会话时限与操作审计 | [访问等级与操作审计](docs/zh-CN/access.md) |
| 备份整套密钥库，或将软件密钥迁移到另一台 Mac | [备份与恢复](docs/zh-CN/backup.md) |

> [!WARNING]
> **公钥永远无法恢复私钥。** 在把重要服务器或加密数据托付给新密钥之前，请先花几分钟读完[安全与恢复说明](SECURITY.zh-CN.md)，并为登录和解密预留一套独立的兜底方案。

## 参与和许可

- [GitHub Releases](https://github.com/padhialuo0426/SecureKeyAgent/releases) · [安全与恢复](SECURITY.zh-CN.md) · [参与开发](CONTRIBUTING.zh-CN.md) · [许可证](LICENSE)

SecureKeyAgent 本体采用 **Apache 2.0** 协议开源。内置的 GnuPG 组件仍遵循各自的开源许可证，对应的上游源码与声明都完整打包在 DMG 的 **Sources** 目录中。
