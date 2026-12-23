# SecureKeyAgent

[English](README.md) · **简体中文**

用 Touch ID、Apple Watch 或 Mac 登录密码批准 SSH 签名、GPG 签名与解密。你可以逐次确认，也可以让同一终端在固定时间内复用授权。

SecureKeyAgent 用 Swift 编写，通过 macOS 钥匙串和 Secure Enclave 保护密钥。它还提供独立的 ML-DSA-87 文件签名工具。

用 `make app` 构建[SwiftUI 密钥管理器预览版](docs/manager.zh-CN.md)。独立密钥库支持创建 OpenSSH、GnuPG 和 Secure Enclave 密钥，以及为 GPG 主密钥添加子密钥。

| 想做什么 | 从这里开始 | 私钥在哪里使用 |
|---|---|---|
| 让 SSH 和 Git 使用已有密钥 | [导入 SSH 密钥](docs/ssh.zh-CN.md) | 钥匙串保存加密副本，OpenSSH 在内存中签名 |
| 使用 GPG 签名或加密文件 | [配置 GnuPG](docs/gpg.zh-CN.md) | GnuPG 使用专用密钥环，Secure Enclave 保护解锁口令 |
| 让签名私钥始终留在安全芯片里 | [硬件文件签名](docs/signing.zh-CN.md) | Secure Enclave 生成 ML-DSA-87 密钥对并签名 |

**导入不会删除原文件。** 使用正式密钥前，请先读[安全与恢复说明](SECURITY.zh-CN.md)。硬件文件签名采用独立格式，不能直接用作 SSH 登录密钥或 OpenPGP 签名。

## 安装

需要搭载 Apple 芯片的 Mac、macOS 26 或更高版本，以及支持相应 CryptoKit 接口的 Swift 工具链。建议使用 Xcode 27 或更新版本。SSH 使用系统 OpenSSH。只有 GPG 功能需要额外安装 [GnuPG](docs/gpg.zh-CN.md)。

在新环境中执行以下命令。已有安装时，请先看[升级步骤](docs/operations.zh-CN.md)。

```sh
git clone https://github.com/padhialuo0426/SecureKeyAgent.git
cd SecureKeyAgent
make install
export PATH="$HOME/.local/bin:$PATH"
secure-key-agent security-status
secure-key-agent probe
```

`security-status` 检查签名、运行时保护和内存锁定。`probe` 用临时密钥确认无交互访问会被拒绝。两条命令都不需要正式密钥。安装不会改写 SSH 配置、替换现有 GPG 密钥环或自动加载后台服务。

## 第一次签名

下面的例子用独立的硬件密钥签署一个小文件。它会创建一个持久签名身份。已有身份时跳过第一条命令。

```sh
secure-key-agent keygen
printf 'Hello, SecureKeyAgent!\n' > message.txt
secure-key-agent sign message.txt message.sig
secure-key-agent verify "$(secure-key-agent vault-path)/signing.pub" message.txt message.sig
```

签名时按系统提示授权。看到 `Verified · ML-DSA-87` 即表示文件内容与签名匹配。收件人只需要文件、签名和经过核对的公钥。

## 选择密钥策略

| 级别 | 策略 | 行为 |
|---|---|---|
| L0 | `auto` | 明确授权后，无需逐次确认。个人密钥默认临时，SSH 可显式选择持久生效 |
| L1 | `session` | 按终端和密钥限时复用。GPG 签名、解密分别授权 |
| L2 | `always` | 每次都要求系统授权 |
| L3 | `deny` | 不弹窗，直接拒绝私钥操作。保留公钥查询与验签 |

**请谨慎使用 L0。** 能访问套接字的其他程序也可能使用它。`ssh lock` 不会停用持久 L0。请先阅读[策略说明](docs/policy.zh-CN.md)。

```sh
secure-key-agent policy list
secure-key-agent help policy
secure-key-agent help completion
```

## 减少重复授权

如果你在同一个终端里用 SSH 密钥签署 Git 提交，随后用同一把密钥推送，可以让这两次签名共用一次授权。GPG 则为签名和解密分别计时。

| 操作 | SSH | GPG |
|---|---|---|
| 查看时长 | `secure-key-agent ssh timeout` | `secure-key-agent gpg timeout` |
| 设为 10 分钟 | `secure-key-agent ssh timeout 10` | `secure-key-agent gpg timeout 10` |
| 立即撤销 | `secure-key-agent ssh lock` | `secure-key-agent gpg lock` |

可选 1、2、5、10、30 分钟。从首次批准开始计时，重复使用不延长时间。切换终端或密钥时需重新授权。同一终端的脚本也可能复用授权，运行不可信命令前请先撤销。SSH 私钥导出始终单独确认。

限时授权需要启动对应的 [SSH](docs/ssh.zh-CN.md) 或 [GPG](docs/gpg.zh-CN.md) 代理。新安装默认使用 **L1 session，10 分钟**。详见[密钥策略与命令补全](docs/policy.zh-CN.md)，包括逐把配置、无人值守和直接拒绝。

## 文档

- [SSH 与 Git](docs/ssh.zh-CN.md) · 导入、签名、授权复用、导出与移除
- [GnuPG](docs/gpg.zh-CN.md) · 专用密钥环、混合加密、按用途授权
- [硬件文件签名](docs/signing.zh-CN.md) · 密钥生命周期、文件格式和验签
- [安装与运行](docs/operations.zh-CN.md) · 启动项、更新与故障排查
- [开发指南](docs/development.zh-CN.md) · 工程结构、Xcode 和测试命令
- [安全与恢复](SECURITY.zh-CN.md) · 授权范围、备份限制和问题报告

## 许可证

Copyright 2026 Padhia Luo. 本项目使用 [Apache License 2.0](LICENSE)，版权声明见 [NOTICE](NOTICE)。macOS 系统组件、OpenSSH 和 GnuPG 由用户环境提供，各自的许可证仍然适用。
