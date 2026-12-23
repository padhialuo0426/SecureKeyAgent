<p align="center"><img src="docs/assets/icon.png" width="112" alt="SecureKeyAgent"></p>

# SecureKeyAgent

[English](README.md) · **简体中文**

SecureKeyAgent 是一款 macOS 密钥管理应用。你可以在一个窗口里管理 SSH、OpenPGP 和安全隔区密钥，核对指纹，选择哪些密钥可以使用，以及何时需要系统认证。

**版本 1.3.0** · Apple 芯片 · 本次磁盘映像需要 macOS 27 或更高版本

[下载已发布的正式版](https://github.com/padhialuo0426/SecureKeyAgent/releases/latest) · 从 1.1.0 或未配置更新公钥的 1.2.0 升级时，需先手动安装含正式更新公钥的版本。之后可在应用菜单或“关于”窗口点[检查更新](docs/zh-CN/services.md#软件更新)。

**升级前请保留原密钥库。** 1.3.0 只读取 Argon2id v1 归档，旧测试版生成的归档不能直接恢复。详见[备份与恢复](docs/zh-CN/backup.md)。

## 安装与首次启动

1. 打开 `SecureKeyAgent-1.3.0-macOS-arm64.dmg`，将 **SecureKeyAgent** 拖入“应用程序”，然后推出磁盘映像。
2. 启动应用，点“打开密钥库”。如果 macOS 请求钥匙串访问权限，请核对应用内辅助程序和条目名称。
3. 点“新建密钥”（⌘N）。如果要[恢复本机备份](docs/zh-CN/backup.md)，请先恢复，再创建密钥。需要 SSH 或 GPG 时，在“后台服务”里分别启用。

应用内置 GnuPG，OpenSSH 由 macOS 提供。本地构建使用 ad hoc 签名，未经 Apple 公证。如果系统阻止打开，请先核实安装包来源。

## 按任务查找

| 想做什么 | 从这里开始 |
| --- | --- |
| 创建 SSH 身份并检查公钥 | [第一把密钥](docs/zh-CN/start.md) |
| 添加 OpenPGP 加密子密钥或签署文件 | [密钥类型与操作](docs/zh-CN/keys.md) |
| 吊销证书、续期或导出 SSH 吊销列表 | [密钥管理](docs/zh-CN/keys.md#openpgp-吊销与续期) |
| 连接客户端、重启服务或排查警告 | [后台服务](docs/zh-CN/services.md) |
| 设置何时弹出系统认证 | [访问等级](docs/zh-CN/access.md) |
| 替换旧密钥，验证新身份 | [轮换密钥](docs/zh-CN/keys.md#轮换密钥) |
| 查看签名、解密和策略变更 | [操作审计](docs/zh-CN/access.md#操作审计) |
| 在本机重装或迁移至另一台 Mac | [备份与恢复](docs/zh-CN/backup.md) |

**公钥不能恢复私钥。** 使用重要身份之前，请阅读[安全与恢复限制](SECURITY.zh-CN.md)，为登录和解密保留独立的恢复途径。

[GitHub Releases](https://github.com/padhialuo0426/SecureKeyAgent/releases) · [参与开发](CONTRIBUTING.zh-CN.md) · [许可证](LICENSE)

SecureKeyAgent 采用 Apache 2.0 许可证。内置的 GnuPG 组件沿用各自许可证，配套源码和声明位于磁盘映像的 **Sources** 文件夹。
