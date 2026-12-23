# 开发指南

[English](development.md) · **简体中文**

[中文首页](../README.zh-CN.md) · [安全边界](../SECURITY.zh-CN.md)

## 打开工程

从仓库根目录执行 `open -a Xcode Package.swift`，选择 **secure-key-agent** 方案和 **My Mac**。使用 ⌘B 构建，⌘U 运行单元测试，⌘R 在控制台运行。要传参，在 Edit Scheme → Run → Arguments 中逐个添加参数，例如 `probe`。

SwiftPM 包含 CLI 和 SwiftUI 两个可执行目标、共享的 KeyModel 和单元测试。选择 **SecureKeyAgent-Package** 一起构建。执行 `make app` 打包[独立预览版](manager.zh-CN.md)。工程链接 macOS 系统库 libbsm，没有外部 Swift 包。部署目标为 macOS 26，构建环境需要包含 ML-DSA、ML-KEM 和对应 Secure Enclave 接口的 SDK。系统 OpenSSH 的算法支持与 GnuPG 版本另行检查。

## 目录

| 路径 | 职责 |
|---|---|
| [KeyManager](../Sources/KeyManager/) | SwiftUI 管理窗口和内置命令行调用 |
| [KeyModel](../Sources/KeyModel/) | 算法目录、语言和公钥元数据 |
| [Manager](../Sources/SecureKeyAgent/Manager/) | 密钥生成、公钥导出和密钥对检查 |
| [main.swift](../Sources/SecureKeyAgent/main.swift) | 命令行路由、启动检查与助手入口 |
| [CLI](../Sources/SecureKeyAgent/CLI/) | 多语言帮助与 Shell 补全 |
| [Policy](../Sources/SecureKeyAgent/Policy/) | 策略决策、授权与自动化任务 |
| [Security](../Sources/SecureKeyAgent/Security/) | Secure Enclave、系统认证、消息本地化、口令派生、内存及进程保护 |
| [Runtime](../Sources/SecureKeyAgent/Runtime/) | 套接字、进程、终端身份、共享计时与授权上下文 |
| [SSH](../Sources/SecureKeyAgent/SSH/) | Agent 协议、签名、钥匙串条目、密钥导入导出与隔离签名进程 |
| [GPG](../Sources/SecureKeyAgent/GPG/) | GnuPG 后端、Assuan 请求、Pinentry 和授权复用 |
| [LaunchAgents](../LaunchAgents/) | 用户登录服务模板 |
| [Tests](../Tests/) | Swift Testing 单元测试和独立集成脚本 |

## 构建与验证

| 命令 | 范围 |
|---|---|
| `make unit` | Swift 单元测试，不安装程序 |
| `make integration` | 临时目录中编译模拟授权版本，调用真实 OpenSSH 和 GnuPG |
| `make test` | 依次执行上述两组测试 |
| `make release` | 构建启用 Hardened Runtime 的签名副本并自检，不改动安装版 |
| `make install` | 严格检查签名，原子替换安装文件并自检 |
| `make keychain` | 使用独立的签名候选构建与临时身份，写入并清理真实钥匙串测试条目，不安装程序 |
| `make test-auth` | 交互测试，使用临时身份与独立套接字。批准首次签名，观察重复签名是否复用授权，再撤销并取消下一次认证 |

集成脚本递归收集 Swift 源码，临时编译时才定义 `INTEGRATION_FIXTURE`。不要对正式构建开启此标志。回归测试包含主动拒绝的请求，以退出状态判断结果。命令行集成测试还需要系统支持 ML-DSA-44 + Ed25519，以及带 GnuPG 混合加密支持的 Homebrew 安装。

签名产物位于 `.build/signed/secure-key-agent`。默认使用本机 ad hoc 签名，不提供开发者身份或公证保证。有签名证书时可指定 `make release SIGN_IDENTITY="证书名称或指纹"`。不要直接安装 SwiftPM 的普通构建产物。安装版启动时会检查 Hardened Runtime。

要验证硬件，运行 `secure-key-agent probe` 检查无交互拒绝，再用 `secure-key-agent check` 完成两次临时密钥授权。Xcode 和独立副本各有自己的数据目录。请勿把正式身份存入构建目录。

## 提交改动

保留 Swift 文件中的 Apache-2.0 标识。提交前检查暂存文件，排除私钥、公钥、套接字、签名、测试记录、覆盖率数据和构建产物。更改授权逻辑时，至少检查拒绝路径、不同终端隔离和固定期限。更改密钥格式时，先用独立测试身份验证迁移和失败恢复流程。
