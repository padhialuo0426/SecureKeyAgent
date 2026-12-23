# macOS 密钥管理器

[English](manager.md) · **简体中文** · [中文首页](../README.zh-CN.md)

## 打开隔离预览版

~~~sh
make app
app="$PWD/.build/SecureKeyAgent Preview.app"
open "$app"
ska="$app/Contents/Helpers/secure-key-agent"
"$ska" vault-path
"$ska" keys list
~~~

首次使用后请保持应用位置不变，OpenSSH 和 GnuPG 的辅助程序链接会指向这个位置。预览版使用 `~/Library/Application Support/SecureKeyAgent Preview` 和独立的钥匙串服务。多份预览版共用同一个预览库。它不会启动登录服务、修改 SSH 配置或加载正式代理的密钥。建议只用临时身份，单独复制目录无法在另一台 Mac 上恢复私钥。

点“新建密钥”（⌘N）选择平台。选中 GnuPG 主密钥后可以添加子密钥。按名称、算法或指纹搜索，在详情里导出公钥或调整私钥访问策略。界面跟随系统，支持英文、简体中文、繁体中文、日文和韩文。底层工具的诊断信息可能保留原文。

## 选择平台

| 平台 | 可生成的类型 | 私钥如何使用 |
|---|---|---|
| OpenSSH | Ed25519、ML-DSA-44 + Ed25519、ECDSA P-256/384/521、RSA、两种 FIDO 类型 | `named-ssh/` 中每个 OpenSSH 文件使用独立的设备绑定口令加密。软件私钥会进入 OpenSSH 内存。FIDO 需要外接认证器和兼容的系统提供程序。 |
| GnuPG | Ed25519/448、X25519/448、NIST、Brainpool、secp256k1、RSA、旧式 DSA/ElGamal 和混合加密 | GnuPG 管理私钥环，Secure Enclave 保护解锁口令。导出时包含主公钥证书和子密钥。 |
| Secure Enclave | P-256 签名或密钥协商、ML-DSA-65/87 签名、ML-KEM-768/1024 密钥封装 | 保存设备绑定的密钥句柄及公钥。“验证密钥对”会执行签名验签、ECDH 或封装解封装。签名密钥还可签署文件和验签。 |

新建的命名 SSH 密钥和芯片原生密钥支持 L2、L3。L3 仍可导出公钥和验签。GPG 沿用按密钥设置的策略和默认 L1 窗口。详情显示配置的策略，临时授权请通过运行中的代理执行 `policy list` 查询。参见[策略说明](policy.zh-CN.md)。

## 使用内置命令行

`keys catalog` 列出算法标识、用途和预设位数。固定位数填 `0`。SSH 和硬件密钥名称允许 1–48 位小写英文字母、数字、下划线和连字符，首位不能是连字符。

~~~sh
"$ska" help keys
"$ska" keys catalog
"$ska" keys ssh demo ed25519 0
"$ska" keys public named:demo > demo.pub
"$ska" keys check named:demo
"$ska" keys serve demo
~~~

最后一条在前台运行。另开终端，将 `ska` 设为同一路径，执行 `SSH_AUTH_SOCK="$("$ska" keys socket demo)" ssh-add -T demo.pub`。按 Control-C 结束代理。这个套接字只提供所选密钥。

~~~sh
"$ska" keys gpg 'Demo <demo@example.invalid>' ed25519 0 cert,sign 1y
"$ska" keys list
"$ska" keys subkey PRIMARY_FINGERPRINT ky1024_bp512 0 encr 1y
"$ska" keys public gpg:PRIMARY_FINGERPRINT > demo.asc
~~~

将 `PRIMARY_FINGERPRINT` 换成完整主密钥指纹。有效期可填 `0` 表示永不过期，或在正整数后加 `d`、`w`、`m`、`y`。常规混合加密可将 ML-KEM-768 或 1024 与九种曲线之一组合。若需 [GnuPG 可选 RFC 模式](https://dev.gnupg.org/T8425.html)，选择 `ietf27` 主密钥以及匹配的 `ietf25`、`mlk768`、`mlk768_np384` 或 `mlk768_bp384` 子密钥，后续 GnuPG 命令需加 `--allow-9980`。GnuPG 2.5.24 无法可靠回读的 RFC 9980 ML-KEM-1024 组合未列入预览版。实际可用性取决于本机 GnuPG 构建。

~~~sh
"$ska" keys enclave files mldsa87
"$ska" keys check enclave:files
"$ska" keys sign files message.txt message.sig
"$ska" keys verify files message.txt message.sig
"$ska" keys public enclave:files > files.pub
~~~

P-256 公钥采用 X9.63 编码，ECDSA 签名采用 DER。ML-DSA 与 ML-KEM 公钥使用 CryptoKit 原始格式。ML-DSA 沿用[文件签名上下文](signing.zh-CN.md)。这些独立格式不能直接用作 SSH 或 OpenPGP 身份。
