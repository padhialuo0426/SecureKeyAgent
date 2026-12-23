# GnuPG

[English](gpg.md) · **简体中文**

[中文首页](../README.zh-CN.md) · [后台服务](operations.zh-CN.md) · [安全与恢复](../SECURITY.zh-CN.md)

SecureKeyAgent 使用 `/opt/homebrew/bin` 下的 GnuPG 工具和独立的密钥环。GnuPG 执行私钥操作，Secure Enclave 保护解锁口令。签名和解密分别授权。请先使用一次性身份，不要覆盖已有的 `~/.gnupg`。

## 初始化并试用

```sh
secure-key-agent gpg init
secure-key-agent gpg --version
```

以下示例仅用于空的专用密钥环，身份一天后过期。需要支持 `ky1024_bp512` 的 GnuPG，例如 2.5.24。命令从工程根目录运行，使用独立测试文件名。

```sh
secure-key-agent gpg --batch --quick-gen-key 'Test <test@example.invalid>' brainpoolP512r1 cert,sign 1d
fp=$(secure-key-agent gpg --with-colons --list-keys test@example.invalid | awk -F: '$1=="fpr" {print $10;exit}')
secure-key-agent gpg --batch --quick-add-key "$fp" ky1024_bp512 encr 1d
secure-key-agent gpg --require-pqc-encryption -r "$fp" -o sample.gpg --sign --encrypt README.md
secure-key-agent gpg -o recovered.md --decrypt sample.gpg
cmp README.md recovered.md
```

加密使用 ML-KEM-1024 与 Brainpool P-512 的混合算法，签名使用传统 ECDSA。先确认收件方支持混合密钥。重要数据请另加一个可以独立恢复的收件人。

## 启用按终端授权

常驻代理默认采用 L1，时长 10 分钟。每个子密钥可指定[独立策略](policy.zh-CN.md)。以下两条命令在第一个终端执行。若已配置后台服务，只需设定时长。

```sh
secure-key-agent gpg timeout 10
secure-key-agent gpg serve
```

尚无套接字时，包装命令会启动临时代理。跨命令复用授权需要常驻代理。未关联到代理已分类事务的独立 Pinentry 不会提供专用口令。前台运行与 [launchd 启动](operations.zh-CN.md) 二选一。如果专用目录已有原生 gpg-agent 监听，请先结束所有相关操作，再执行 `GNUPGHOME="$(secure-key-agent vault-path)/gpg" gpgconf --kill gpg-agent`，然后启动代理。

在第二个终端检查代理。以下环境变量只影响括号内的命令。

```sh
(
  export GNUPGHOME="$(secure-key-agent vault-path)/gpg"
  gpg-connect-agent --no-autostart 'GETINFO version' /bye
  gpg --no-autostart --list-keys
)
```

日常可直接使用 `secure-key-agent gpg ARGS...`。若要让普通 `gpg` 使用同一密钥环，请在目标终端设置上面的 `GNUPGHOME`。其他密钥环不会自动迁移。

| 命令 | 行为 |
|---|---|
| `secure-key-agent gpg timeout` | 查看当前窗口 |
| `secure-key-agent gpg timeout 10` | 设为 10 分钟，可选 1、2、5、10、30 |
| `secure-key-agent gpg lock` | 撤销现有 GPG 授权，保留时长 |

首次批准后开始固定计时，重复操作不会续期。关闭终端、超时、重启服务、设置变更或手动锁定都会阻止继续复用。撤销不会中止正在执行的操作。SSH 授权独立计算。

## 代理如何判断用途

代理检查本机 Homebrew GPG 的控制终端，从 Assuan 请求区分 `PKSIGN` 与 `PKDECRYPT`，并核对完整 keygrip。混合密钥的两个部分一起参与匹配。授权提示显示操作、密钥标识前缀、会话号和时长。同一终端中的其他程序也能发起请求。

每个连接使用独立的原生 `gpg-agent --server` 后端。原生跨终端口令缓存保持关闭，只有成功的操作可以保留系统认证上下文。L1 要求可靠识别调用方及控制终端。显式开启的临时 L0 允许已识别的 GPG 客户端无终端使用对应密钥。导出不复用签名或解密授权。

代理只托管标准 OpenPGP 套接字。不要把专用密钥环用于通用口令请求、纯对称加密或使用不同口令的外部身份。代理不会为 `GET_PASSPHRASE` 提供专用口令，也不提供 GnuPG 的 SSH、extra 或 browser 附加套接字。包装命令拒绝覆盖 `--homedir` 或另选外部代理等受管参数。只传入可信的 GPG 参数。升级 Homebrew GnuPG 后，请核对安装并重启代理。
