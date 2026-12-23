# 访问策略与命令补全

[English](policy.md) · **简体中文**

[中文首页](../README.zh-CN.md) · [SSH](ssh.zh-CN.md) · [GnuPG](gpg.zh-CN.md) · [安全说明](../SECURITY.zh-CN.md)

## 选择策略

新安装默认采用 **L1 session、10 分钟**。升级时保留已设置的有效 SSH、GPG 时长。每把密钥都可以覆盖默认值。建议先查看生效中的规则。

```sh
secure-key-agent policy list
secure-key-agent policy default session
secure-key-agent policy timeout 10
```

| 等级 | 命令参数 | 作用 |
|---|---|---|
| L0 | `auto` | 明确开启后无人值守签名或 GPG 解密。不能设为全局默认。 |
| L1 | `session` | 同一终端、同一密钥，从首次批准起固定 1、2、5、10 或 30 分钟。GPG 签名与解密独立计时。 |
| L2 | `always` | 每次操作都需要 macOS 重新认证。 |
| L3 | `deny` | 不请求认证，直接拒绝私钥操作。公钥查询与验签仍可用。 |

降低保护等级或延长时限需要系统授权。提高等级无需弹窗。策略修订会使先前的临时授权失效，包括其他密钥的临时授权。默认值只影响未单独设置的密钥。`policy reset` 恢复继承。列表展示生效等级，不展示倒计时。

```sh
secure-key-agent policy set ssh demo always
secure-key-agent policy set ssh demo deny
secure-key-agent policy reset ssh demo
secure-key-agent policy set gpg "$SUBKEY_FINGERPRINT" always
secure-key-agent policy reset gpg "$SUBKEY_FINGERPRINT"
```

SSH 采用导入时的名称。GPG 采用 `policy list` 中的完整主密钥或子密钥指纹，内部按完整 keygrip 匹配，混合密钥同时核对两个组成部分。重叠规则中明确的拒绝优先。硬件文件签名和单独的本地 SSH 文件身份最低为 L2，只接受 `always` 和 `deny`，命令分别为 `policy set native signing always` 和 `policy set local identity always`。私钥导出始终单独确认，L3 下禁止导出。

## 无人值守

**能够访问代理套接字的其他获准进程也可以跨终端使用 L0 密钥。** 优先为任务创建单独的身份，并在远端限制权限。L0 不核对目标仓库或主机，请勿转发代理。

个人密钥的临时授权需要先启动对应的常驻代理。在本机交互式终端核对名称、指纹和有效范围，输入 `AUTO TEMPORARY`，再批准系统提示。不指定期限时默认临时授权。已禁用的密钥要先重新启用。

```sh
secure-key-agent policy set ssh demo auto temporary
secure-key-agent policy set gpg "$SUBKEY_FINGERPRINT" auto temporary
secure-key-agent ssh lock
secure-key-agent gpg lock
```

临时授权不受当前终端或 L1 分钟数限制。对应的锁定命令、修改策略或重启代理都会使临时授权失效，系统也可能提前撤销。GPG 密钥共用解锁口令，因此 L0 只支持临时授权。已识别的 GPG 客户端可使用选定密钥执行它支持的签名或解密操作。

**个人 SSH 持久授权**需要输入 `AUTO PERSISTENT` 并完成系统认证。程序在本机钥匙串中另存设备绑定的签名授权。代理重启后仍然生效，前提是本次开机后已首次解锁、钥匙串可用且代理正在运行。原来有 OpenSSH 文件口令的密钥仍可能要求输入原口令。

```sh
secure-key-agent policy set ssh demo auto persistent
secure-key-agent policy set ssh demo deny
```

第二条命令停用该授权。**退出登录、关闭终端或执行 `ssh lock` 都不会撤销持久 L0。** 如需恢复交互验证，请改为 `session`、`always` 或重置到合适的默认值。CLI 导出仍使用原有认证要求。开启持久授权前请阅读[安全边界](../SECURITY.zh-CN.md)。

## 专用 SSH 自动化任务

下面的命令创建一把单独的持久 L0 密钥。需要输入确认文字并通过系统认证。只分发公钥。使用前台终端启动独立的代理。

```sh
secure-key-agent ssh generate ci-demo --algorithm mldsa44-ed25519 --policy auto
secure-key-agent ssh auto-public ci-demo
secure-key-agent ssh serve-auto ci-demo
```

在另一个终端中只为所需任务选择此套接字。普通 SSH 代理不会列出任务密钥。

```sh
SSH_AUTH_SOCK="$(secure-key-agent ssh auto-socket ci-demo)" ssh-add -l
secure-key-agent policy set job ci-demo deny
```

任务密钥只支持 `auto` 和 `deny`。禁用后拒绝新签名，公钥仍可查询，已有连接不会中断。重新启用需执行 `policy set job ci-demo auto` 并再次批准。任务代理不会自动开机启动。

## 帮助与补全

使用 `secure-key-agent help policy`、`secure-key-agent ssh --help` 或 `secure-key-agent help completion`。帮助跟随 macOS 语言偏好，支持英语、简体中文、繁体中文、日语和韩语，命令参数保持一致。安装后按当前 Shell 选择下列命令。

| Shell | 在当前会话中加载 |
|---|---|
| Zsh | 如未初始化，先执行 `autoload -Uz compinit && compinit`，再运行 `source <(secure-key-agent completion zsh)` |
| Bash | `source <(secure-key-agent completion bash)` |
| Fish | `secure-key-agent completion fish \| source` |

补全会提示子命令、等级、时长、本机密钥名和 GPG 公钥指纹。如需每次自动加载，把对应命令加入 Shell 启动文件。
