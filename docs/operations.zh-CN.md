# 运行、升级与恢复

[English](operations.md) · **简体中文**

[中文首页](../README.zh-CN.md) · [SSH](ssh.zh-CN.md) · [GPG](gpg.zh-CN.md)

## 数据目录

运行 `secure-key-agent vault-path` 查看当前路径。默认安装版使用 `~/.local/share/secure-key-agent`，开发构建和独立副本使用各自二进制文件旁的 `vault/`。移动目录可能使程序找不到原钥匙串条目。不要在 Xcode 的 DerivedData 中保存正式身份。

| 位置 | 用途 |
|---|---|
| macOS 本机钥匙串 | 已导入 SSH 密钥的设备绑定表示和加密副本 |
| `signing.se`、`signing.pub` | 原生签名密钥的设备绑定表示与公钥 |
| `agent.sock` | SSH 客户端连接点 |
| `identity`、`identity.pub`、`SSH.json` | 单一的本地 OpenSSH 文件身份与保护信息 |
| `gpg/`、`GPG.json` | GnuPG 专用密钥环与口令保护信息 |
| `ssh-timeout.json`、`gpg-timeout.json` | 独立的限时授权设置 |

## 登录后自动启动

仓库提供 [SSH](../LaunchAgents/local.SecureKeyAgent.ssh.plist.in) 和 [GPG](../LaunchAgents/local.SecureKeyAgent.gpg.plist.in) 两份用户级模板。仅部署所需的服务。先导入至少一把 SSH 密钥，或按 [GPG 指南](gpg.zh-CN.md) 初始化密钥环并设定时长。确保没有其他进程占用对应的套接字。已有同名启动项时先查看其内容，不要直接覆盖。

从工程根目录运行下列命令，按需把 `service=ssh` 改成 `service=gpg`。模板面向默认安装路径。

```sh
(
  set -eu
  umask 077
  service=ssh
  label="local.SecureKeyAgent.$service"
  plist="$HOME/Library/LaunchAgents/$label.plist"
  mkdir -p "$HOME/Library/LaunchAgents"
  set -C
  /usr/bin/perl -pe 's/\@HOME\@/$ENV{HOME}/g' "LaunchAgents/$label.plist.in" > "$plist"
  plutil -lint "$plist"
  launchctl bootstrap "gui/$(id -u)" "$plist"
  launchctl print "gui/$(id -u)/$label"
)
```

启动项只负责运行代理。SSH 客户端需要设置 `SSH_AUTH_SOCK` 或 `IdentityAgent`。普通 GPG 客户端需要选择正确的密钥环。没有交互式图形会话时，不能保证系统能显示授权窗口。

## 升级

先结束进行中的签名、解密和密钥管理操作。对每个已加载的服务分别执行第一条命令，全部停止后再安装，最后重新加载原来的服务。下例以 SSH 为例。

```sh
launchctl bootout "gui/$(id -u)/local.SecureKeyAgent.ssh"
make install
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/local.SecureKeyAgent.ssh.plist"
secure-key-agent security-status
```

若使用前台服务，请用 Ctrl-C 停止，再手动启动。更新程序签名后 macOS 可能重新询问钥匙串访问权限。仓库中的 `make install` 不会自行重启登录服务。

### 旧版指纹策略

`secure-key-agent auth status` 查看可用认证方式及条目策略。标有 `original Touch ID` 的旧条目仍要求原指纹。确认有独立备份并停止对应代理后，按条目选择以下命令。

```sh
secure-key-agent auth upgrade ssh demo
secure-key-agent auth upgrade local-ssh
secure-key-agent auth upgrade gpg
```

先使用原指纹，再验证新策略。程序比对解锁结果，一致后才写回。迁移不导出 SSH 私钥，不改变公钥或 GPG 派生口令。迁移后请勿降级到无法识别新格式的程序。既有原生 ML-DSA-87 签名私钥无法原地更换访问策略。

## 排查

| 现象 | 检查方法 |
|---|---|
| SSH 找不到身份 | 核对 `ssh -G 主机名` 中的 IdentityAgent、IdentityFile 和 `ssh-add -l` 使用的套接字 |
| 每次都要求授权 | 检查 timeout 值、是否有控制终端、是否为同一密钥及同一用途 |
| GPG 找不到密钥 | 对照 `gpgconf --list-dirs homedir` 和 `secure-key-agent vault-path` 下的 gpg 目录 |
| 代理拒绝启动 | 检查 `secure-key-agent security-status`、套接字是否被占用和目录权限 |
| 无法导出 | 检查新路径、父目录和目标卷是否支持 0600 文件权限 |

系统弹窗自动跟随 macOS 语言偏好，支持简体中文、繁体中文、英语、日语及韩语。没有匹配时使用英语。
