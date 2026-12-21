# SSH 与 Git

[English](ssh.md) · **简体中文**

[中文首页](../README.zh-CN.md) · [登录后自动启动](operations.zh-CN.md) · [安全与恢复](../SECURITY.zh-CN.md)

## 导入第一把密钥

先准备一把已独立备份的 OpenSSH 密钥。以下示例将它命名为 `demo`。只把导入命令中的路径替换成你的实际私钥路径。

```sh
secure-key-agent ssh import demo /path/to/private_key
secure-key-agent ssh list
secure-key-agent ssh public demo
```

程序用系统 OpenSSH 校验密钥，为每把密钥创建独立的 Secure Enclave ML-KEM-1024 保护密钥，通过 AES-256-GCM 加密输入文件，将加密副本存进本机钥匙串。名称和公钥绑定到密文。源文件仍在原处。原件有口令时，导入和使用都需要在代理所在的前台终端输入，程序不另存原口令。

- 接受当前用户所有、仅本人可读写的 OpenSSH 普通文件，最大 64 KiB。拒绝符号链接。
- 支持 Ed25519、ECDSA P-256/384/521、ML-DSA-44 + Ed25519 和 RSA。RSA 仅使用 SHA-2 签名。系统 OpenSSH 必须支持对应算法。
- 每个数据目录最多 24 个条目。名称可用小写字母、数字、下划线和连字符，长度为 1 至 48，不能以连字符开头。拒绝重名和重复公钥。
- 重新安装时请保持程序路径不变。钥匙串服务名与数据目录相关。

## 启动代理

在第一个终端运行服务。省略名称则提供全部导入身份，也可以指定多个名称。前台服务按 Ctrl-C 停止。导入和移除时先停止当前服务。

```sh
secure-key-agent ssh serve demo
```

在另一个终端执行以下命令。选择只包含公钥的独立路径，避免 SSH 直接读取源文件。若已有同名公钥，请先核对，避免覆盖。

```sh
export SSH_AUTH_SOCK="$(secure-key-agent vault-path)/agent.sock"
ssh-add -l
secure-key-agent ssh public demo > demo.pub
ssh-add -T demo.pub
```

`ssh-add -T` 在本机完成一次签名与验签，不连接服务器。确认公钥已在目标服务器授权后，使用以下命令登录，替换示例账号与主机名。

```sh
ssh -o IdentitiesOnly=yes -o ForwardAgent=no -i "$PWD/demo.pub" user@example.org
```

要长期使用，可在 `~/.ssh/config` 中为指定主机设置 `IdentityAgent ~/.local/share/secure-key-agent/agent.sock`、`IdentityFile`（指向上述公钥）和 `IdentitiesOnly yes`。Git 和 `ssh-add` 还需要在启动它们的环境中设置 `SSH_AUTH_SOCK`。

## 为当前仓库签名

将公钥保存在仓库之外的固定位置。以下命令仅更改当前 Git 仓库。提交签名和推送登录分别需要对应平台的签名公钥与认证公钥登记。

```sh
git config --local gpg.format ssh
git config --local user.signingkey /absolute/path/to/demo.pub
git config --local commit.gpgsign true
```

本地验签还需通过 `gpg.ssh.allowedSignersFile` 指向可信签名者文件。独立文件验签示例使用测试主体和专用命名空间。

```sh
printf 'local test\n' > message.txt
printf 'test %s\n' "$(cat demo.pub)" > allowed_signers
ssh-keygen -Y sign -f demo.pub -n local-test message.txt
ssh-keygen -Y verify -f allowed_signers -I test -n local-test -s message.txt.sig < message.txt
```

## 限时授权与连接复用

```sh
secure-key-agent ssh timeout 10
secure-key-agent ssh timeout
secure-key-agent ssh lock
```

新安装按次确认。可选 1、2、5、10、30 分钟。授权标识包含用户、控制终端、会话号、会话首进程启动时间和公钥。弹窗会显示密钥名称、短指纹、会话号与期限。同一终端下不同进程可以共用授权。更换终端、会话结束或无法核实调用方时，需要重新授权。

计时从首次批准开始，睡眠也计入。调用不续期。修改时长、执行 `ssh lock` 或重启代理会清除授权。锁定不会中断已打开的远端会话。同一终端启动的脚本也可能使用这段授权，请勿开启代理转发。

### 可选的 SSH 连接复用

连接复用仅适用于指定主机。首先在交互式 zsh 启动配置中添加以下代码并打开新终端。

```sh
if [[ -o interactive && -x "$HOME/.local/bin/secure-key-agent" ]]; then
  if SKA_SESSION=$("$HOME/.local/bin/secure-key-agent" ssh session-id 2>/dev/null); then
    export SKA_SESSION
  else
    unset SKA_SESSION
  fi
fi
```

将下列规则加到 SSH 配置末尾。把 `example-host` 替换为现有主机别名，并确保该主机实际使用 `demo` 对应的公钥。

```sshconfig
Match originalhost example-host exec "~/.local/bin/secure-key-agent ssh _mux demo %C"
    ControlMaster auto
    ControlPath ~/.ssh/cm/${SKA_SESSION}-%C
    ControlPersist 10m
```

`ControlPersist` 只计算空闲时间。代理另外校验会话和授权期限，到期时请求主连接停止接受新会话。路径变量仅用于选择套接字。同一用户的恶意程序仍有可能直接访问控制套接字。

## 导出与移除

只可导出已导入的条目。导出命令在本机单独请求系统授权，不能通过 SSH 套接字触发。请核对名称、完整指纹与目标路径。

```sh
secure-key-agent ssh export demo --output /Volumes/Backup/demo
```

请使用已加密、支持文件权限的离线卷。目标必须是新文件，权限为 `0600`。原来没有口令的文件导出后仍是明文，持有它的人可直接使用。取消认证不会创建文件。导出不移除钥匙串条目。

如需移除，先验证独立备份并停止代理。执行 `secure-key-agent ssh remove demo SHA256:完整指纹`，使用 `ssh list` 显示的完整指纹。此命令只删除钥匙串副本。

## 单独生成本地 SSH 密钥

```sh
secure-key-agent ssh generate mldsa44-ed25519
secure-key-agent ssh serve-local
```

也可显式选择 `ecdsa` 生成 P-521 密钥。OpenSSH 在数据目录中创建加密私钥文件和 `identity.pub`，由硬件保护文件解锁口令。每份安装只支持一把这样的本地密钥。`serve-local` 和 `serve` 共用套接字，不能同时运行。前者始终单独授权。
