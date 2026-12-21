# SecureKeyAgent

SecureKeyAgent 是 macOS 上的密钥管理工具，支持两种主要工作流程。

- **在 Secure Enclave 内生成密钥对**。用 `keygen` 创建 ML-DSA-87 签名密钥，用 `sign` 签署文件。签名私钥留在安全芯片内。
- **导入并加密已有 SSH 密钥**。用 `ssh import` 将加密副本保存在本机钥匙串，用 `ssh serve` 提供签名服务。原文件保持不变，签名时 OpenSSH 在普通内存中使用解密后的私钥。

| 命令 | 硬件负责的操作 | 普通进程中的材料 |
|---|---|---|
| `keygen`、`sign` | 生成签名私钥，每次通过系统认证后签名 | 设备绑定的密钥表示、公钥、文件和签名 |
| `ssh import`、`ssh serve` | 每把密钥单独使用 ML-KEM-1024，密文保存在 Keychain | 原文件内容、解封装的共享秘密、OpenSSH 私钥 |
| `ssh generate`、`ssh serve-local` | ML-KEM-1024 保护解锁口令的来源 | 共享秘密、口令与 OpenSSH 软件私钥 |
| `gpg init`、`gpg` | 独立的 ML-KEM-1024 密钥保护口令的来源 | 共享秘密、口令与 GnuPG 软件私钥 |

**要求长期私钥永不进入普通内存时，只使用默认的文件签名功能。** 它生成独立的二进制签名，不能用于 SSH 登录、OpenPGP 或 Git 的 GPG 验签。尚未实现硬件原生 SSH 或 GPG 后量子密钥。

## 授权方式

当前版本新建的密钥使用 Secure Enclave 私钥操作权限和系统用户在场策略。Touch ID、附近符合条件的 Apple Watch 或 Mac 登录密码任一方式即可。macOS 决定可用方式与弹窗布局。**知道登录密码的人也能在这台 Mac 上授权签名和导出已导入的 SSH 私钥。** 登录密码只在系统窗口输入。代理不会接收或保存密码。硬件原生的签名私钥仍不可导出。

合盖时需保持 Mac 唤醒，图形会话可交互。手表需佩戴、已解锁且启用 Mac 的 Apple Watch 授权设置。无交互的远程会话、睡眠状态或关闭手表授权时不能依赖手表。不会因为手表不可用就自动批准请求。

`secure-key-agent auth status` 检查系统能力和条目的保护策略，运行时可能出现钥匙串访问确认。`device owner` 表示系统用户认证，`original Touch ID` 表示原指纹策略。旧版条目不会仅因升级程序而改变。

旧版导入的 SSH 密钥使用 `secure-key-agent auth upgrade ssh NAME` 逐一迁移，原有 GPG 和本地 SSH 口令分别使用 `auth upgrade gpg` 和 `auth upgrade local-ssh`。迁移时先停止对应代理，结束后重新启动。新版先请求原指纹授权，再创建新硬件密钥，验证无交互时拒绝访问，最后请求新授权并比较恢复的对称密钥。相同才写回，取消不改该项。迁移不导出 SSH 私钥，不改变公钥、SSH 私钥密文或 GPG 派生口令。迁移后请勿降级到不支持新格式的程序。

旧的原生 ML-DSA-87 私钥无法原地改变访问策略，如存在则继续由原指纹集保护。新生成的原生密钥使用新策略。请保存离线备份与独立的恢复身份。

## 首次运行

需要 Apple Silicon、macOS 26 或更高版本，以及支持相应 CryptoKit API 的 Swift 工具链。使用 GPG 功能还需要安装 GnuPG。请先阅读[安全边界](#安全边界)，用临时密钥测试并保留独立的离线备份。

```sh
git clone https://github.com/padhialuo0426/SecureKeyAgent.git
cd SecureKeyAgent
make install
export PATH="$HOME/.local/bin:$PATH"
```

安装位置为 `~/.local/bin/secure-key-agent`。以下示例从工程根目录运行。

```sh
secure-key-agent --help
secure-key-agent vault-path
secure-key-agent security-status
secure-key-agent probe
secure-key-agent check
```

`probe` 使用临时密钥测试禁止交互时芯片是否拒绝签名和解封装。`check` 额外要求两次系统认证，不保存测试身份。

## 在 Secure Enclave 内生成密钥对并签名

```sh
secure-key-agent keygen
secure-key-agent sign README.md README.md.sig
secure-key-agent verify "$(secure-key-agent vault-path)/signing.pub" README.md README.md.sig
```

每个数据目录可创建一个硬件签名身份。密钥已存在或签名输出已存在时拒绝覆盖。签名前核对弹窗中的文件长度和 SHA-256 前 16 个十六进制字符，可用 `shasum -a 256 README.md` 对照。签名按文件原始字节计算，整份读入内存，适合常规大小文件。格式为 Pure ML-DSA-87，context 为 UTF-8 字符串 `SecureKeyAgent/file/v1`，公钥 2592 字节，签名 4627 字节。验签前通过可信渠道核对公钥。

数据目录内的 `signing.se` 是硬件绑定的密钥表示。公钥可另存，但无法据此恢复私钥。设备丢失、删除密钥表示都可能导致密钥永久失效。请提前安排身份轮换和独立恢复途径。不要把正式密钥只放在临时工作目录内。

系统认证提示自动跟随 macOS「语言与地区」的首选语言顺序，支持简体中文、繁体中文、英语、日语和韩语。没有匹配的语言时使用英语。

## 导入并加密已有 SSH 密钥

`ssh import` 支持管理多把密钥，导入条目与 `ssh generate` 创建的本地密钥分开存放。每个条目独立生成 Secure Enclave ML-KEM-1024 密钥，通过 AES-256-GCM 封存输入文件，绑定名称与公钥。设备绑定的密钥表示、封装密文、加密副本与公钥元数据存入 macOS 本机 Keychain 通用密码条目，关闭同步。此功能不在「密码」App 中创建网站密码。钥匙串服务名与数据目录路径相关，升级时请保留安装位置。重新编译后，钥匙串可能再次请求访问授权。

导入通过系统 OpenSSH 校验源文件，源文件不变。只接受当前用户所有且组和其他人无权限的普通文件，拒绝符号链接，格式必须是 OpenSSH 私钥，最大 64 KiB。支持 Ed25519、ECDSA P-256/384/521、ML-DSA-44 + Ed25519、RSA（签名仅 SHA-2）。每个目录最多 24 把，命名使用 1–48 位小写字母、数字、下划线、连字符，首位不能为连字符。重名或重复公钥会被拒绝。

以下是示例，请改用你自己的测试文件路径。名称和指纹会用于提示，避免在名称里写敏感信息。

```sh
secure-key-agent ssh import demo /path/to/test_private_key
secure-key-agent ssh list
secure-key-agent ssh public demo > demo.pub
secure-key-agent ssh serve demo
```

不加名字时加载本目录的全部导入条目，也可以用 `ssh serve first second` 只提供选定的密钥。代理前台运行，Ctrl-C 停止。运行期间不能导入或删除。另开终端，在同一工作目录里使用子 shell，测试完自动恢复环境。

```sh
(
  export SSH_AUTH_SOCK="$(secure-key-agent vault-path)/agent.sock"
  ssh-add -l
  printf 'local test\n' > message.txt
  printf 'test %s\n' "$(cat demo.pub)" > allowed_signers
  ssh-keygen -Y sign -f demo.pub -n local-test message.txt
  ssh-keygen -Y verify -f allowed_signers -I test -n local-test -s message.txt.sig < message.txt
)
```

请求签名授权时会显示密钥名与 SHA-256 公钥指纹前 12 个 Base64 字符。弹窗不证明请求来源、主机或文件内容。签名子进程经系统认证解封装，再用匿名管道向一次性 OpenSSH 工作进程传递密钥。原文件若有口令，导入和使用时还需在代理所在的前台终端输入，口令不另存。导入阶段会在短时 OpenSSH 进程中验证原始密钥。只有硬件封装私钥不离开芯片，SSH 私钥在普通内存中使用。请勿启用代理转发。

停止代理后，通过 `secure-key-agent ssh remove demo SHA256:完整指纹` 删除对应的钥匙串副本。完整指纹取自 `ssh list`，不能用弹窗中的短指纹。源文件不受影响，若原件仍为明文，其他程序仍能直接使用。不要把封存副本当作唯一备份。

## 按终端会话和密钥限时授权

对 `ssh serve` 管理的导入密钥，可选 **1、2、5、10、30 分钟**。新安装未设置时逐次认证。以下命令依次设置为 10 分钟、查看当前值、撤销所有现有签名授权。设置变更和撤销会使现有授权失效，无需重启。撤销不会影响已完成的签名或已打开的 SSH 会话。

```sh
secure-key-agent ssh timeout 10
secure-key-agent ssh timeout
secure-key-agent ssh lock
```

首次批准后按连续时钟计时，包括睡眠。后续签名不延长截止时间。同一终端下不同的 ssh、ssh-keygen 或 Git 进程可以共用同一把密钥的系统认证上下文。每次签名仍会重新解封装，清零受控缓冲区，回收一次性 OpenSSH 工作进程。认证提示中的 SID 为终端会话号。

- 代理从本地套接字取得连接方身份，检查 UID、控制终端、会话号和会话首进程的启动时间。不同终端、不同密钥各自授权。会话首进程结束、超时、手动撤销、配置变化或代理重启时旧授权失效。无法可靠识别终端时逐次验证。
- **同一终端启动的其他程序也能在有效期内请求这把密钥签名**，包括脚本和后台任务。不要共享已授权的终端或转发代理。终端复用工具以实际的控制终端和会话为准。切换到不可信任务前请先执行 `ssh lock`。
- 私钥导出、硬件原生文件签名和 `ssh serve-local` 不复用 SSH 授权。GPG 具有独立的计时和撤销设置。

### 可选的 OpenSSH 连接复用

下列配置仅适用于需要复用的主机。示例假定已导入名为 `demo` 的密钥，使用默认安装路径。先在交互式 zsh 的启动配置里为本终端设置路径标识，然后打开新的终端。

```sh
if [[ -o interactive && -x "$HOME/.local/bin/secure-key-agent" ]]; then
  if SKA_SESSION=$("$HOME/.local/bin/secure-key-agent" ssh session-id 2>/dev/null); then
    export SKA_SESSION
  else
    unset SKA_SESSION
  fi
fi
```

在对应的 Host 设置后追加以下规则。替换主机别名和密钥名，并确保该主机通过 IdentityAgent 与 IdentitiesOnly 使用对应的代理公钥。

```sshconfig
Match originalhost example-host exec "~/.local/bin/secure-key-agent ssh _mux demo %C"
    ControlMaster auto
    ControlPath ~/.ssh/cm/${SKA_SESSION}-%C
    ControlPersist 10m
```

`ControlPersist` 控制空闲时间。连接前的检查还会核对内核会话、密钥授权和控制套接字。到期时代理请求 OpenSSH 停止接受新的复用连接，现有远端命令可继续执行。路径标识仅用于区分套接字，不能用作认证凭证。拒绝共享时会走普通 SSH 认证。控制套接字由同一 macOS 用户拥有，不能阻止同一用户下的恶意程序直接指定套接字。不要将此功能当作进程安全沙箱。

## 经系统授权导出已导入的 SSH 私钥

仅适用于 `ssh import` 创建的单个本机钥匙串条目。可在代理运行时使用。导出不通过 Agent 套接字，不能从 SSH 客户端远程调用。Secure Enclave 内生成的硬件私钥无法导出。

先确认备份卷已解锁、加密，且路径没有被云盘同步。选择新的文件名。以下示例中的 `demo` 指测试密钥。

```sh
secure-key-agent ssh list
secure-key-agent ssh export demo --output /Volumes/Backup/demo
```

- 逐把授权。弹窗会明确写明导出私钥，显示名称、短指纹和目标路径，长路径可能被系统截短。终端会显示完整指纹和路径。请核对后再批准。
- 成功后恢复与导入时相同的 OpenSSH 文件。原来没有口令就是明文，拥有该文件即可绕过系统授权使用这把密钥。原来有口令则保留原口令。请不要把备份当作仍受设备绑定保护的副本。
- 不会覆盖已有文件、跟随目标文件符号链接或把密钥写到标准输出。不创建目录。只允许新建权限为 0600 的普通文件。建议使用启用文件所有权的加密 APFS 卷。取消认证不创建文件。
- 导出后核对公钥指纹。若备份用于恢复，请另行测试签名并安全推出备份盘。导出不会删除源文件或钥匙串条目。

## 本地 OpenSSH 密钥与 GnuPG

只用新身份测试。安装版本使用 `~/.local/share/secure-key-agent`，其他独立副本及开发构建仍使用各自二进制文件旁的 `vault/`，不会迁移现有身份。先选定私有、可信、稳定的短目录，初始化后不要更改路径。Unix 套接字有路径长度限制。除导入条目外，每份安装支持一把独立的本地 SSH 密钥和一个专属 GnuPG 目录。

### 生成本地 SSH 密钥

系统 OpenSSH 生成密钥，Secure Enclave 保护文件的解锁口令。`ssh serve-local` 和 `ssh serve` 共用一个套接字，启动前请先停止另一项服务。

```sh
secure-key-agent ssh generate mldsa44-ed25519
secure-key-agent ssh serve-local
```

创建时按提示完成两次系统授权。传统 P-521 可以显式指定 `ecdsa`。在同目录第二个终端执行下面的命令，仅为这次调用指定套接字。

```sh
data=$(secure-key-agent vault-path)
SSH_AUTH_SOCK="$data/agent.sock" /usr/bin/ssh-add -T "$data/identity.pub"
```

只有数据目录中的 `identity.pub` 可以分发。使用 Ctrl-C 停止服务。只处理列举公钥与签名，单连接串行，不支持 Agent 转发的来源校验。请关闭 Agent 转发。SSH 连接复用无需新的签名。

### GPG

下面的示例仅用于一次性测试，身份一天后到期。使用本机 Homebrew 的 GnuPG 2.5.24。

```sh
secure-key-agent gpg init
secure-key-agent gpg --batch --quick-gen-key 'Test <test@example.invalid>' brainpoolP512r1 cert,sign 1d
fp=$(secure-key-agent gpg --with-colons --list-keys | awk -F: '/^fpr:/{print $10;exit}')
secure-key-agent gpg --batch --quick-add-key "$fp" ky1024_bp512 encr 1d
secure-key-agent gpg --batch -r "$fp" -o sample.gpg -se README.md
secure-key-agent gpg --batch -o recovered.md -d sample.gpg
cmp README.md recovered.md
```

该组合只有加密是混合后量子算法，签名仍为 ECDSA。包装器直接转交 GPG 参数，只运行自己的可信命令。请勿传入其他密钥目录、外部配置、替代口令参数或用于其他密钥和对称密码。目录中的身份共享派生口令。重要数据请始终另设可恢复的收件人。

### GPG 按终端、密钥与用途授权

```sh
secure-key-agent gpg timeout 10
secure-key-agent gpg timeout
secure-key-agent gpg lock
```

第一条设置时长，第二条查看，第三条撤销全部 GPG 授权。可选 1、2、5、10、30 分钟，不影响 SSH。调整时长会清除现有授权。首次通过系统认证后计时，之后使用不续期。操作失败不会建立可复用授权。已批准并正在执行的操作不会被撤回。

**服务部署**：先用 `secure-key-agent gpg init` 初始化专用密钥环。需要让 GPG 使用这一目录，已有其他密钥环时不要直接覆盖。仅在没有其他进程监听专用目录下的 `S.gpg-agent` 时启动 `secure-key-agent gpg serve`。前台运行和 launchd 托管二选一。通过 launchd 托管时，使用 `LaunchAgents/local.SecureKeyAgent.gpg.plist.in`，把 `@HOME@` 替换为用户主目录的绝对路径，将结果放在 `~/Library/LaunchAgents/local.SecureKeyAgent.gpg.plist`。先停止该专用目录原有的 gpg-agent，再用 launchctl bootstrap 加载服务。已部署的服务不要重复加载。

```sh
launchctl print "gui/$(id -u)/local.SecureKeyAgent.gpg"
GNUPGHOME="$(secure-key-agent vault-path)/gpg" gpg-connect-agent --no-autostart 'GETINFO version' /bye
```

在同一控制终端使用同一把密钥时，签名与解密仍需要各批准一次。代理根据内核会话身份、GnuPG keygrip 和实际 PKSIGN 或 PKDECRYPT 操作区分授权。混合密钥使用完整的 keygrip 组合。提示包含操作、keygrip 前缀、会话 SID 和时长。关闭终端、手动锁定、重启服务、到期或设置变更都会终止后续复用。请留意同一终端里的脚本、子进程和后台任务也能复用对应授权。

- 只有可验证为本机 Homebrew GPG 且具有控制终端的调用才参与复用。未知来源和私钥导出等其他操作不使用已有授权。不会从客户端传来的 ttyname、PID 或提示文案判断终端。
- 服务为每个客户端连接单独运行原生 gpg-agent --server，使用独立的管道和 Pinentry。保留 no-allow-loopback-pinentry、ignore-cache-for-signing 与零缓存配置。使用独立系统认证上下文，代理不以明文保存口令。普通 GET_PASSPHRASE 请求不能取用专属密钥环的派生口令。请为纯对称加密及需要自行输入口令的其他身份使用独立密钥环。
- 该服务只提供标准 OpenPGP Assuan 套接字，不提供原生代理的 SSH、extra、browser 附加套接字。SSH 继续使用独立的 SecureKeyAgent 服务。升级安装后应重新加载两个 LaunchAgent。停止服务前先结束正在进行的操作。

## 在 Xcode 打开

在终端执行 `open -a Xcode Package.swift`。选择 SecureKeyAgent 方案和 My Mac。按 ⌘B 编译，⌘U 运行单元测试，⌘R 运行命令行程序。要传参，在 Product → Scheme → Edit Scheme → Run → Arguments 里把 `probe` 或 `vault-path` 加到 Arguments Passed On Launch。每个命令行参数单列一项。

Xcode 的 Debug 程序使用自身旁边的 vault，钥匙串命名空间也与安装版分开。清理 DerivedData 可能导致开发身份丢失，开发时请只用临时密钥。编译不会覆盖已安装的命令。集成测试单独在终端运行。

## 构建与回归测试

测试环境为 Apple Silicon、macOS 27.3、Swift 6.4.4。包最低部署目标 macOS 26，需相应 SDK 和支持所用算法的硬件。SSH 混合算法需系统 OpenSSH 支持。GPG 工具固定使用 `/opt/homebrew/bin`。更新二进制前停止运行中的代理。

```sh
make install
secure-key-agent security-status
make test
swift Tests/Keychain.swift
```

使用 `make release` 生成启用 Hardened Runtime 的 `.build/signed/secure-key-agent`。`make install` 会在严格校验代码签名并完成进程自检后原子替换安装文件。安装位置的程序会检查 Hardened Runtime，直接复制普通 SwiftPM 或 Xcode Debug 产物会导致启动失败。

默认使用本机 ad hoc 签名。它没有可验证的开发者身份，也不提供公证或防止替换后重新签名的保证。已有签名证书时可用 `make install SIGN_IDENTITY="证书名称或指纹"`。更换签名或升级后，钥匙串可能重新询问是否允许访问。

集成测试只在临时目录单独编译 `INTEGRATION_FIXTURE` 模拟解锁版本，仍用真实 OpenSSH 和 GnuPG。拒绝授权、重复创建、重复服务和直接调用助手的错误输出属于预期。不要在正式构建中添加此编译标志。查看 [验证记录](TESTING.md)。

## 内存和进程保护

`secure-key-agent security-status` 不会读取私钥或触发 Touch ID。它测试当前进程能否锁定并清零 64 KiB，检查 Core Dump 软硬限制、当前签名和 Hardened Runtime 标志，并启动同版本子进程校验父进程。

- SSH 导入使用独占的匿名内存页，先 `mlock` 再读文件。读取、解密和口令输出缓冲区无法锁定时操作失败。退出作用域时用 `memset_s` 清零整页，随后解锁并释放。签名时向 OpenSSH 管道写完即擦除自己的私钥缓冲区。
- macOS 27 与 Swift 6.4 SDK 支持 CryptoKit AES-GCM 原地加解密，保持原有密文格式与认证数据。较旧环境的解密 API 会先返回临时 Data，复制到锁页后尽快清零。可用自检确认具体路径。
- 钥匙串签名子进程校验父进程路径、PID、签名有效性和 CodeDirectory 哈希。升级后应重启旧代理。SSH 和 GPG 助手依然分别检查预期的 OpenSSH 或 GnuPG 调用路径。

## 安全边界

- 锁页仅覆盖本程序直接管理的指定缓冲区，不能覆盖 CryptoKit 内部、内核管道、OpenSSH 或 GnuPG 的全部副本。加固不会将导入密钥变为硬件原生密钥。

- 除明确启用的 SSH 和 GPG 限时授权以外，每次操作独立创建 LAContext。程序不保存登录密码。口令助手会清零自行管理的口令输出缓冲区，不能证明外部程序的全部内存副本都被覆写。
- OpenSSH 工作进程在一次签名后终止。限时授权期间，专属的 SecureKeyAgent 子进程保留系统认证上下文。GPG 原生口令缓存关闭，启用代理后按连接回收原生后端。异常退出和强制结束可能跳过清理。不能保证每个 GPG 内部运算都单独弹窗。
- SSH 和 GPG 的系统认证提示用于确认密钥解锁，无法证明请求属于预期主机或文件。用户目录权限、父进程路径和套接字检查无法防御同一用户下的恶意软件。只批准刚刚主动触发的请求。
- 本地 SSH 密钥和 GPG 的口令派生保留原版的 HKDF 上下文以免改变派生结果。此版本未做自动迁移。未经独立安全审计，不要删除已有登录或备份途径。

`Tests/Keychain.swift` 使用安装版的独立副本与自动生成的临时密钥，调用真实本机钥匙串，结束时清理测试条目。
