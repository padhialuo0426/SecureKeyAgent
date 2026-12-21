# 在 Secure Enclave 中签署文件

[English](signing.md) · **简体中文**

[中文首页](../README.zh-CN.md) · [备份与恢复](../SECURITY.zh-CN.md)

`keygen` 为当前数据目录创建一个 ML-DSA-87 签名身份，已有身份不会被覆盖。生成后妥善保留数据目录和公钥。这个身份不能导出私钥或迁移到另一台 Mac。

```sh
secure-key-agent keygen
secure-key-agent sign document.pdf document.pdf.sig
secure-key-agent verify "$(secure-key-agent vault-path)/signing.pub" document.pdf document.pdf.sig
```

签名之前，请核对弹窗中的文件大小和 SHA-256 前 16 个十六进制字符。可以用 `shasum -a 256 document.pdf` 查看完整摘要。工具会把文件一次读入内存，适合常规大小的文件。已经存在同名签名时会拒绝覆盖。

## 把签名交给收件人

发送原文件、签名及 `signing.pub`。通过独立可信渠道核对公钥指纹。收件人无需持有私钥，使用收到的公钥运行以下命令即可。

```sh
secure-key-agent verify signing.pub document.pdf document.pdf.sig
```

| 项目 | 约定 |
|---|---|
| 签名算法 | Pure ML-DSA-87 |
| 上下文 | UTF-8 编码的 `SecureKeyAgent/file/v1` |
| 输入 | 文件原始字节 |
| 公钥 | 2592 字节，二进制 |
| 签名 | 4627 字节，二进制 |

上下文是签名的一部分。验签端必须使用同样的上下文。此格式独立于 SSH 的 SSHSIG 和 OpenPGP。不同用途请分别使用 [SSH](ssh.zh-CN.md) 或 [GPG](gpg.zh-CN.md) 命令。
