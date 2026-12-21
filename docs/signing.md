# Sign files with the Secure Enclave

**English** · [简体中文](signing.zh-CN.md)

[Home](../README.md) · [Backup and recovery](../SECURITY.md)

`keygen` creates one ML-DSA-87 signing identity in the current data directory. It refuses to overwrite an existing identity. Keep the directory and the public key safe. You cannot export the private key or move the signing identity to another Mac.

```sh
secure-key-agent keygen
secure-key-agent sign document.pdf document.pdf.sig
secure-key-agent verify "$(secure-key-agent vault-path)/signing.pub" document.pdf document.pdf.sig
```

Before approving a signature, check the file size and the first 16 hexadecimal characters of the SHA-256 digest in the prompt. Run `shasum -a 256 document.pdf` to see the full digest. The tool reads the entire file into memory, so choose a file that fits comfortably in memory. It refuses to overwrite an existing signature.

## Send a signature to a recipient

Send the original file, the signature, and `signing.pub`. Verify the public key fingerprint through a separate trusted channel. The recipient can verify the file using the public key alone.

```sh
secure-key-agent verify signing.pub document.pdf document.pdf.sig
```

| Property | Value |
|---|---|
| Signature algorithm | Pure ML-DSA-87 |
| Context | `SecureKeyAgent/file/v1` encoded as UTF-8 |
| Input | Original file bytes |
| Public key | 2,592 bytes, binary |
| Signature | 4,627 bytes, binary |

The context is part of the signature. A verifier must use exactly the same context. This standalone format is distinct from SSHSIG and OpenPGP. For those formats, use the [SSH](ssh.md) or [GPG](gpg.md) commands.
