# Security and recovery

**English** · [简体中文](SECURITY.zh-CN.md)

[Home](README.md) · [Operations and upgrades](docs/operations.md)

SecureKeyAgent is under development and has not undergone an independent security audit. Try the workflow with temporary keys first. Keep an independent way to recover important accounts and data.

## Plan for device loss

| Key type | What to prepare |
|---|---|
| Native ML-DSA-87 signing key | Distribute and verify the public key. Plan how to rotate keys. You cannot export the device-bound private key or recover signing access from the public key. |
| Imported SSH key | Keep a separately encrypted backup of the original, or [export and verify a copy](docs/ssh.md) while you can still authorize it. Keep another way to log in to the server. |
| Locally generated SSH key file | Set up a second login identity. Copying the encrypted file alone may leave you unable to unlock it on another Mac. |
| GPG | Add a recovery key held on another device as a recipient. Keep your revocation certificate safe and practice recovery in isolation. A revocation certificate cannot decrypt old messages. |

**Only native file signing keeps the long-term signing key inside the Secure Enclave.** SSH and GPG use software private keys. The local Keychain does not automatically provide a portable SSH backup. You also need a recovery plan independent of the device-bound data.

## Before you approve a request

- Depending on system policy, macOS can accept Touch ID, a nearby Apple Watch set up for approval, or your Mac login password. Anyone who knows your login password may be able to approve signatures, decrypt data, or export imported SSH private keys. Enter your password only in a macOS system prompt.
- Check the operation, key, and destination. An SSH or GPG prompt cannot establish which server, file, or program initiated the request. Reject unexpected prompts.
- Scripts and background processes in the same controlling terminal may reuse a time-limited approval. Run `secure-key-agent ssh lock` and `secure-key-agent gpg lock` before switching tasks. Existing remote sessions can continue.
- Avoid agent forwarding and sharing connections. File permissions and code signature checks cannot fully isolate the agent from malicious software running under your account. Other programs can still use any unencrypted private key files you keep.

## Unattended access

L0 allows local processes with access to the relevant socket to use the key. It does not verify the destination server, repository, or command. Persistent personal SSH access adds a device-bound way to unlock the signing key without user presence. A process that obtains these materials and can run on that Mac may operate outside the CLI export rules. Prefer dedicated job keys and limit permissions on the server. Disabling a persistent grant cannot recall copies or close existing connections. See [Access policies](docs/policy.md).

## Runtime protections

`security-status` checks code signatures, the relationship between the parent and worker processes, Hardened Runtime, and core dump limits. It also tests whether the program can lock and clear 64 KiB of memory.

During SSH import, the program uses `mlock` to lock dedicated memory pages before reading the key. If locking fails, the operation stops. SecureKeyAgent clears its buffers with `memset_s` before unlocking and releasing the pages. During signing, it clears the key buffer as soon as it finishes writing to the OpenSSH pipe. With a recent SDK on macOS 27, AES-GCM operates in place. Earlier CryptoKit versions may return temporary Data objects.

Each OpenSSH worker exits after signing once. The GPG proxy releases its native backend when the connection ends. Time-limited approvals retain a system authentication context temporarily. These measures cannot guarantee that every copy in libraries, pipes, or the operating system is erased, especially after an abnormal exit.

## Trust assumptions

The operating system and installed Homebrew toolchain must be trusted. The broker checks the GnuPG location, permissions and signature, then compares code identities during its lifetime. An ad hoc signature does not authenticate the publisher. This assumes the initial installation, dynamic libraries and local account are trusted.

The agent checks file identity, change metadata and revision before reusing an approval. The account owner can still change future settings. Check the operation, key and duration in the system prompt.

## Report a security issue

Use a private reporting channel on the repository’s GitHub Security page if one is available. If there is no private channel, open a public issue only to ask the maintainer how to get in touch privately. Keep exploit details, private keys, passphrases, Keychain contents, and identifying logs out of public reports.
