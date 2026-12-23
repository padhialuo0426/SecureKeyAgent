# SecureKeyAgent

**English** · [简体中文](README.zh-CN.md)

Approve SSH and Git signatures, GPG signatures, and GPG decryption on your Mac with Touch ID, Apple Watch, or your login password. You can approve each request individually or let commands in the same terminal reuse an approval for a fixed time.

SecureKeyAgent is a Swift command-line tool that uses macOS Keychain and the Secure Enclave. It also supports standalone ML-DSA-87 file signatures.

Run `make app` to build the [SwiftUI Key Manager preview](docs/manager.md). Its separate library supports OpenSSH, GnuPG and Secure Enclave key generation, including new OpenPGP subkeys.

| What you want to do | Where to start | How the private key is used |
|---|---|---|
| Use existing keys with SSH and Git | [Import an SSH key](docs/ssh.md) | Keychain stores an encrypted copy. OpenSSH signs in process memory. |
| Sign or encrypt files with GPG | [Set up GnuPG](docs/gpg.md) | GnuPG uses a dedicated keyring. The Secure Enclave protects the secret used to unlock it. |
| Keep a signing key inside the Secure Enclave | [Sign a file with hardware](docs/signing.md) | The Secure Enclave generates the ML-DSA-87 key pair and signs the file. |

**Importing an SSH key leaves the original file in place.** Read the [security and recovery guide](SECURITY.md) before using production keys. Standalone hardware signatures use a separate format and cannot be used for SSH login or OpenPGP signing.

## Install

Use a Mac with Apple silicon, macOS 26 or later, and a Swift toolchain with the required CryptoKit APIs. Xcode 27 or later is recommended. SecureKeyAgent uses the system OpenSSH. Only the GPG features require a separate [GnuPG installation](docs/gpg.md).

For a fresh installation, run the following commands. If you already run an agent, follow the [upgrade instructions](docs/operations.md) first.

```sh
git clone https://github.com/padhialuo0426/SecureKeyAgent.git
cd SecureKeyAgent
make install
export PATH="$HOME/.local/bin:$PATH"
secure-key-agent security-status
secure-key-agent probe
```

`security-status` checks code signing, runtime protections, and memory locking. `probe` uses temporary keys to confirm that the Secure Enclave denies unattended access. Neither command needs a production key. Installation leaves your SSH configuration and GPG keyring untouched. Background services are optional and start separately.

## Sign your first file

This example creates a persistent hardware signing identity and signs a small file. Skip the first command if you already have a signing identity.

```sh
secure-key-agent keygen
printf 'Hello, SecureKeyAgent!\n' > message.txt
secure-key-agent sign message.txt message.sig
secure-key-agent verify "$(secure-key-agent vault-path)/signing.pub" message.txt message.sig
```

Approve the signing request when macOS prompts you. `Verified · ML-DSA-87` confirms that the signature matches the file and public key. A recipient can verify the signature with the file, the signature, and a public key they have independently authenticated.

## Choose an access policy

| Level | Policy | Behavior |
|---|---|---|
| L0 | `auto` | Unattended after explicit approval. Temporary by default for personal keys, with persistent access available for SSH |
| L1 | `session` | Reuse approval by terminal and key, separately for GPG signing and decryption |
| L2 | `always` | Require fresh approval every time |
| L3 | `deny` | Refuse private operations without a prompt. Public key queries and verification remain available |

**Use L0 with care.** Other programs with socket access may use the key. Running `ssh lock` leaves persistent L0 active. Read the [policy guide](docs/policy.md) first.

```sh
secure-key-agent policy list
secure-key-agent help policy
secure-key-agent help completion
```

## Reuse an approval

If you sign a Git commit and push with the same SSH key in the same terminal, you can approve both operations once. GPG keeps separate timers for signing and decryption.

| Action | SSH | GPG |
|---|---|---|
| Show the current duration | `secure-key-agent ssh timeout` | `secure-key-agent gpg timeout` |
| Set a 10-minute window | `secure-key-agent ssh timeout 10` | `secure-key-agent gpg timeout 10` |
| Revoke approvals immediately | `secure-key-agent ssh lock` | `secure-key-agent gpg lock` |

Choose **1, 2, 5, 10, or 30 minutes**. The timer starts at the first approval. Later requests never extend it. A different terminal or key requires a new approval.

Scripts in the same terminal can also use an active approval. Revoke it before running untrusted commands. Exporting an SSH private key always requires separate approval.

Start the corresponding [SSH](docs/ssh.md) or [GPG](docs/gpg.md) agent to use this feature. New installations use **L1 session, 10 minutes**. See [Access policies and shell completion](docs/policy.md) for per-key overrides, unattended jobs and explicit denial.

## Guides

- [SSH and Git](docs/ssh.md) · Import keys, sign commits, reuse approvals, export and remove keys
- [GnuPG](docs/gpg.md) · Set up a dedicated keyring, use hybrid encryption, and manage approvals
- [Hardware file signing](docs/signing.md) · Manage signing identities and verify signatures
- [Operations](docs/operations.md) · Configure login services, upgrade, and troubleshoot
- [Development](docs/development.md) · Explore the Swift package, build in Xcode, and run tests
- [Security and recovery](SECURITY.md) · Understand the protection boundaries, plan backups, and report issues

## License

Copyright 2026 Padhia Luo. SecureKeyAgent is licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution. macOS components, OpenSSH, and GnuPG are supplied separately and retain their respective licenses.
