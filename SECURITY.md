# Security and recovery

**English** · [简体中文](SECURITY.zh-CN.md) · [Home](README.md)

SecureKeyAgent 1.0.0 has not had an independent security audit. Test a disposable identity before relying on the app for access to an important account. The current local disk image is ad hoc signed. It has no Apple notarization ticket or verified publisher identity.

## Before approving a request

Check the operation, key, intended file and duration. A prompt cannot prove which server, repository or application initiated a request. Cancel unexpected prompts. Enter your Mac password only in a system authentication window. Depending on macOS settings, Touch ID, Apple Watch or the login password may authorize private operations. Anyone who knows your login password may be able to approve them.

[Access levels](docs/en/access.md) control new private operations. Scripts in the same terminal can reuse session approvals. An unattended grant can allow another local process with socket access to use the key. Avoid forwarding the agent or sharing connections. Revoking an approval does not close an existing remote session.

## What the app protects

| Item | Protection and limits |
| --- | --- |
| Secure Enclave key | The private key stays in hardware. The stored handle depends on that device. |
| SSH and OpenPGP software keys | Secure Enclave protects unlocking material. Software keys can enter process memory during use. Clearing managed buffers cannot guarantee removal of every system or library copy. |
| Library access rules | The principal policy is a Keychain item. The library holds a policy marker and separate SSH and GPG revocation state. A compromised account or operating system remains a risk. |
| Local backup | A new device-bound key protects the authenticated archive. Restoring requires approval on that Mac. The archive excludes access rules and unattended grants. Protect it from loss or unauthorized use. |

The app verifies the signature and location of its bundled helper and GnuPG tools. A separately installed, validated Homebrew GPG client can also connect. Trust in the source, build tools, system libraries and macOS account is required.

## Prepare for device loss

- Keep a separate working login for each SSH destination. Test it before removing an existing account key.
- Include an independent recovery recipient when encrypting important data. Keep OpenPGP revocation certificates separately. Revocation does not recover plaintext.
- Distribute verified public keys for file signatures and plan how to replace the signing identity.
- Practice [same-Mac recovery](docs/en/backup.md) before reinstalling. Do not treat an archive, a public key or a copy of the library folder as a portable private key.

## Report a security issue

Use the repository’s [Security page](https://github.com/padhialuo0426/SecureKeyAgent/security) to look for a private reporting channel. If none is available, request a private contact without disclosing details. Never post private keys, backup archives, passwords, account identifiers or unredacted logs.
