<p align="center"><img src="docs/assets/icon.png" width="112" alt="SecureKeyAgent"></p>

# SecureKeyAgent

**English** · [简体中文](README.zh-CN.md)

SecureKeyAgent is a Mac app for managing SSH, OpenPGP and Secure Enclave keys. Choose which keys your apps can use, review their fingerprints and approve private operations through macOS.

**Version 1.3.2** · Apple silicon · macOS 27 or later for this disk image

[Download the latest published release](https://github.com/padhialuo0426/SecureKeyAgent/releases/latest). From 1.1.0 or a 1.2.0 build without a trusted signer, install the first release with an enrolled public key manually. Subsequent versions can [check for updates](docs/en/services.md#software-updates) from the app menu or About window.

**Keep the original library before upgrading.** Version 1.3.0 reads only Argon2id v1 backups. Earlier experimental archives cannot be restored directly. See [Backup and Restore](docs/en/backup.md).

## Install and open

1. Open `SecureKeyAgent-1.3.2-macOS-arm64.dmg` and drag **SecureKeyAgent** to **Applications**. Eject the image.
2. Launch the app and choose **Open Library**. Review any Keychain request from the bundled helper.
3. Choose **New Key** (⌘N) or restore a [backup from this Mac](docs/en/backup.md) before creating a key. Open **Background Services** to enable SSH or GPG.

The app includes GnuPG. macOS supplies OpenSSH. The local build uses ad hoc signing and has no Apple notarization ticket. If macOS blocks it, verify its source before proceeding.

## What would you like to do?

| Goal | Guide |
| --- | --- |
| Create an SSH identity and check the public key | [First key](docs/en/start.md) |
| Add an OpenPGP encryption subkey or sign a file | [Key types and operations](docs/en/keys.md) |
| Revoke or renew a certificate or export an SSH KRL | [Key management](docs/en/keys.md#openpgp-revocation-and-renewal) |
| Connect clients, restart a service or resolve a warning | [Background services](docs/en/services.md) |
| Decide when macOS asks for approval | [Access levels](docs/en/access.md) |
| Replace a key and test the new identity | [Rotate a key](docs/en/keys.md#rotate-a-key) |
| Review signing, decryption and policy changes | [Activity log](docs/en/access.md#activity-log) |
| Reinstall or transfer software keys to another Mac | [Backup and recovery](docs/en/backup.md) |

**A public key cannot restore a private key.** Before relying on a new identity, read the [security and recovery limits](SECURITY.md). Keep an independent way to sign in or decrypt important data.

[GitHub Releases](https://github.com/padhialuo0426/SecureKeyAgent/releases) · [Contributing](CONTRIBUTING.md) · [License](LICENSE)

SecureKeyAgent uses Apache 2.0. The bundled GnuPG components retain their own licenses. The disk image includes matching sources and notices in **Sources**.
