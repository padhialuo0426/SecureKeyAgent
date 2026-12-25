<p align="center">
  <img src="docs/assets/icon.png" width="112" alt="SecureKeyAgent">
</p>

<h1 align="center">SecureKeyAgent</h1>

<p align="center">
  A native macOS app for managing SSH, OpenPGP, and Secure Enclave keys in one place.
</p>

<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a>
</p>

---

SecureKeyAgent brings your SSH identities, OpenPGP certificates, and Secure Enclave keys into a single macOS app. Instead of juggling raw private key files and background daemons by hand, you can inspect fingerprints, decide which keys are exposed to your terminal or apps, and approve sensitive operations natively through Touch ID, Apple Watch, or your Mac password.

**Latest release:** `v1.3.4` · Apple silicon · Requires macOS 27 or later for the distributed DMG

## What it does

- **Unified key library** — Manage OpenSSH, GnuPG (OpenPGP), and Apple Secure Enclave keys side by side, including hybrid post-quantum algorithms where supported.
- **Native macOS approval** — Control access per key with four levels (`L0` unattended, `L1` terminal session, `L2` ask every time, `L3` blocked), backed by macOS authentication.
- **On-demand background services** — Run the bundled SSH agent and GnuPG agent as macOS Login Items only when you need them.
- **Full key lifecycle** — Handle key rotation, OpenPGP expiration and revocation, SSH Key Revocation Lists (`.krl`), encrypted Argon2id backups (`.skalibrary`), and local activity logs.

## Installation

Download the latest disk image from [GitHub Releases](https://github.com/padhialuo0426/SecureKeyAgent/releases/latest):

1. Open `SecureKeyAgent-1.3.4-macOS-arm64.dmg` and drag **SecureKeyAgent** into **Applications**, then eject the disk image.
2. Launch the app and click **Open Library**. If macOS asks for Keychain access, double-check that the request comes from the bundled helper before allowing it.
3. Click **New Key** (`⌘N`) to create your first identity — or, if you already have a backup from this Mac, [restore it first](docs/en/backup.md) while the library is still empty.
4. Open **Settings (`⌘,`) → Services** to turn on SSH or GPG whenever you're ready, and use **Settings → Shell** to configure your terminal environment.

> [!NOTE]
> SecureKeyAgent bundles its own copy of GnuPG and uses the OpenSSH tools built into macOS. Because the published DMG is currently ad hoc signed and not notarized by Apple, macOS Gatekeeper may block it on first launch — verify the release source and checksum before opening it.

> [!IMPORTANT]
> **Upgrading from an older build?**
> - If you're coming from `1.1.0` or an early `1.2.0` build without the production update key, install a current release manually once. After that, you can update from inside the app via **Check for Updates…** (see [Software updates](docs/en/services.md#software-updates)).
> - Starting with `1.3.0`, SecureKeyAgent only reads **Argon2id v1** (`.skalibrary`) backups. Older experimental archives cannot be restored directly, so keep your existing library intact until you've verified a fresh backup.

## Documentation

| What you want to do | Guide |
| --- | --- |
| Create your first SSH key and test a login | [Getting started](docs/en/start.md) |
| Work with OpenSSH, OpenPGP subkeys, and Secure Enclave file signing | [Key types & daily operations](docs/en/keys.md) |
| Renew or revoke OpenPGP certificates, or export an SSH KRL | [Revocation & renewal](docs/en/keys.md#openpgp-revocation-and-renewal) |
| Replace an aging key without locking yourself out | [Rotating a key](docs/en/keys.md#rotate-a-key) |
| Enable SSH/GPG agents, connect terminals, or troubleshoot warnings | [Background services & updates](docs/en/services.md) |
| Understand `L0`–`L3` policies, session timeouts, and active grants | [Access levels & activity log](docs/en/access.md) |
| Back up your library or move software keys to another Mac | [Backup & restore](docs/en/backup.md) |

> [!WARNING]
> **A public key can never recover a lost private key.** Before relying on SecureKeyAgent for critical servers or encrypted data, read [Security and recovery](SECURITY.md) and make sure you always have an independent way to sign in or decrypt important files.

## Community & license

- [GitHub Releases](https://github.com/padhialuo0426/SecureKeyAgent/releases) · [Security & recovery](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [License](LICENSE)

SecureKeyAgent itself is licensed under the **Apache License 2.0**. Bundled GnuPG components remain under their respective licenses, with matching upstream sources and notices included in the **Sources** folder inside each DMG.
