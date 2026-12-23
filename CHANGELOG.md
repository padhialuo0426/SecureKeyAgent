# Release notes

**English** · [简体中文](CHANGELOG.zh-CN.md) · [Home](README.md)

## 1.1.0 · 2026-12-23

- Drag the divider to resize the key list. Switching keys now keeps the divider in place.
- Identify L0 by its gold lock, text and arrow in light and dark modes. Choose temporary or persistent access per key. Named SSH keys also support L1.
- Right-click a key for common actions. Import SSH keys, export a selected key to an encrypted same-Mac archive or confirm deletion by fingerprint.
- Plaintext export for eligible SSH software keys requires typed confirmation and separate authentication. Secure Enclave and FIDO private keys cannot be exported.
- Click the version button to open the repository and license information.

Secure Enclave retains its hardware authentication requirements. A persistent setting remembers the policy, not an authenticated session.

## 1.0.0 · 2026-12-23

First macOS app release for Apple silicon. This build requires macOS 27 or later.

- Search SSH, GnuPG and Secure Enclave keys, inspect fingerprints and export public material.
- Generate keys, add OpenPGP subkeys and sign or verify files with a hardware signing key.
- Manage SSH and GPG as independent login services and configure fixed approval windows.
- Identify unattended keys by a gold open-lock label in light and dark appearances.
- Back up personal keys for restoration on the same Mac. Restore into an empty library with fresh access defaults.

The local disk image is ad hoc signed and not notarized. Review [installation](README.md) and [recovery limits](docs/en/backup.md) before use.
