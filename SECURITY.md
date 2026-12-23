# Security and recovery

**English** · [简体中文](SECURITY.zh-CN.md) · [Home](README.md)

SecureKeyAgent 1.3.0 has not had an independent security audit. Test a disposable identity before relying on the app for access to an important account. The current local disk image is ad hoc signed. It has no Apple notarization ticket or verified publisher identity.

## Trusting updates

Verify the first installer independently. In-app updates check a signature over the repository, version, filename, size and SHA-256 digest using a [bundled public key](Resources/Updates/allowed_signers). Updates use a dedicated signer and signature namespace. Version 1.3.0 uses a dedicated Secure Enclave P-256 key with per-signature user approval. Its OpenSSH fingerprint is `SHA256:FfV1GPXE9n+EAV0Qhlf8YGHqbCDpoyMNNP1FIK31AtY`. Verify this fingerprint through a trusted independent channel before initial installation. For planned rotation, sign a transition build containing the new public key with the previous identity. If a signer is compromised, verify and reinstall through an independent trusted channel.

Checks request public release data from GitHub. They send no keys, fingerprints, library paths or access policies. Installation verifies the image against the signed digest, then checks the app signature, identifier, version and service definitions. Update signatures do not provide Apple notarization for the first install.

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

## Archive protection

The first `.skalibrary` format uses the first recommended profile in [RFC 9106 section 4](https://www.rfc-editor.org/rfc/rfc9106.html#section-4). Argon2id derives 256 bits with 2 GiB, one pass, four lanes and a random 16-byte salt. CryptoKit AES-256-GCM protects the payload and authenticates the header. The parameters are fixed. Failure stops the operation without fallback. Experimental legacy formats are unsupported.

Local archives add a device-bound encryption layer. Portable archives use a separate HKDF-SHA256 derived key to protect unlock material and bind it to the destination Secure Enclave on restore. Passwords travel through a pipe. App and system frameworks may hold temporary copies in memory. Tightening policies, revocation or deletion cannot invalidate an existing backup.

## Prepare for device loss

- Keep a separate working login for each SSH destination. Test it before removing an existing account key.
- Include an independent recovery recipient when encrypting important data. Keep OpenPGP revocation certificates separately. Revocation does not recover plaintext.
- Distribute verified public keys for file signatures and plan how to replace the signing identity.
- Practice [same-Mac recovery](docs/en/backup.md) before reinstalling. A same-Mac archive, public key or library directory copy cannot replace a portable backup.

## Report a security issue

Use the repository’s [Security page](https://github.com/padhialuo0426/SecureKeyAgent/security) to look for a private reporting channel. If none is available, request a private contact without disclosing details. Never post private keys, backup archives, passwords, account identifiers or unredacted logs.
