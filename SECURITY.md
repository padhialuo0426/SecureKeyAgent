# Security and recovery

**English** · [简体中文](SECURITY.zh-CN.md) · [Home](README.md)

SecureKeyAgent has **not** undergone an independent third-party security audit. Before trusting it with production servers or irreplaceable encrypted data, try the workflow with a disposable test key first. Also note that the published disk images are currently **ad hoc signed** and do not carry an Apple notarization ticket or a Developer ID publisher certificate.

## Trusting updates

Because the initial download isn't notarized by Apple, treat the first installation with extra care and verify the download independently.

Once installed, in-app updates verify a detached signature over the repository name, version, filename, file size, and SHA-256 digest against the [bundled public key](Resources/Updates/allowed_signers). Updates use a dedicated signing key and signature namespace (separate from Git commit signing):

- **Release signing key (since 1.3.0):** A dedicated Secure Enclave P-256 key requiring explicit user approval for every signature.
- **OpenSSH fingerprint:** `SHA256:FfV1GPXE9n+EAV0Qhlf8YGHqbCDpoyMNNP1FIK31AtY`

Cross-check that fingerprint through an independent channel before installing for the first time. If the signing key ever needs to be rotated, a transition release carrying the new public key will be signed by the old key first. If a release key is ever compromised, do not rely on in-app updates — verify and reinstall manually through a trusted channel.

Update checks only fetch public release metadata from GitHub; they never transmit your keys, fingerprints, library paths, or access policies. Before swapping apps, the installer checks the downloaded DMG against the signed digest and validates the new app's code signature, bundle identifier, version, and embedded service definitions. (Keep in mind that update signatures protect subsequent updates, not your initial Gatekeeper check.)

## Before you approve a prompt

Whenever macOS asks you to approve a key operation, take a second to check four things: **the operation, the key name, the target file (if any), and the duration**. A local approval prompt cannot prove which remote server, Git repository, or higher-level app triggered the request.

- If a prompt pops up when you aren't expecting it, cancel it.
- Only enter your Mac password in a genuine macOS system authentication dialog.
- Depending on your macOS configuration, Touch ID, Apple Watch, or your login password can all satisfy an approval prompt — meaning anyone who knows your Mac login password may be able to approve key operations too.

[Access levels](docs/en/access.md) govern *new* private operations:
- Under **L1**, other scripts running inside the same terminal session can reuse an active approval until the window expires.
- Under **L0 (Unattended)**, any local process that can reach the agent socket may use that key without prompting you.
- Avoid forwarding the SSH agent (`ssh -A`) or sharing multiplexed connections with untrusted hosts, and remember that revoking an approval won't tear down SSH sessions that are already open.

## What SecureKeyAgent protects — and its limits

| Component | How it's protected & what to keep in mind |
| --- | --- |
| **Secure Enclave keys** | Private keys stay inside hardware and never leave the chip. Because the stored handle is bound to that specific Mac, these keys cannot be exported or moved to another machine. |
| **SSH & OpenPGP software keys** | Their unlock secrets are protected by the Secure Enclave, but software private keys still enter process memory while signing or decrypting. Zeroing managed buffers reduces exposure, though it cannot guarantee that OS or third-party library copies never linger in RAM. |
| **Access policies** | The primary policy record lives in your macOS Keychain, alongside a policy marker and separate SSH/GPG revocation state in the library directory. If your macOS account or OS itself is compromised, local policies can no longer protect you. |
| **Local backups** | Encrypted and authenticated with a fresh device-bound key, so restoring requires owner approval on the original Mac. Access policies and unattended grants are intentionally omitted. Still, treat backup files as sensitive and guard them against loss or unauthorized access. |

At runtime, SecureKeyAgent checks the code signature and path of its bundled helper and GnuPG binaries (a validated Homebrew GnuPG client can also talk to the agent). Ultimately, security still rests on trusting the app's source code, build toolchain, macOS system libraries, and your user account.

## How backup archives are encrypted

`.skalibrary` archives (v1) follow the first recommended Argon2id profile from [RFC 9106, Section 4](https://www.rfc-editor.org/rfc/rfc9106.html#section-4):

- **Key derivation:** Argon2id with **2 GiB** memory, **1** pass, **4** lanes, and a random 16-byte salt, deriving a 256-bit key.
- **Authenticated encryption:** CryptoKit **AES-256-GCM** encrypts the payload and authenticates the archive header.
- **No downgrade path:** Parameters are fixed — if memory allocation or verification fails, the operation stops rather than falling back to weaker settings. Older experimental archive formats are rejected.

On top of that, **same-Mac archives** add a device-bound encryption layer, while **portable archives** wrap unlock material with a separate HKDF-SHA256 derived key and rebind it to the destination Mac's Secure Enclave on restore. Passwords are passed over a pipe rather than command-line arguments, though app and system frameworks may briefly hold copies in memory.

> [!NOTE]
> Changing a key's policy, revoking it, or deleting it locally **cannot** retroactively invalidate a backup archive you exported earlier.

## Planning for device loss

Don't wait until a Mac dies or gets wiped to discover a missing recovery path:

- **SSH servers:** Keep a second, independent login method for every important host and verify it works before removing an old key.
- **OpenPGP encryption:** Encrypt critical files to an independent recovery key as well, and store revocation certificates offline in a separate location. (Revoking a key stops future trust, but it won't decrypt old files.)
- **File signing:** Publish verified copies of your signing public key and decide ahead of time how recipients will verify a replacement key.
- **Backup drills:** Test [same-Mac restore](docs/en/backup.md) before wiping or reinstalling macOS. Remember that a same-Mac archive, a public key, or a raw copy of `~/.local/share/secure-key-agent` cannot replace a portable backup if you lose the original Mac.

## Reporting a security issue

Please check the repository's [Security tab](https://github.com/padhialuo0426/SecureKeyAgent/security) for private vulnerability reporting. If private reporting isn't enabled there, open a brief request asking for a private contact **without** sharing technical details publicly.

Never include private keys, `.skalibrary` archives, recovery passwords, personal account identifiers, or unredacted logs in an issue or email.
