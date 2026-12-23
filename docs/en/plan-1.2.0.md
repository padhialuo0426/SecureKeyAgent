# SecureKeyAgent 1.2.0 plan

[Home](../../README.md) · **English** · [简体中文](../zh-CN/plan-1.2.0.md)

**1.2.0 is a local transition build.** Users should be able to install a trusted update in the app, keep SSH and GPG working as configured and review unattended access in one place.

## Implemented

- [Software Update](services.md#software-updates) checks for stable GitHub releases on demand and daily while running by default. Automatic installation defaults to off. Users can postpone or skip a release. Preview builds skip update checks and service registration.
- The installer validates the release signature, DMG digest, application and service definitions. It stages the new build before recording enabled services and exchanging apps. It attempts rollback on launch failure.
- The new build registers previously enabled services and checks readiness separately. Users can retry failed services or open Login Items when macOS requests approval.
- About and Software Update load the bundled gray artwork directly.

Isolated tests exercised the signing and verification workflow on a real DMG, exchanged app copies and simulated a failed launch. Registration tests used a simulated service interface for all four combinations. SSH and GPG operations ran separately with disposable identities. Per-service diagnostics and repair, space and write checks, interruption recovery and rollback instructions are implemented. A production signer is enrolled. Build 9 restored enabled services after local replacement. The full live upgrade matrix remains open.

## P0 · Release checks

| Work | Acceptance criteria |
| --- | --- |
| Dedicated update signer | Git signer fallback removed. Verification passed with disposable keys. Pin a dedicated public key in the first update-capable release. Keep its private key offline or require per-use approval. Sign the final DMG manifest. A wrong signer, missing signature, mismatched version or wrong digest must block installation before services stop. |
| Real macOS upgrades | Complete the matrix below in a dedicated test account. Record OS versions, builds and results. Use only disposable identities and test archives. |
| Service diagnostics | Show registration, connection to the current helper and last check time. Distinguish approval, startup failure and a busy socket. Recheck or retry a failed service without interrupting the healthy one. |
| Interrupted installs | Check network loss, read-only destinations and low disk space with the existing app intact. Test quitting after stopping services, failed first launch and interrupted recovery. Preserve a recovery copy and provide actionable instructions if rollback fails. |

### Live acceptance matrix

| Scenario | Expected result |
| --- | --- |
| Manually replace 1.1.0 | On opening the new copy, re-register only services macOS still reports enabled. Verify gray icons, version, SSH source, fingerprints and persistent policies. |
| Upgrade between update-capable test builds | Use a test release source and disposable signer. Cover both off, SSH only, GPG only and both on. Leave one app and the new helpers. Reopening the same build should not register them again. |
| Private operations | Use test identities for SSH sign/verify, GPG sign/verify and decryption of pre-upgrade ciphertext. Temporary approvals end. Persistent policies remain unchanged. |
| Deny Login Items permission | Respect the decision and avoid registration loops. Recheck after approval and keep the other service running. |
| Login and rollback | Confirm choices after logout and login. Simulate a failed launch and check the previous app, services, fingerprints and policies. |

## P1 · Implemented and tested in isolation

1. **Access overview**. Show temporary L0, persistent L0 and active L1 grants by key, including their actual end conditions. Link to details. Keep temporary revocation separate from changing a persistent policy. Closing the view must have no policy side effects.
2. **OpenPGP expiry reminders**. Identify expired, expiring within 30 days and non-expiring primary keys and subkeys by purpose. Test local day boundaries and no expiry. Retain decryption of historical ciphertext with expired encryption subkeys.
3. **Backup checks**. Validate a same-Mac archive in an isolated temporary directory and list recoverable public fingerprints and omissions. Leave the active library untouched. Explain device binding, excluded policies and recovery limits.

## Later versions

Version 1.3.0 includes [OpenPGP renewal and revocation](keys.md#openpgp-revocation-and-renewal). It also includes rotation, local activity history and portable software key backups. Keep Secure Enclave and FIDO private keys non-exportable. Review and disclose the status of Developer ID signing, notarization and independent security review before release.

[Build and release](../../CONTRIBUTING.md) · [Security and recovery](../../SECURITY.md) · [GitHub Releases](https://github.com/padhialuo0426/SecureKeyAgent/releases)
