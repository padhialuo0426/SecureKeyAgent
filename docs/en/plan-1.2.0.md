# SecureKeyAgent 1.2.0 milestone plan (Archive)

[Home](../../README.md) · **English** · [简体中文](../zh-CN/plan-1.2.0.md)

> [!NOTE]
> This document is an archived planning note from the `1.2.0` transition milestone. Most items below shipped in `1.2.0` and `1.3.x`; see [README](../../README.md) and [GitHub Releases](https://github.com/padhialuo0426/SecureKeyAgent/releases) for current status.

**Goal of 1.2.0:** Make `1.2.0` a reliable transition release so users can install signed updates inside the app, keep existing SSH and GPG services working across upgrades, and review unattended access in one place.

## Delivered in 1.2.0

- **[Software updates](services.md#software-updates):** On-demand and daily background checks against GitHub Releases (while running), with automatic installation off by default plus *Remind Me Later* and *Skip This Version*. Preview builds skip update checks and service registration.
- **Verified updater:** Validates the release signature, DMG digest, app bundle, and embedded service definitions before staging the new build, recording enabled services, swapping apps atomically, and rolling back if the new copy fails to launch.
- **Service continuity:** Re-registers previously enabled services after upgrade, checks SSH and GPG readiness independently, and surfaces clear actions to retry failed services or open Login Items when macOS needs approval.
- **Branded dialogs:** *About* and *Software Update* load the bundled monochrome app artwork directly.

Isolated tests covered real DMG signing and verification, atomic app replacement, simulated launch-failure rollback, all four SSH/GPG registration combinations via a simulated interface, and disposable SSH/GPG operations. Per-service diagnostics/repair, disk space and writability checks, interruption recovery, rollback guidance, and a production update signer were enrolled (Build 9 verified restoring enabled services after local replacement), leaving the full live-upgrade matrix below for dedicated test-account sign-off.

## P0 · Release verification checklist

| Area | Acceptance criteria |
| --- | --- |
| **Dedicated update signer** | No Git key fallback; verified with disposable keys. Enroll a dedicated public key in the first update-capable release with its private key kept offline or gated behind per-signature approval. Reject wrong signers, missing signatures, mismatched versions, or bad digests before stopping services. |
| **Real macOS upgrades** | Complete the live matrix below in a dedicated test account using disposable keys and test archives only, recording OS versions, build numbers, and outcomes. |
| **Service diagnostics** | Display registration state, connection to the current bundled helper, and last check time. Distinguish missing approval, startup failure, and socket conflict, and let users recheck or repair one service without interrupting the other. |
| **Interrupted installs** | Leave the existing app intact on network loss, read-only destinations, or low disk space. Verify quitting after stopping services, failed first launch, and interrupted recovery, keeping a recovery copy and clear manual steps if rollback fails. |

### Live acceptance matrix

| Scenario | Expected outcome |
| --- | --- |
| **Manual upgrade from 1.1.0** | Launching the new copy re-registers only services macOS still reports enabled; icons, version, SSH source, fingerprints, and persistent policies remain intact. |
| **In-app upgrade between test builds** | Using a test feed and disposable signer, cover all four states (both off, SSH only, GPG only, both on). Only one app copy remains, services point to the new helper, and subsequent launches do not re-register them. |
| **Private key operations** | With disposable keys, verify SSH sign/verify, GPG sign/verify, and decrypting pre-upgrade ciphertext. Temporary approvals are cleared; persistent policies remain unchanged. |
| **Denied Login Items approval** | Respect the refusal without entering a registration loop; recheck cleanly once approved while leaving the healthy service untouched. |
| **Relogin & rollback** | Service toggles survive logout/login; simulating a failed launch restores the previous app, services, fingerprints, and policies. |

## P1 · Shipped and tested in isolation

1. **Access overview:** Lists temporary L0, persistent L0, and active L1 grants per key with real deadlines and direct links to key details. Revoking temporary approvals stays separate from changing persistent policies, and closing the sheet never modifies policies.
2. **OpenPGP expiry reminders:** Categorizes primary keys and subkeys by purpose using local date boundaries (expired, expiring within 30 days, and no expiry) while keeping historical ciphertext decryptable.
3. **Backup inspection:** Validates a same-Mac `.skalibrary` archive in an isolated temp folder, lists recoverable public fingerprints and omissions without touching the active library, and clearly explains device binding and excluded data.

## Follow-up work (1.3.0+)

Version `1.3.0` went on to add [OpenPGP renewal and revocation](keys.md#openpgp-revocation-and-renewal), key rotation, local activity history, and portable software-key backups while keeping Secure Enclave and FIDO private keys non-exportable. Developer ID signing, Apple notarization, and independent security audit status continue to be disclosed openly prior to every release.

[Contributing](../../CONTRIBUTING.md) · [Security and recovery](../../SECURITY.md) · [GitHub Releases](https://github.com/padhialuo0426/SecureKeyAgent/releases)
