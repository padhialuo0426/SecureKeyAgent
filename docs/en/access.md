# Access levels and activity log

[Home](../../README.md) · **English** · [简体中文](../zh-CN/access.md)

SecureKeyAgent lets you decide how much friction each key should have. Open **Access** in the toolbar to set the default policy for eligible keys, or select an individual key and change its policy directly in the details pane. Choosing **Inherit default** clears a per-key override. Any change that relaxes protection or extends a timeout requires macOS authentication.

| Level | Behavior |
| --- | --- |
| **L0 · Unattended** | Allows the key to be used without prompting you. Shown with an amber open-lock icon in the key list and gold badge in the inspector. Cannot be set as the global default. |
| **L1 · Terminal session** | Your first approval opens a fixed time window for that specific key and terminal. GPG signing and decryption are approved separately. |
| **L2 · Ask every time** | Every private operation requires fresh macOS approval. Default for named SSH keys and Secure Enclave keys (you can switch a named SSH key to L1 if needed). |
| **L3 · Blocked** | Blocks all private operations. Exporting the public key and verifying signatures still work. |

<img src="../assets/unattended.png" width="400" alt="Gold L0 badge with an open lock in light and dark appearances">

## Controlling session windows (L1)

The default L1 session window is **10 minutes**. Under **Access → SSH** or **Access → GPG** in the toolbar, you can pick **1, 2, 5, 10, or 30 minutes**. Subsequent uses never reset or extend the timer, and if the agent cannot reliably identify the calling terminal, it falls back to asking each time.

Because other scripts running in the same terminal share that window, use **Access → Revoke temporary SSH/GPG approvals** when you wrap up sensitive work. Revoking temporary approvals stops new requests immediately, though it won't close existing SSH connections or disable persistent L0 grants. To stop unattended use on a specific key, switch that key back to **L2 · Ask every time** or **L3 · Blocked**. See [Security and recovery](../../SECURITY.md).

## Enabling L0 (Unattended) on a key

L0 is strictly opt-in, one key at a time. Choose **L0 · Unattended…** from a key's policy menu or context menu:

1. Pick **Temporary** (amber caution) or **Persistent** (escalates to a red high-risk warning for software SSH/GPG keys).
2. Review the key's fingerprint and scope, type `AUTO TEMPORARY` or `AUTO PERSISTENT`, and complete macOS authentication. Switching between Temporary and Persistent clears your typed confirmation so you can't confirm the wrong mode by mistake.
3. If the key is currently blocked (`L3`), re-enable it first before granting L0.

A few platform details to keep in mind:
- **Temporary SSH/GPG grants** require the corresponding background service to be running and serving that key. Locking/revoking approvals, restarting the service, or changing the key's policy ends the grant immediately (the L1 timer does not apply).
- **Persistent software grants** stay active across restarts until you explicitly change the key's policy. Because GnuPG keys share an unlock secret, the agent restricts the grant to matching signing/decryption requests for the selected key — only enable persistent L0 on a Mac you trust.
- **Secure Enclave keys** scope temporary L0 to the current app session; persistent mode remembers only the preference, so macOS still asks for authentication after relaunching the app and may ask again at any time. Use **Access → End hardware approvals** to clear active hardware sessions. FIDO hardware keys may still require a physical touch or PIN.
- **Always protected:** L0 never bypasses confirmation for exporting a plaintext private key or deleting a key.

## Reviewing active approvals and expiry

Open **Access → Active access** from the toolbar to inspect every temporary or persistent L0 grant alongside currently active L1 windows:
- Signing and decryption approvals appear separately, with real expiration timestamps reported by the background helper.
- Clicking **Refresh** updates the snapshot without extending any timer (approvals that are actively mid-operation may briefly not appear). Click **Details** on any row to jump straight to that key.
- **Revoke all temporary approvals** clears temporary grants for the specific service or hardware group labeled on the button. Persistent L0 rules must be tightened per key. Closing the overview never alters any policy.

Switch to **OpenPGP expiry** (or open **Access → OpenPGP expiry**) to see all primary keys and subkeys grouped by purpose, with local-date indicators for expired keys, keys expiring within 30 days, and keys with no expiration. Expiry reminders appear inside the app and never prevent you from decrypting old files.

## Activity log

Click **Activity Log** in the toolbar to audit recent actions. You can search by operation, current key name, or short identifier, filter down to failures only, and refresh on demand. The background agents record signing and decryption outcomes, while the app logs policy changes, private exports, backups, rotations, and revocations.

Logs stay strictly local and rotate across two **512 KiB** files. They never record message contents, decrypted plaintext, passwords, file paths, or full fingerprints — only a short identifier when matching an entry in your current library. Logging is best-effort (write errors won't block key usage) and editable by the local account owner, so treat it as a personal audit trail rather than tamper-proof forensic storage.
