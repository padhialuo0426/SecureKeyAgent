# Understand access levels

[Home](../../README.md) · **English** · [简体中文](../zh-CN/access.md)

Use **Access** in the toolbar to choose the default for eligible keys. In the details pane, open the policy menu to set an individual rule. **Inherit default** removes the override. Reducing protection or extending a time window requires macOS approval.

| Level | What to expect |
| --- | --- |
| L0 · Unattended | A configured key may be used without a new prompt. The app marks this state with an open lock and gold text. You cannot choose it as the default. |
| L1 · Terminal session | The first approval starts a fixed window for the key and terminal. GPG signing and decryption have separate approvals. |
| L2 · Ask every time | Each private operation needs fresh approval. Named SSH and hardware keys default to this level. You can explicitly select L1 for a named SSH key. |
| L3 · Blocked | Private operations are refused. Public export and signature verification remain available. |

<img src="../assets/unattended.png" width="400" alt="Gold L0 label with an open lock in light and dark modes">

## Limit a session

The initial setting is L1 for 10 minutes. Use **Access → SSH** or **Access → GPG** to choose 1, 2, 5, 10 or 30 minutes. Subsequent operations never extend the deadline. Without a reliable terminal identity, the agent may ask each time.

Other processes in the same terminal can reuse a valid approval. Revoke temporary SSH or GPG approvals from **Access** when you finish. This does not close existing connections or disable persistent L0 rules. To stop unattended use of a personal key, select the key and choose **Ask every time** or **Blocked**. See [Security](../../SECURITY.md).

## Enable L0 for one key

Choose **L0 · Unattended** from the key’s policy menu or context menu. Select **Temporary** or **Persistent**, type `AUTO TEMPORARY` or `AUTO PERSISTENT` as shown, check the fingerprint and complete macOS authentication. Changing the duration clears the input. Re-enable a blocked personal key before granting access.

- Temporary SSH and GPG grants require a running service that serves the key. Revocation, service restart or a policy change ends the grant. The L1 timer does not apply.
- Persistent software grants stay on this Mac. GPG uses shared unlock material. The broker applies the grant only to matching signing or decryption requests. Use this on a trusted Mac.
- Secure Enclave approval is scoped to the running app. Persistent mode remembers the policy only. The first use after relaunch requires approval and macOS can ask again. **Access → End hardware approvals** clears the current hardware sessions. FIDO devices can still require touch or verification.
- L0 does not approve private export or deletion.

## Review access and expiry

Choose **Access → Active access** for temporary or persistent L0 and currently reusable L1 approvals. Signing and decryption appear separately. The helper reports actual deadlines. Refresh the snapshot without extending a grant. In-use approvals may be temporarily absent. **Details** opens the matching key.

**Revoke all temporary approvals** covers the service or hardware group named on the button. Change persistent L0 to L2 or another appropriate level separately. Closing the panel leaves policies unchanged.

**OpenPGP expiry** lists primary keys and subkeys by purpose and uses local dates to flag expired keys, keys expiring within 30 days and keys without expiry. Reminders appear in the app and leave historical decryption unchanged.

## Activity log

Open **Activity Log** in the toolbar. Search by operation, current key name or short identifier, filter failures, and refresh to fetch recent events. Agents report signing and decryption outcomes. App events include policy changes, private exports, backups, rotation and revocation.

History rotates between two 512 KiB local files. Events omit message bodies, decrypted data, passwords, file paths and full fingerprints. Some entries include a short identifier matched to the current inventory. Logging is best effort. Write failures do not block key operations and the account owner can edit or delete history.
