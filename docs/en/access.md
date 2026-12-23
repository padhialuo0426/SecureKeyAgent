# Understand access levels

[Home](../../README.md) · **English** · [简体中文](../zh-CN/access.md)

Use **Access** in the toolbar to choose the default for eligible keys. In the details pane, open the policy menu to set an individual rule. **Inherit default** removes the override. Reducing protection or extending a time window requires macOS approval.

| Level | What to expect |
| --- | --- |
| L0 · Unattended | A configured key may be used without a new prompt. The app marks this state with an open lock and gold text. You cannot choose it as the default. |
| L1 · Terminal session | The first approval starts a fixed window for the key and terminal. GPG signing and decryption have separate approvals. |
| L2 · Ask every time | Each private operation needs fresh approval. Named SSH and hardware keys use at least this level. |
| L3 · Blocked | Private operations are refused. Public export and signature verification remain available. |

<img src="../assets/unattended.png" width="400" alt="Gold L0 label with an open lock in light and dark modes">

## Limit a session

The initial setting is L1 for 10 minutes. Use **Access → SSH** or **Access → GPG** to choose 1, 2, 5, 10 or 30 minutes. Subsequent operations never extend the deadline. Without a reliable terminal identity, the agent may ask each time.

Other processes in the same terminal can reuse a valid approval. Revoke temporary SSH or GPG approvals from **Access** when you finish. This does not close existing connections or disable persistent L0 rules. To stop unattended use of a personal key, select the key and choose **Ask every time** or **Blocked**. See [Security](../../SECURITY.md).
