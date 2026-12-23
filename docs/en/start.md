# Create your first SSH key

[Home](../../README.md) · **English** · [简体中文](../zh-CN/start.md)

This walkthrough creates a persistent key on this Mac. If you have a same-Mac backup to restore, [restore it first](backup.md).

1. In **OpenSSH**, choose **New Key** (⌘N). Choose OpenSSH and enter a name such as `work-laptop`. Use 1–48 lowercase letters, digits, underscores or hyphens. The first character cannot be a hyphen.
2. Select **Ed25519** if the destination supports it. Choose **Generate**. Review both system prompts used to protect the new file.
3. The new entry is selected. Choose **Check Key Pair** and confirm the name in the prompt. If creation succeeds but the list cannot reload, refresh (⌘R) before trying again.
4. Choose **Export Public Key** and select a new file. Register that public key with your service. Compare the fingerprint in the details pane with the one shown by the service.
5. Open **Background Services**, choose the named key under **Identities** and enable SSH. Wait for **Running**. [Connect the client](services.md) and test a second login before closing your existing session.

A named key requires approval for every private operation by default. [Access levels](access.md) explains how this differs from a session grant.
