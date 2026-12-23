# Getting started: your first SSH key

[Home](../../README.md) · **English** · [简体中文](../zh-CN/start.md)

This short walkthrough creates a named SSH key on your Mac, verifies it locally, and hooks it up to your terminal.

> [!TIP]
> Already have a same-Mac backup to restore? [Restore it first](backup.md) while your library is still empty — restore never merges into an existing library.

## Step by step

1. **Create a key.** Select **OpenSSH** in the sidebar and press `⌘N` (or click **+** in the toolbar). Pick **OpenSSH** and give the key a clear name like `work-laptop` (1–48 lowercase letters, digits, underscores, or hyphens; it cannot start with a hyphen).
2. **Pick an algorithm and generate.** Choose **Ed25519** if the servers or Git hosts you use support it, then click **Generate**. macOS will prompt you twice while creating the device-bound protection for the new key — review each prompt before approving.
3. **Run a quick self-check.** With the new key selected, click **Check Key Pair** and verify the key name in the approval prompt. If generation succeeded but the key list didn't refresh cleanly, press `⌘R` before trying again so you don't create duplicates.
4. **Register the public key.** Click **Export Public Key…**, save it to a new file, and add that public key to GitHub or your server. Compare the fingerprint shown on the remote service with the one in SecureKeyAgent's details pane.
5. **Turn on the SSH agent.** Open **Background Services** in the sidebar, pick your new key under **Identities**, and enable **SSH**. Once it shows **Running**, follow [Connect a client](services.md#connect-a-client) and test a fresh login in a new terminal before closing any existing session.

By default, named SSH keys use **L2 (Ask every time)** so macOS confirms every private operation. If you'd like a short terminal session window instead, read [Understand access levels](access.md).
