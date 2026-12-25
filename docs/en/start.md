# Getting started: your first SSH key

[Home](../../README.md) · **English** · [简体中文](../zh-CN/start.md)

This short walkthrough creates a named SSH key on your Mac, verifies it locally, and hooks it up to your terminal.

> [!TIP]
> Already have a same-Mac backup to restore? [Restore it first](backup.md) while your library is still empty — restore never merges into an existing library.

## Step by step

1. **Create a key.** Select **OpenSSH** in the sidebar and press `⌘N` (or click **+** in the toolbar). Pick **OpenSSH** and give the key a clear name like `work-laptop` (1–48 lowercase letters, digits, underscores, or hyphens; it cannot start with a hyphen).
2. **Pick an algorithm and generate.** Choose **ML-DSA-44 + Ed25519** or **Ed25519** if your servers or Git hosts support it, then click **Generate**. The private key is sealed directly into Apple Keychain using Secure Enclave **ML-KEM-1024 + AES-256-GCM**.
3. **Run a quick self-check.** With the new key selected, click **Check Key Pair** and verify the key name in the approval prompt. Press `⌘R` if you need to refresh the list.
4. **Register the public key.** Click **Copy Public Key** or **Export Public Key…** and add that public key to GitHub or your server. Compare the fingerprint shown on the remote service with the one in SecureKeyAgent's details pane.
5. **Turn on the SSH agent.** Open **Settings (`⌘,`) → Services** and enable **SSH**. Once it shows **Running**, use **Settings → Shell** (or follow [Connect a client](services.md#connect-a-client)) and test a fresh login in a new terminal before closing any existing session.

Newly generated software SSH keys inherit the library default policy (**L1 · Terminal session**). To require confirmation on every use (**L2**) or block a key (**L3**), see [Understand access levels](access.md).
