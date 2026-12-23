# Backup and restore

[Home](../../README.md) · **English** · [简体中文](../zh-CN/backup.md)

Click **Backup and Restore** in the toolbar to create, inspect, or restore an encrypted `.skalibrary` archive. Starting with `1.3.0`, all archives use the **Argon2id v1** format — earlier experimental archives cannot be read, so keep your existing library and app around until you've verified a fresh backup.

## Create a backup

1. Wrap up any key changes and refresh your list (`⌘R`). Open **Backup and Restore → Back Up**, then choose whether to back up your entire library or a single software key under **Scope**. (Backing up a single OpenPGP key automatically includes its full public certificate along with that selected private key.)
2. Choose where you want to be able to restore the archive and review the listed keys. If you see library warnings, blocked keys, or incomplete key material, sort those out first.
3. Enter and confirm a unique recovery password of **at least 16 characters** — ideally a long random passphrase from your password manager. If you're creating a portable backup for another Mac, also type `EXPORT PORTABLE`.
4. Choose a new file location outside your key library and approve the macOS authentication prompts (different keys may prompt separately). Store the recovery password separately from the archive file — if you lose the password, nobody can recover it.

| Restore target | What's included & required |
| --- | --- |
| **This Mac only** *(default)* | Needs the original Mac, the same user account, your recovery password, and owner approval. Full backups can preserve device-bound hardware handles. *(Automation jobs currently block full same-Mac backups.)* |
| **Another Mac** *(portable)* | Transfers supported OpenSSH and OpenPGP software keys. Requires your recovery password and owner approval on the destination Mac. Excludes Secure Enclave keys, FIDO keys, and automation jobs. **Anyone holding both the file and the password can restore these keys.** |

Neither backup type copies access policies, temporary approvals, activity logs, or background service settings. Exporting an unencrypted SSH private key remains a separate, explicitly gated action.

## Verify and restore

1. **Check the archive first.** Open **Check**, enter your recovery password, and select the `.skalibrary` file. SecureKeyAgent automatically detects whether it's a same-Mac or portable archive, verifies cryptographic integrity, and lists every recoverable public fingerprint alongside any public-only, incomplete, or missing items. Checking never touches your live library or Keychain.
2. **Prepare an empty library.** On the destination Mac, stop both [background services](services.md). Restore only works into an empty library with no saved policies — it never merges with existing keys.
3. **Restore.** Open **Restore**, enter your recovery password and `RESTORE BACKUP`, choose the archive, and complete macOS authentication. For portable archives, software key unlock material is rebound to the destination Mac's Secure Enclave automatically.
4. **Verify before retiring the old setup.** Compare restored fingerprints against an independent trusted record, reconfigure your [access levels](access.md) and SSH service source, and test a real SSH login, GPG signature, and historical file decryption. (Some imported SSH keys may still ask for their original passphrases.) Keep both your original library and backup archive until every test passes.

> [!NOTE]
> Opening or creating a `.skalibrary` archive uses roughly **2 GiB** of memory for Argon2id key derivation — if memory allocation fails, close a few heavy apps and try again. Also note that portable restores have been verified across two isolated libraries on one Mac, while transfers between two separate physical Macs have not yet been formally sign-off tested. See [Security and recovery](../../SECURITY.md) for encryption details.
