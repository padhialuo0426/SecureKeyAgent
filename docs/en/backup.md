# Back up and restore on the same Mac

[Home](../../README.md) · **English** · [简体中文](../zh-CN/backup.md)

**This archive is bound to the original Mac.** It can help with an app reinstall. It is not a recovery plan for a lost device, erased hardware state or a replacement Mac.

## Make a backup

1. Finish signing, encryption and key changes. Refresh and resolve library warnings.
2. Open **Library Backup → Back Up Library**. Choose a new file outside the library. Use a private local folder.
3. Confirm the destination in the system prompt. Keep the resulting `.skalibrary` file private.

The archive keeps sealed SSH records, supported personal key files, hardware handles, GPG key material and revocation certificates. It excludes authorization rules, service choices, temporary grants and sockets. A blocked key or automation job prevents a complete personal backup. Do not relax a policy just to dismiss a warning.

## Restore

1. Use the same Mac and user account. Disable both [background services](services.md). The destination must be empty and have no stored policy. A restore cannot merge two libraries.
2. Open **Library Backup → Restore Library**. Select the archive and approve the system prompt.
3. Compare every fingerprint with a trusted record. Verify an SSH signature and test GPG signing and decryption, including a previously encrypted test file. Keep the backup until all checks pass.
4. Review [access levels](access.md). Imported SSH and GPG keys start with L1 for 10 minutes. Named SSH and hardware keys default to L2. Re-enable services and select the SSH identities to offer.

A public export is for sharing and verification. It cannot replace a backup. For a separate recovery plan, see [Security](../../SECURITY.md).
