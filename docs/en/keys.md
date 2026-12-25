# Key types and daily operations

[Home](../../README.md) · **English** · [简体中文](../zh-CN/keys.md)

Use the sidebar to filter by key type, or use the toolbar search field to find a key by name, algorithm, or fingerprint. Selecting a key shows its details on the right, where you can copy its fingerprint, adjust its access policy, or export its public material. Click the empty area below the list or press `Esc` at any time to clear the selection.

| Key type | Typical use | How it's stored |
| --- | --- | --- |
| **OpenSSH** | Server login and Git commit signing | Software private keys are sealed in Apple Keychain with Secure Enclave **ML-KEM-1024 + AES-256-GCM**. FIDO keys require a compatible external security key and provider. |
| **GnuPG** | OpenPGP certification, signing, authentication, and encryption | Each primary key and subkey is sealed individually in Apple Keychain with Secure Enclave **ML-KEM-1024 + AES-256-GCM**; only public certificates and revocation certificates stay on disk. |
| **Secure Enclave** | Hardware SSH auth (P-256), file signing, key agreement, and encapsulation | Only a device-bound handle and public key live on disk; the private key never leaves hardware. |

## Adding an OpenPGP encryption subkey

1. Click **New Key (`⌘N`) → GnuPG**, enter the user ID (name and email) you want recipients to see, select **Certification + Signing**, pick an algorithm, and check the expiration date (one year by default).
2. Select the newly created primary key and click **Add Subkey…**, choose **Encryption** and an algorithm your recipients support, then generate it.
3. The details pane displays each subkey's parent fingerprint and expiration date. Verify the full fingerprint of every key before sharing. (Exporting a subkey always exports the full public certificate together with its subkeys.)

> [!NOTE]
> Hybrid OpenPGP encryption combines ML-KEM with an elliptic curve and does not change how signing works. Confirm that your recipients' GnuPG versions support hybrid formats before relying on them, and consider encrypting critical archives to an independent recovery key as well.

## Signing and verifying files

Secure Enclave signing keys support **ML-DSA-65**, **ML-DSA-87**, and **P-256**:

- **Sign:** Select the key, click **Sign File…**, pick the input file, and choose a new location for the detached signature.
- **Verify:** Select the same key, click **Verify…**, then choose the original file followed by its signature file.

P-256 key agreement and ML-KEM keys offer **Check Key Pair** instead of file signing. **P-256 signing keys** are also exposed directly over the built-in SSH agent (`ecdsa-sha2-nistp256`) — click **Copy SSH Public Key** in the inspector to add them to servers or GitHub while the private key stays inside Secure Enclave. File signatures use their own native detached format.

## Managing your library

- **Layout & shortcuts:** Drag the vertical divider between the key list and details pane to resize it — SecureKeyAgent remembers your column widths across relaunches. Right-click any key for quick actions; the bottom-left of the sidebar shows live SSH/GPG service status, opens **About** from the version label, and opens **Settings** via the gear button (`⌘,`).
- **One-click Git signing setup:** For any signing-capable OpenSSH, Secure Enclave P-256, or active GnuPG key, click **Copy Git Signing Setup** in the inspector or context menu to copy ready-to-run `git config --global` commands.
- **Import an SSH or GPG key:** Click the import button in the toolbar and switch between **OpenSSH** and **GnuPG**:
  - **OpenSSH:** Choose an owner-only (`0600`) OpenSSH or PEM private key file (PKCS#1, SEC1 EC, PKCS#8, including Ed25519 PKCS#8), enter its passphrase if encrypted, and confirm its name. Active SSH services pick it up automatically without restarting.
  - **GnuPG:** Choose an owner-only (`0600`) `.asc` or `.gpg` OpenPGP private key file (with its passphrase if encrypted); SecureKeyAgent re-protects it under your Mac's Secure Enclave passphrase. Original files are always left untouched.
- **Encrypted backup:** Use **Backup and Restore** in the toolbar to back up a single software key or your entire library. See [Backup and Restore](backup.md).
- **Export plaintext private key:** Available only for supported software SSH keys. Choose **OpenSSH**, classic **PEM** (RSA / ECDSA), or **PKCS#8** PEM (RSA / ECDSA / Ed25519), type `EXPORT PLAINTEXT`, and complete a separate macOS approval. Anyone who gets that file can use the key with no password and no approval from your Mac.
- **Delete a key:** No need to stop the SSH service first — active SSH agents drop deleted identities automatically. Review the fingerprint, type its last 8 characters, and authenticate. Deleting an OpenPGP primary key also removes all of its listed subkeys; deleting a single subkey leaves the primary intact. Remember that local deletion never revokes a public key on remote servers and can permanently lock you out of encrypted data.

## OpenPGP revocation and renewal

Open **Manage Certificate** in the details pane (or right-click an OpenPGP key) and double-check the full fingerprint and parent relationship. All certificate updates require an available primary private key and macOS approval, and are disabled if the key is blocked (`L3`).

- **Change Expiration:** Sets a new expiration period starting from today (or removes expiration) for the selected key only. Check both primary and subkey dates, since an expired primary key affects the whole certificate.
- **Export Revocation Certificate:** Available on primary keys that still have their original revocation certificate. Type `EXPORT <last 8 characters>`, pick a new file, and authenticate. SecureKeyAgent validates the certificate against an isolated copy of your public key without altering your library. Because anyone holding this file can revoke your entire certificate, store it offline and never share it alongside your public key.
- **Revoke Subkey:** Pick a public revocation reason, type `REVOKE <last 8 characters>`, and authenticate. Your primary key and sibling subkeys keep working.
- **Revoke Certificate:** Permanently invalidates the primary key and every subkey beneath it. Review every affected fingerprint listed in the sheet before confirming.

> [!WARNING]
> **Revocation is irreversible.** Temporary GPG approvals end immediately, while local private key material stays on disk so you can still decrypt historical messages. After either revoking or renewing a certificate, export the updated public certificate and redistribute it wherever you shared the old one — SecureKeyAgent never uploads keys automatically. Deleting a local key does not revoke it, and restoring an old backup will not undo a published revocation. See the [GnuPG Key Management manual](https://www.gnupg.org/documentation/manuals/gnupg/OpenPGP-Key-Management.html) for details.

## SSH revocation lists

To generate an OpenSSH Key Revocation List (`.krl`), click **Export SSH Revocation List…** from the inspector or context menu, verify the fingerprint, and save a new `.krl` file. The file contains only the selected public key so an administrator can merge it into their existing revocation list and deploy it to target hosts. Exporting a KRL does not change local policies, drop active connections, or edit remote `authorized_keys` files. See [OpenSSH `ssh-keygen(1)`](https://man.openbsd.org/ssh-keygen.1#KEY_REVOCATION_LISTS).

## Rotate a key

When it's time to replace an older key, select it and choose **Rotate Key…** (from the details pane or right-click menu):

1. **Choose or create a replacement.** Pick an existing compatible key or create a fresh one right from the wizard. SecureKeyAgent checks fingerprints, roles, status, and expiration automatically. Replacement OpenPGP subkeys must belong to the same primary key; when rotating a primary certificate, make sure the replacement already has all needed subkey roles.
2. **Test locally.** Click **Check locally** to run a real signing/verification or encryption/decryption check (or a key-pair check for Secure Enclave keys). For certification-only or authentication-only OpenPGP keys, the wizard performs a metadata check and labels it clearly.
3. **Deploy and verify remotely.** Export the new public key, add it everywhere you use the old one, and test a brand-new connection or operation. Note that the wizard doesn't read `~/.ssh/known_hosts` or probe remote servers (host keys can't prove which client key a server accepts); new SSH keys are picked up automatically by the unified SSH service.
4. **Retire the old key.** Once everything works with the new key, type `RETIRE <last 8 characters>` and approve setting the old SSH or Secure Enclave key to **L3 (Blocked)** locally. Remove the old public key from remote servers separately. For OpenPGP keys, the wizard hands off to the dedicated revocation flow. Closing the wizard at any point keeps any keys you generated.
