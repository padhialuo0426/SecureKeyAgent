# Choose and use a key

[Home](../../README.md) · **English** · [简体中文](../zh-CN/keys.md)

Use the sidebar to filter the library. Search by name, algorithm or fingerprint. Select an entry to copy its fingerprint or export public material to a new file.

| Provider | Purpose | Protection |
| --- | --- | --- |
| OpenSSH | Login and Git signing | Encrypted OpenSSH files or sealed Keychain records. FIDO options require a compatible external authenticator and provider. |
| GnuPG | OpenPGP certification, signing, authentication and encryption | Software keys in a dedicated keyring with a device-bound unlock secret. |
| Secure Enclave | File signatures, key agreement and encapsulation | A device-bound handle and public bytes are stored locally. The private key stays in hardware. |

## Add an OpenPGP encryption subkey

Choose **New Key → GnuPG**. Enter the public identity you want others to see. Select certification and signing, choose an algorithm and review the expiry. The default expiry is one year.

Select the primary key and choose **Add Subkey → Encryption**. Select an algorithm supported by the recipients and generate the subkey. The details pane shows its parent and expiry. Check the complete fingerprint of each key. Exporting a subkey exports the public certificate and its subkeys.

Hybrid encryption combines ML-KEM with an elliptic curve. It does not change the signing algorithm. Confirm compatibility before using optional OpenPGP formats. Keep an independent decryption recipient for important files.

## Sign and verify a file

Create a Secure Enclave signing key using ML-DSA-65, ML-DSA-87 or P-256. Choose **Sign File**, select the original file, then choose a new location for the detached signature. To verify, select the same key and choose **Verify**, then select the original file and signature.

P-256 agreement and ML-KEM keys provide **Check Key Pair** instead of file signing. Native file signatures use their own format. They cannot be used as SSH identities or OpenPGP certificates.

## Manage entries

Drag the divider between the list and details to adjust their width. Right-click a row to copy the fingerprint, export public material or perform a key-specific operation. The version button opens **About**, with links to GitHub, the full Apache 2.0 license and third-party notices.

- **Import SSH Key**. Stop SSH and select the import button in the toolbar. Select an owner-only OpenSSH file and confirm its name. The source stays in place.
- **Encrypted backup**. Choose [Backup and Restore](backup.md), then select the scope and restore destination.
- **Plaintext export** is limited to supported software SSH keys. Type `EXPORT PLAINTEXT` and approve separately. Anyone with this file can use the key without your Mac.
- **Delete Key**. Stop SSH before removing an active identity. Review the fingerprint, enter its last eight characters and authenticate. Deleting a primary key also removes the listed subkeys. Deleting one subkey keeps the primary. Removing a local copy does not revoke a remote public key and may permanently prevent decryption.

## OpenPGP revocation and renewal

Choose **Manage Certificate** in the inspector or right-click a key. Review the full fingerprint and parent relationship. Revocation and expiry changes require an available primary private key and macOS approval. L3 blocks these actions.

- **Change Expiration** sets a period starting today or removes the expiry for the selected entry. Check the primary and subkey dates separately because the primary expiry affects the certificate.
- **Export Revocation Certificate** is available on a primary key when its original revocation certificate exists. Type `EXPORT`, a space and the final eight fingerprint characters, choose a new file and authenticate. The app verifies the certificate against an isolated copy of the public key. The active library stays unchanged. Anyone holding this file can revoke the whole certificate. Store it offline and keep it separate from the public key.
- **Revoke Subkey** lets you choose a public reason. Type `REVOKE`, a space and the last eight fingerprint characters and authenticate. The primary and sibling subkeys remain intact.
- **Revoke Certificate** invalidates the primary and all its subkeys. Check every affected fingerprint before confirming.

**Revocation is permanent.** Temporary GPG approvals end. The private files remain available to decrypt historical ciphertext. Export and distribute the updated public certificate wherever you previously shared it, including after renewal. The app never uploads automatically. Deleting a local copy does not revoke a certificate, and restoring a backup cannot undo a published revocation. See [GnuPG key management](https://www.gnupg.org/documentation/manuals/gnupg/OpenPGP-Key-Management.html).

## SSH revocation lists

Choose **Export SSH Revocation List…** in the inspector or context menu. Check the fingerprint and save a new `.krl` file. It contains only the selected public key. Ask the administrator to merge it with existing revocations and deploy it to the target systems. Export leaves local policy, active connections and server authorizations untouched. See [OpenSSH key revocation lists](https://man.openbsd.org/ssh-keygen.1#KEY_REVOCATION_LISTS).

## Rotate a key

Choose **Rotate Key…** on the original key or its context menu. Select a compatible replacement or create one. The wizard checks fingerprints, purpose, status and expiration. OpenPGP replacement subkeys must share the original primary. Before replacing a primary, add any missing subkey roles to its successor.

**Check locally** tests SSH signing, OpenPGP signing and verification or encryption and decryption, and Secure Enclave key pairs. OpenPGP certification-only and authentication-only keys may receive a metadata check only. The wizard labels that result.

Export and deploy the new public key, then test a fresh connection or operation. The wizard does not read `known_hosts` or scan remote servers. Host keys cannot confirm which client key a server accepts. Creating a new SSH key does not switch the service to it.

After testing all uses, type `RETIRE`, a space and the last eight characters of the original fingerprint, then approve local L3 for the old SSH or Secure Enclave key. Remove the old public key on remote systems separately. OpenPGP uses a separate revocation review. Closing the wizard keeps generated keys.
