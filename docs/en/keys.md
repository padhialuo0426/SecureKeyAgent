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

- **Import SSH Key**. Stop SSH and open the library backup menu in the toolbar. Select a private OpenSSH file readable only by you and confirm the name. The original stays in place.
- **Export Private Key**. The default encrypted database retains the protection material for the selected key. A GPG archive includes the public certificate and only the selected private key. See [same-Mac backup](backup.md) for restore requirements. Secure Enclave and FIDO private export is disabled.
- **Plaintext export** is available for supported software SSH keys only. Type `EXPORT PLAINTEXT`, choose a new offline file and approve separately. Anyone who obtains that file can use it without macOS authentication. For an imported file with its own passphrase, choose encrypted database instead.
- **Delete Key**. Stop SSH before removing an active identity. Review the fingerprint, enter its last eight characters and authenticate. Deleting a primary key also removes the listed subkeys. Deleting one subkey keeps the primary. Removing a local copy does not revoke a remote public key and may permanently prevent decryption.
