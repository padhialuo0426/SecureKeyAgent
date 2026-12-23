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
