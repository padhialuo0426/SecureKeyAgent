# Key Manager for macOS

**English** · [简体中文](manager.zh-CN.md) · [Home](../README.md)

## Open the isolated preview

~~~sh
make app
app="$PWD/.build/SecureKeyAgent Preview.app"
open "$app"
ska="$app/Contents/Helpers/secure-key-agent"
"$ska" vault-path
"$ska" keys list
~~~

Keep the bundle in one location after first use. OpenSSH and GnuPG helpers link back to it. The preview uses `~/Library/Application Support/SecureKeyAgent Preview` and a separate Keychain service. Copies of the preview share this library. It does not start login services, modify your SSH configuration or load the installed agent’s keys. Use temporary identities here. A copy of this directory alone cannot recover secrets on a different Mac.

Use **New Key** (⌘N) to choose a provider. Select a primary GnuPG key to add subkeys. Search by name, algorithm or fingerprint, then use the details pane to export public material or change private access. The interface follows the system language in English, Simplified Chinese, Traditional Chinese, Japanese or Korean. Native tools may return their own diagnostics.

## Choose a provider

| Provider | Generation options | Private operations |
|---|---|---|
| OpenSSH | Ed25519, ML-DSA-44 + Ed25519, ECDSA P-256/384/521, RSA and two FIDO types | An encrypted OpenSSH file under `named-ssh/` uses a per-key device-bound passphrase. Software keys enter OpenSSH memory. FIDO requires an external authenticator and compatible system provider. |
| GnuPG | Ed25519/448, X25519/448, NIST, Brainpool, secp256k1, RSA, legacy DSA/ElGamal, and hybrid encryption | GnuPG manages the private keyring. The Secure Enclave protects its unlock secret. A public export includes the primary certificate and its subkeys. |
| Secure Enclave | P-256 signing or agreement, ML-DSA-65/87 signing, ML-KEM-768/1024 encapsulation | Only a device-bound handle and public data are stored. **Check Key Pair** performs a signature, ECDH or KEM round trip. Signing keys also support detached file signatures. |

Named SSH and native keys require L2 or L3. L3 keeps public export and verification available. The GPG agent applies its own per-key rules and default L1 window. **Access policy** covers configured rules. Check `policy list` on a running broker for temporary grants. See [access policies](policy.md).

## Use the bundled CLI

`keys catalog` lists algorithm identifiers, roles and size presets. Fixed-size types take `0`. Names for SSH and hardware keys use 1–48 lowercase ASCII letters, digits, underscores or hyphens and cannot begin with a hyphen.

~~~sh
"$ska" help keys
"$ska" keys catalog
"$ska" keys ssh demo ed25519 0
"$ska" keys public named:demo > demo.pub
"$ska" keys check named:demo
"$ska" keys serve demo
~~~

The last command runs in the foreground. In another terminal set `ska` to the same helper path and run `SSH_AUTH_SOCK="$("$ska" keys socket demo)" ssh-add -T demo.pub`. Stop the server with Control-C. This socket serves only the selected key.

~~~sh
"$ska" keys gpg 'Demo <demo@example.invalid>' ed25519 0 cert,sign 1y
"$ska" keys list
"$ska" keys subkey PRIMARY_FINGERPRINT ky1024_bp512 0 encr 1y
"$ska" keys public gpg:PRIMARY_FINGERPRINT > demo.asc
~~~

Replace `PRIMARY_FINGERPRINT` with the full primary fingerprint. Expiry is `0` for no expiry or a positive number followed by `d`, `w`, `m` or `y`. Ordinary hybrid encryption pairs ML-KEM-768 or 1024 with one of nine curves. For optional [RFC modes in GnuPG](https://dev.gnupg.org/T8425.html), choose `ietf27` and a matching `ietf25`, `mlk768`, `mlk768_np384` or `mlk768_bp384` subkey. Pass `--allow-9980` to subsequent GnuPG commands. The preview omits RFC 9980 ML-KEM-1024 variants that GnuPG 2.5.24 could not re-read. Availability depends on the local GnuPG build.

~~~sh
"$ska" keys enclave files mldsa87
"$ska" keys check enclave:files
"$ska" keys sign files message.txt message.sig
"$ska" keys verify files message.txt message.sig
"$ska" keys public enclave:files > files.pub
~~~

P-256 public keys use X9.63 encoding and ECDSA signatures use DER. ML-DSA and ML-KEM public keys use CryptoKit raw representations. ML-DSA uses the [file signing context](signing.md). These are standalone formats. They do not automatically become SSH or OpenPGP identities.
