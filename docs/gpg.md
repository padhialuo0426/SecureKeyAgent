# GnuPG

**English** · [简体中文](gpg.zh-CN.md)

[Home](../README.md) · [Background services](operations.md) · [Security and recovery](../SECURITY.md)

SecureKeyAgent uses the GnuPG tools in `/opt/homebrew/bin` and a dedicated keyring. GnuPG handles private key operations. The Secure Enclave protects the secret used to unlock the keyring. Signing and decryption require separate approvals. Start with a disposable identity and leave your existing `~/.gnupg` intact.

## Initialize the keyring and try it out

```sh
secure-key-agent gpg init
secure-key-agent gpg --version
```

Use this example only with an empty, dedicated keyring. The test identity expires after one day. You need a GnuPG version that supports `ky1024_bp512`, such as 2.5.24. Run the commands from the repository root and use fresh filenames for the test outputs.

```sh
secure-key-agent gpg --batch --quick-gen-key 'Test <test@example.invalid>' brainpoolP512r1 cert,sign 1d
fp=$(secure-key-agent gpg --with-colons --list-keys test@example.invalid | awk -F: '$1=="fpr" {print $10;exit}')
secure-key-agent gpg --batch --quick-add-key "$fp" ky1024_bp512 encr 1d
secure-key-agent gpg --require-pqc-encryption -r "$fp" -o sample.gpg --sign --encrypt README.md
secure-key-agent gpg -o recovered.md --decrypt sample.gpg
cmp README.md recovered.md
```

Encryption combines ML-KEM-1024 with Brainpool P-512. Signatures use classical ECDSA. Check that your recipient supports hybrid keys. For important data, add a recipient whose private key you can recover independently.

## Enable approvals per terminal session

The persistent proxy defaults to L1 with a 10-minute window. Set [individual policies](policy.md) for subkeys. Run these commands in the first terminal. If the background service is already running, set only the duration.

```sh
secure-key-agent gpg timeout 10
secure-key-agent gpg serve
```

The CLI starts a temporary broker if no socket exists. Run a persistent proxy to reuse approvals between commands. Standalone Pinentry cannot release the keyring passphrase without a classified broker transaction. Choose either a foreground process or a [launchd service](operations.md). If a native gpg-agent is already listening in the dedicated directory, finish all related operations, run `GNUPGHOME="$(secure-key-agent vault-path)/gpg" gpgconf --kill gpg-agent`, then start the proxy.

Check the proxy from a second terminal. The environment variable below applies only inside the subshell.

```sh
(
  export GNUPGHOME="$(secure-key-agent vault-path)/gpg"
  gpg-connect-agent --no-autostart 'GETINFO version' /bye
  gpg --no-autostart --list-keys
)
```

For daily use, run `secure-key-agent gpg ARGS...`. To use the same keyring with the standard `gpg` command, set `GNUPGHOME` in that terminal as shown above. Other keyrings stay in place.

| Command | Effect |
|---|---|
| `secure-key-agent gpg timeout` | Show the current approval window. |
| `secure-key-agent gpg timeout 10` | Set a 10-minute window. Choose 1, 2, 5, 10, or 30 minutes. |
| `secure-key-agent gpg lock` | Revoke active GPG approvals and keep the configured duration. |

The timer starts at the first approval. Later operations never extend it. Approvals expire when the window ends, the terminal closes, the service restarts, the setting changes, or you revoke them. Revocation leaves operations already in progress alone. SSH maintains separate approvals.

## How the proxy identifies an operation

The proxy checks the controlling terminal of the local Homebrew GPG process. It distinguishes `PKSIGN` from `PKDECRYPT` in Assuan requests and matches the full keygrip. For hybrid keys, both components must match. The prompt shows the operation, keygrip prefix or prefixes, session ID, and duration. Other programs in the same terminal can also request operations.

Each connection gets its own native `gpg-agent --server` backend. GnuPG’s cross-terminal passphrase cache stays disabled. Only successful operations can retain a system authentication context. L1 requires a recognized caller and a controlling terminal. Explicit temporary L0 lets a recognized GPG client use that key without a terminal. Export never reuses signing or decryption approvals.

The proxy serves only the standard OpenPGP socket. Keep generic password requests, symmetric-only encryption, and external identities with different passphrases in a separate keyring. The proxy does not supply the dedicated passphrase to `GET_PASSPHRASE` or provide GnuPG’s SSH, extra, or browser sockets. The wrapper rejects overrides of managed options such as `--homedir` and external agent selection. Pass only trusted arguments to GPG. After upgrading Homebrew GnuPG, verify the installation and restart the proxy.
