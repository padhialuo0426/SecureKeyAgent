# Operations, upgrades, and recovery

**English** · [简体中文](operations.zh-CN.md)

[Home](../README.md) · [SSH](ssh.md) · [GPG](gpg.md)

## Find your data

Run `secure-key-agent vault-path` to see the active data directory. The default installation uses `~/.local/share/secure-key-agent`. Development builds and standalone copies use a `vault/` directory next to their executable. Moving the directory may prevent the program from finding existing Keychain entries. Keep production identities out of Xcode’s DerivedData.

| Location | Contents |
|---|---|
| Local macOS Keychain | Device-bound key representations and encrypted copies of imported SSH keys |
| `signing.se` and `signing.pub` | Device-bound representation and public key for native file signing |
| `agent.sock` | Socket for SSH clients |
| `identity`, `identity.pub`, and `SSH.json` | One locally generated OpenSSH identity and its protection data |
| `gpg/` and `GPG.json` | Dedicated GnuPG keyring and passphrase protection data |
| `ssh-timeout.json` and `gpg-timeout.json` | Independent approval window settings |

## Start services at login

The repository provides per-user templates for [SSH](../LaunchAgents/local.SecureKeyAgent.ssh.plist.in) and [GPG](../LaunchAgents/local.SecureKeyAgent.gpg.plist.in). Install only the services you need. For SSH, import at least one key first. For GPG, follow the [GPG guide](gpg.md) to initialize the keyring and set an approval window. Check that no other process is listening on the corresponding socket. Inspect any existing launch agent with the same name before changing it.

Run the following commands from the repository root. Change `service=ssh` to `service=gpg` to install the GPG service. Both templates assume the default installation path.

```sh
(
  set -eu
  umask 077
  service=ssh
  label="local.SecureKeyAgent.$service"
  plist="$HOME/Library/LaunchAgents/$label.plist"
  mkdir -p "$HOME/Library/LaunchAgents"
  set -C
  /usr/bin/perl -pe 's/\@HOME\@/$ENV{HOME}/g' "LaunchAgents/$label.plist.in" > "$plist"
  plutil -lint "$plist"
  launchctl bootstrap "gui/$(id -u)" "$plist"
  launchctl print "gui/$(id -u)/$label"
)
```

Launch agents start the services. Configure SSH clients with `SSH_AUTH_SOCK` or `IdentityAgent` and point ordinary GPG clients at the correct keyring. macOS may be unable to display authentication prompts without an interactive graphical session.

## Upgrade

Finish any signing, decryption, or key management operations first. Unload each running service before installing the update. Then reload the services you used previously. This example covers SSH.

```sh
launchctl bootout "gui/$(id -u)/local.SecureKeyAgent.ssh"
make install
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/local.SecureKeyAgent.ssh.plist"
secure-key-agent security-status
```

If you run a foreground service, stop it with Ctrl-C and restart it manually. macOS may ask for Keychain access again after a code signature change. The repository’s `make install` does not restart login services.

### Migrate keys that require the original fingerprints

Run `secure-key-agent auth status` to inspect available authentication methods and policies. Entries marked `original Touch ID` still require the original fingerprints. Verify your independent backup and stop the corresponding agent before choosing the command for each entry.

```sh
secure-key-agent auth upgrade ssh demo
secure-key-agent auth upgrade local-ssh
secure-key-agent auth upgrade gpg
```

Use the original fingerprint to approve the change, then verify the new policy. The program compares the recovered secrets and writes the change only if they match. Migration preserves the public keys and derived GPG passphrase without exporting SSH private keys. After migrating, avoid downgrading to a release that cannot read the new format. You cannot change the access policy of an existing native ML-DSA-87 signing key in place.

## Troubleshooting

| Symptom | What to check |
|---|---|
| SSH cannot find an identity | Compare `IdentityAgent` and `IdentityFile` in `ssh -G HOST` with the socket used by `ssh-add -l`. |
| Every operation prompts for approval | Check the timeout, the controlling terminal, and whether you are using the same key for the same purpose. |
| GPG cannot find a key | Compare `gpgconf --list-dirs homedir` with the `gpg` directory under the path returned by `secure-key-agent vault-path`. |
| The agent will not start | Run `secure-key-agent security-status`. Check socket ownership, directory permissions, and whether another process is already listening. |
| Export fails | Check the new filename, parent directory, and whether the volume supports `0600` permissions. |

Prompts follow the macOS language preferences. Supported languages are Simplified Chinese, Traditional Chinese, English, Japanese, and Korean. The fallback is English.
