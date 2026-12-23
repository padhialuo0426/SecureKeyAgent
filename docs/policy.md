# Access policies and shell completion

**English** · [简体中文](policy.zh-CN.md)

[Home](../README.md) · [SSH](ssh.md) · [GnuPG](gpg.md) · [Security](../SECURITY.md)

## Choose a policy

New installations use **L1 session for 10 minutes**. Existing valid SSH and GPG durations are retained. Each key can override the default. Read the effective rules before changing them.

```sh
secure-key-agent policy list
secure-key-agent policy default session
secure-key-agent policy timeout 10
```

| Level | Command value | Scope |
|---|---|---|
| L0 | `auto` | Unattended signing or GPG decryption after explicit setup. Never the default. |
| L1 | `session` | Fixed 1, 2, 5, 10 or 30 minutes from first approval. Separate by terminal and key. GPG also separates signing and decryption. |
| L2 | `always` | Fresh macOS approval for each operation. |
| L3 | `deny` | Reject private use without requesting approval. Listing public keys and verifying signatures remain available. |

Reducing protection or extending the window requires system approval. Raising protection takes effect without a prompt. A policy revision invalidates previous temporary approvals, including those for other keys. The default applies only to keys without overrides. Use `policy reset` to remove an override. The list shows effective levels, not remaining time.

```sh
secure-key-agent policy set ssh demo always
secure-key-agent policy set ssh demo deny
secure-key-agent policy reset ssh demo
secure-key-agent policy set gpg "$SUBKEY_FINGERPRINT" always
secure-key-agent policy reset gpg "$SUBKEY_FINGERPRINT"
```

Use an imported SSH name or a full GPG primary or subkey fingerprint from `policy list`. GPG internally matches complete keygrips, including both components of hybrid keys. An explicit denial takes precedence over overlapping grants. Native file signing and the separate local SSH identity support only `always` and `deny`, with an L2 minimum. Use `policy set native signing always` or `policy set local identity always`. Private key export always requires separate approval and is unavailable under L3.

## Unattended access

**Any permitted process with access to the agent socket may use an L0 key across terminals.** Prefer a dedicated job identity and restrict it on the remote service. L0 does not verify the repository or host. Do not forward the agent.

For a personal key, start the corresponding agent first. Request temporary access from a local interactive terminal. Check the name, fingerprint and lifetime, type `AUTO TEMPORARY`, then approve the system prompt. Omitting the lifetime selects temporary access. A disabled key must be re-enabled first.

```sh
secure-key-agent policy set ssh demo auto temporary
secure-key-agent policy set gpg "$SUBKEY_FINGERPRINT" auto temporary
secure-key-agent ssh lock
secure-key-agent gpg lock
```

Temporary access lasts until the corresponding lock, policy change, agent restart, or earlier system invalidation. It is not limited to the terminal or the L1 duration. GPG only supports temporary L0 because its keys share an unlocking secret. A recognized GPG client can use the selected key for its supported signing and decryption operations.

**Persistent personal SSH access** requires `AUTO PERSISTENT` and system approval. It adds a device-bound signing capability to the local Keychain. It survives agent restarts. It still requires a running agent, access to the Keychain and a device that has been unlocked since boot. It does not remove an existing OpenSSH file passphrase. A key originally protected by a passphrase can still require that passphrase.

```sh
secure-key-agent policy set ssh demo auto persistent
secure-key-agent policy set ssh demo deny
```

The second command disables the grant. **Signing out, closing a terminal or running `ssh lock` does not revoke persistent L0.** To return to interactive use, select `session` or `always`, or reset to a suitable default. The CLI retains the original authentication requirement for export. See [security boundaries](../SECURITY.md) before enabling persistent access.

## Dedicated SSH jobs

Create a separate key with a permanent L0 rule. This requires typed confirmation and system approval. Distribute only the public key. Start a dedicated listener in a foreground terminal.

```sh
secure-key-agent ssh generate ci-demo --algorithm mldsa44-ed25519 --policy auto
secure-key-agent ssh auto-public ci-demo
secure-key-agent ssh serve-auto ci-demo
```

In another terminal, select this socket only for the intended job. The normal SSH agent never offers the job identity.

```sh
SSH_AUTH_SOCK="$(secure-key-agent ssh auto-socket ci-demo)" ssh-add -l
secure-key-agent policy set job ci-demo deny
```

The job supports `auto` and `deny` only. Disabling it blocks new signatures without removing its public key or ending current connections. Re-enable with `policy set job ci-demo auto` and approve again. The job service does not start automatically at boot.

## Help and completion

Run `secure-key-agent help policy`, `secure-key-agent ssh --help`, or `secure-key-agent help completion`. Help follows the macOS language preferences for English, Simplified Chinese, Traditional Chinese, Japanese and Korean. Command names stay the same. Run the command for your shell after installation.

| Shell | Load in the current session |
|---|---|
| Zsh | `autoload -Uz compinit && compinit` if needed, then `source <(secure-key-agent completion zsh)` |
| Bash | `source <(secure-key-agent completion bash)` |
| Fish | `secure-key-agent completion fish \| source` |

Completion suggests commands, levels, durations, local key names and public GPG fingerprints. To keep completion enabled, add the appropriate command to your shell startup file.
