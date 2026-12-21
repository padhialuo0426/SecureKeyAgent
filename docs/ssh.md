# SSH and Git

**English** · [简体中文](ssh.zh-CN.md)

[Home](../README.md) · [Start at login](operations.md) · [Security and recovery](../SECURITY.md)

## Import your first key

Start with an OpenSSH key that you have backed up independently. The example names it `demo`. Replace the path in the import command with the path to your private key.

```sh
secure-key-agent ssh import demo /path/to/private_key
secure-key-agent ssh list
secure-key-agent ssh public demo
```

SecureKeyAgent validates the key with the system OpenSSH tools. For each imported key, it creates a separate ML-KEM-1024 protection key in the Secure Enclave, encrypts the input file with AES-256-GCM, and stores the encrypted copy in the local Keychain. The name and public key are bound to the ciphertext.

The original file stays in place. If it has a passphrase, enter it when importing and again when using the key. Run the agent in a foreground terminal so you can answer the prompt. SecureKeyAgent does not save the original passphrase.

- The key must be a regular OpenSSH file owned by you, with no permissions for other users or groups. The maximum size is 64 KiB. Symbolic links are rejected.
- Supported algorithms include Ed25519, ECDSA P-256/384/521, ML-DSA-44 + Ed25519, and RSA with SHA-2 signatures only. Your system OpenSSH must also support the algorithm.
- Each data directory can hold up to 24 entries. Use 1 to 48 lowercase letters, digits, underscores, or hyphens. Names cannot start with a hyphen. Both names and public keys must be unique.
- Keep the installation path stable when reinstalling. The Keychain service name depends on the data directory.

## Start the agent

Run the service in the first terminal. Omit the name to offer all imported identities, or supply several names to limit the selection. Press Ctrl-C to stop a foreground service. Stop the service before importing or removing keys.

```sh
secure-key-agent ssh serve demo
```

Run the following commands in a second terminal. Use a separate path containing only the public key so SSH will use the agent. Check for an existing `demo.pub` before redirecting output to that path.

```sh
export SSH_AUTH_SOCK="$(secure-key-agent vault-path)/agent.sock"
ssh-add -l
secure-key-agent ssh public demo > demo.pub
ssh-add -T demo.pub
```

`ssh-add -T` signs and verifies a challenge locally without connecting to a server. Once the server authorizes the public key, replace the example username and hostname and connect.

```sh
ssh -o IdentitiesOnly=yes -o ForwardAgent=no -i "$PWD/demo.pub" user@example.org
```

For a persistent setup, configure `IdentityAgent ~/.local/share/secure-key-agent/agent.sock`, `IdentityFile` pointing to the public key, and `IdentitiesOnly yes` for the host in `~/.ssh/config`. Set `SSH_AUTH_SOCK` in the environment that launches Git and `ssh-add` as well.

## Sign commits in the current repository

Keep the public key at a stable path outside the repository. The following commands change only the current repository. On your hosting platform, register the public key for signing commits and for authenticating pushes as appropriate.

```sh
git config --local gpg.format ssh
git config --local user.signingkey /absolute/path/to/demo.pub
git config --local commit.gpgsign true
```

For local commit verification, set `gpg.ssh.allowedSignersFile` to a trusted signers file. The following standalone file example uses a test principal and a dedicated namespace.

```sh
printf 'local test\n' > message.txt
printf 'test %s\n' "$(cat demo.pub)" > allowed_signers
ssh-keygen -Y sign -f demo.pub -n local-test message.txt
ssh-keygen -Y verify -f allowed_signers -I test -n local-test -s message.txt.sig < message.txt
```

## Reuse approvals and connections

```sh
secure-key-agent ssh timeout 10
secure-key-agent ssh timeout
secure-key-agent ssh lock
```

Fresh installations prompt for every request. You can choose 1, 2, 5, 10, or 30 minutes. Each approval is scoped to the user, controlling terminal, session ID, session leader’s start time, and public key. The prompt shows the key name, short fingerprint, session ID, and duration.

Different processes in one terminal can share an approval. A new terminal, an ended session, or a caller whose identity cannot be verified requires fresh approval. The timer starts at the first approval and includes time spent asleep. Subsequent requests never extend it.

Changing the duration, running `ssh lock`, or restarting the agent clears approvals. Locking leaves existing remote sessions open. Scripts in the same terminal can also use the approval. Keep agent forwarding disabled.

### Optional SSH connection sharing

Enable connection sharing only for selected hosts. First add this block to your interactive zsh startup file, then open a new terminal.

```sh
if [[ -o interactive && -x "$HOME/.local/bin/secure-key-agent" ]]; then
  if SKA_SESSION=$("$HOME/.local/bin/secure-key-agent" ssh session-id 2>/dev/null); then
    export SKA_SESSION
  else
    unset SKA_SESSION
  fi
fi
```

Append the rule below to your SSH configuration. Replace `example-host` with an existing host alias and check that the host uses the public key for `demo`.

```sshconfig
Match originalhost example-host exec "~/.local/bin/secure-key-agent ssh _mux demo %C"
    ControlMaster auto
    ControlPath ~/.ssh/cm/${SKA_SESSION}-%C
    ControlPersist 10m
```

`ControlPersist` measures idle time. The agent also checks the terminal session and approval deadline. When the approval expires, it asks the master connection to stop accepting new sessions. The environment variable only selects a socket path. Malicious software running as the same user could still access the control socket directly.

## Export or remove a key

Only imported entries can be exported. Export requires separate local approval and cannot be triggered through the SSH socket. Check the name, full fingerprint, and destination path.

```sh
secure-key-agent ssh export demo --output /Volumes/Backup/demo
```

Use an encrypted offline volume that supports file permissions. The destination must be a new file. SecureKeyAgent creates it with mode `0600`. If the original key had no passphrase, the exported file contains the unencrypted key and anyone with a copy can use it. Canceling authentication creates no file. Export leaves the Keychain entry intact.

To remove a key, verify an independent backup and stop the agent first. Run `secure-key-agent ssh remove demo SHA256:FULL_FINGERPRINT` with the full fingerprint shown by `ssh list`. This deletes only the Keychain copy.

## Generate a separate local SSH key

```sh
secure-key-agent ssh generate mldsa44-ed25519
secure-key-agent ssh serve-local
```

You can also select `ecdsa` to generate a P-521 key. OpenSSH creates an encrypted private key file and `identity.pub` in the data directory. Hardware protects the secret used to unlock the file. Each installation supports one such local identity. `serve-local` and `serve` share a socket, so run only one at a time. `serve-local` always requires a separate approval.
