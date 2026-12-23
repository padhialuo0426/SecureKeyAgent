# Background services and software updates

[Home](../../README.md) · **English** · [简体中文](../zh-CN/services.md)

Open **Background Services** from the sidebar to manage the built-in SSH and GPG agents. Only turn on what you actually use — macOS launches enabled services automatically when you log in, and they keep running even after you close SecureKeyAgent's window.

- **SSH** defaults to unified mode (**All SSH & Secure Enclave keys**), serving imported Keychain SSH keys, named SSH/PEM/FIDO keys, and Secure Enclave P-256 signing keys together with automatic hot-reload whenever you add, import, or delete keys. You can still pin SSH to a specific source if needed.
- **GPG** serves SecureKeyAgent's dedicated OpenPGP keyring. The very first time you turn it on, it may take a moment to initialize the keyring. Confirm that both your primary key and required subkeys are ready before signing or encrypting.
- **Menu Bar Extra:** An optional macOS menu bar icon (toggleable from the menu) lets you check SSH/GPG status, copy public keys, or lock all temporary approvals in one click.

## Connect a client & the `ska` CLI

To wire up a terminal session without touching your shell config files, click **Copy terminal setup** in **Background Services**, review the snippet, and paste it into the terminal you want to use. It points that session at the bundled `ska` CLI, SSH socket, and GPG home directory.

When running `ska` from an interactive terminal (including over remote SSH into your MacBook), policy and management changes prompt for your macOS account password directly in the terminal via OpenDirectory rather than showing a GUI dialog that remote SSH sessions cannot see.

If you prefer configuring a GUI Git client or editor directly, point it to these paths:

| Setting | Path |
| --- | --- |
| **SSH authentication socket** | `~/.local/share/secure-key-agent/agent.sock` |
| **GPG home directory** | `~/.local/share/secure-key-agent/gpg` |

## Service status & troubleshooting

| Status | What to do |
| --- | --- |
| **Running** | Ready to go — make sure your terminal or client points to the paths above. |
| **Needs macOS approval** | Click **Open Login Items**, allow SecureKeyAgent in System Settings, then return and refresh. |
| **Registered · not ready** | Give the readiness check a moment. If it flips back to Off, refresh and try enabling it again; if it keeps failing, double-check that the app is intact and installed in `/Applications` or `~/Applications`. |
| **Socket in use** | Another agent is already listening on that path. Stop the competing service first — never delete a live socket file by hand. |

Each service card displays its registration status, whether it's talking to the current bundled helper, and the last check time:
- **Recheck** probes just that one service without disturbing the other.
- **Repair** re-registers a service that's stuck in *Registered · not ready* and re-verifies the connection, keeping your selected SSH identity intact (resolve any socket conflicts first).

## Software updates

Choose **Check for Updates…** from the app menu or the **About** window to check GitHub Releases. Preview builds intentionally skip update checks and Login Item registration.

> [!NOTE]
> In-app updates require the enrolled production update public key. If you're upgrading from `1.1.0`, `1.2.0 Build 7`, or a test build with a disposable signer, finish any active signing/decryption, quit the app, and replace `SecureKeyAgent.app` in **Applications** manually once. On first launch, the new copy automatically re-registers any services macOS still marks as enabled.

### How automatic checks work

- **Daily checks** are enabled by default and only run while SecureKeyAgent is open.
- **Automatic installation** is off by default. If you turn it on, any verified update found by a background check starts a 60-second countdown while the update window is visible before downloading and installing. Turning off update checks also disables automatic installation, and manual checks always wait for your confirmation.
- **Remind Me Later** (or closing the window) defers the prompt until the next check. **Skip This Version** silences automatic prompts for that release only — you can still pick it up manually later.

### What happens when you click Update and Restart

SecureKeyAgent downloads the DMG and [verifies its signature and digest](../../SECURITY.md#trusting-updates) before touching your installed app. Make sure:
- SecureKeyAgent lives in a writable `/Applications` or `~/Applications` folder.
- You've finished any active signing/decryption and closed open sheets.

Installing briefly restarts enabled background services and clears temporary approvals. If the new version fails to launch, the updater automatically attempts to roll back to the previous copy.

Once the new version starts, it restores only the services that were enabled before and checks SSH and GPG independently — your key library, access policies, and SSH identity selection stay intact. If macOS asks for Login Item approval again, click **Open Login Items**; if a readiness check fails, check for socket conflicts and click **Retry services**. (Uninstalling the app itself never deletes your key library or Keychain items.)
