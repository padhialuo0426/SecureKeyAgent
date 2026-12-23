# Run SSH and GPG in the background

[Home](../../README.md) · **English** · [简体中文](../zh-CN/services.md)

Open **Background Services** in the sidebar. Enable only the services you use. macOS starts enabled services at login and keeps them running after you quit the app.

- **SSH** offers a named key, a local file identity or a group of imported keys if present. Disable SSH before changing the selection. Creating a new key does not add it to a running service.
- **GPG** uses the dedicated OpenPGP keyring. The first activation may initialize the keyring. Check the primary key and the appropriate subkey before use.

## Connect a client

For a new terminal, select **Copy terminal setup**. Review the text, then paste it into the intended session. This selects the bundled tools, SSH socket and GPG home for that session. The app does not edit shell profiles or client settings. For graphical clients, configure the relevant path in the client’s preferences.

| Setting | Location |
| --- | --- |
| SSH authentication socket | `~/.local/share/secure-key-agent/agent.sock` |
| GPG home | `~/.local/share/secure-key-agent/gpg` |

## Interpret the status

| Status | Action |
| --- | --- |
| Running | Confirm that the client is using the path above. |
| Needs macOS approval | Choose **Open Login Items**, allow the app in System Settings, return and refresh. |
| Registered · not ready | Wait for the readiness check. If registration rolls back to Off, refresh and try Enable again. If it repeats, verify the app signature and installation location. |
| Socket in use | Check which agent owns the path. Stop the other service before enabling this one. Do not remove a live socket. |

Each service shows its registration, connection to the current helper and last check time. **Recheck** probes that service alone. For a registered service that is not ready, **Repair** re-registers it and verifies the connection. Resolve socket conflicts first. Repair preserves the selected SSH identity.

## Software updates

To upgrade from 1.1.0, finish signing and decryption, quit the app, replace it manually in Applications and launch the new copy. On first launch it re-registers services macOS still reports as enabled. Check **Background Services** for their status.

Choose **Check for Updates…** in the app menu or About. Preview builds skip checks and service registration. In-app updates require the enrolled production public key. Users of 1.2.0 Build 7 or a disposable test signer must manually install a release containing the production key.

- Daily GitHub checks are on by default and run only while the app is running.
- Automatic installation is off by default. If enabled, a verified offer from a scheduled check starts a 60-second countdown while the update window is active. Then the app downloads and installs the update. Disabling checks also disables automatic installation. Manual checks always leave installation up to you.
- **Remind Me Later** or closing the window postpones the offer until the next check. **Skip This Version** suppresses automatic offers and installation only for that version. A manual check can still find it.

**Update and Restart** downloads and [verifies the package](../../SECURITY.md#trusting-updates). The app must be in a writable `/Applications` or `~/Applications` folder. Finish active work and close sheets first. Installation briefly interrupts enabled services and ends temporary approvals. The app attempts to restore the previous version if the new copy fails to launch.

The new app restores only previously enabled services and checks SSH and GPG separately. It keeps your library, access policies and SSH source. Choose **Open Login Items** if macOS requests approval. If a connection check fails, check for a socket conflict and choose **Retry services**. Removing the app leaves library data and Keychain items in place.
