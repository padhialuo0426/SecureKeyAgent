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

Before replacing the app, finish active work, disable both services and quit. After replacing it, open the installed copy and enable the services you need. Removing the app leaves library data and Keychain items in place.
