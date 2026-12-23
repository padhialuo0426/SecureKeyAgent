# Contributing to SecureKeyAgent

**English** · [简体中文](CONTRIBUTING.zh-CN.md) · [Home](README.md)

Thanks for your interest in contributing! This guide covers how to set up an isolated development build, where things live in the repository, how to run tests, and how releases are packaged and signed.

## Development setup

You'll need an **Apple silicon Mac** with:
- Xcode 27 and Swift 6.4
- Python 3
- Homebrew GnuPG installed under `/opt/homebrew`

The Swift package targets **macOS 26**, while the distributed app's actual minimum OS version follows the highest requirement among its bundled components (currently **macOS 27** for the packaged DMG).

### Run an isolated preview build

```sh
make preview
open ".build/SecureKeyAgent Preview.app"
```

Always use disposable keys when testing. The preview build uses its own Keychain service and stores data in `~/Library/Application Support/SecureKeyAgent Preview`, completely separate from your production library. Because all preview copies share that directory, keep the preview app in one place rather than moving it around. Preview builds also skip production Login Item registration and update checks.

The [Argon2 reference library](Sources/ThirdParty/Argon2/) is compiled directly into the helper binary, so no external runtime dependency is needed. Make sure your Mac has enough free RAM when running archive tests, since the fixed Argon2id profile uses **2 GiB** of memory per derivation.

## Repository layout

| Path | What lives here |
| --- | --- |
| [Sources/App/](Sources/App/) | SwiftUI app, [key library & backup UI](Sources/App/Library/), [background service controls](Sources/App/Services/) |
| [Sources/Agent/](Sources/Agent/) | Bundled helper binary, SSH/GPG proxy services, authentication, key operations, and backup/restore |
| [Sources/Shared/](Sources/Shared/) | Shared models, algorithm catalog, localization helpers, and build-specific vault paths |
| [Resources/](Resources/) | Icon Composer assets, embedded update signers, and app-scoped LaunchAgent plists |
| [Tests/](Tests/) | Swift Testing unit tests for the UI/agent plus isolated integration test scripts |
| [Scripts/](Scripts/) | App bundling, DMG packaging, verification scripts, and OTA update signing |

**Architectural boundary:** The SwiftUI app is a thin client that talks to the bundled helper inside its own `.app` bundle. All private key operations, policy enforcement, authentication, and filesystem work belong in `Sources/Agent/` — keep them out of SwiftUI view bodies. Never enable simulated authentication in a distributable build target.

## Running checks

| Command | What it verifies |
| --- | --- |
| `make unit` | Runs unit tests for both the SwiftUI view models (`KeyManagerTests`) and the agent (`SecureKeyAgentTests`). |
| `make integration` | Exercises end-to-end workflows with disposable keys, simulated approval, system OpenSSH, and the host's GnuPG. |
| `make test-app` | Builds `SecureKeyAgent.app` and runs the integration suite against the bundled GnuPG binaries in isolation. |
| `make keychain` | Writes, reads, and cleans up disposable test items in the local Keychain. |
| `make test-auth` | Runs interactive tests with a disposable key to verify real macOS approval, session reuse, revocation, and cancellation. |
| `make dmg` | Builds and verifies the signed DMG plus its SHA-256 checksum under `.build/dist/`. |
| `make test-update` | After `make dmg`, tests OTA manifest signing, app replacement, and launch-failure rollback in an isolated folder with a temporary key. |

If your changes touch **background services** or **backup/restore**, test them in a dedicated macOS test account before opening a PR. Walk through first launch, denied macOS approval, reboot/relogin, restoring into an empty library, fingerprint matching, and real sign/verify + encrypt/decrypt round trips. Keep any existing keys untouched until every check passes.

## Isolated OTA upgrade rehearsal

To rehearse a full upgrade between two packaged DMGs without touching production builds:

1. Embed the same disposable update public key into both test builds and sign the newer DMG's update manifest.
2. Put the older DMG, newer DMG, and newer `.dmg.update.md` into a single directory.
3. Run:
   ```sh
   SKA_OTA_PAIR="/path/to/pair" swift test --filter isolatedOTAPair
   ```

The test extracts the trust root from the older DMG, mocks GitHub release metadata, verifies the newer image, and exercises both rollback and atomic app swap (running helper diagnostics without launching the GUI or registering real Login Items). Never publish a build containing a disposable signer key.

## Packaging and releasing

1. Bump `CFBundleShortVersionString` and `CFBundleVersion` in [Scripts/Build/package-app.sh](Scripts/Build/package-app.sh) (the DMG filename is derived automatically from the signed app).
2. Run `make dmg`. On the first run, pinned DMG tools are installed under `.build/dmg-tools`. The script verifies upstream GnuPG archives and patches against Homebrew manifests, bundles them into **Sources**, and verifies the copied app after ejecting the image.
3. For public distribution with a Developer ID certificate, pass `SIGN_IDENTITY="Developer ID Application: …"`, complete [Apple notarization](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow), staple and validate the ticket, and recompute the final SHA-256. (None of the build scripts upload artifacts or publish releases automatically.)

### Signing in-app updates

[Scripts/Release/EnclaveSigner.swift](Scripts/Release/EnclaveSigner.swift) signs release manifests with a dedicated Secure Enclave P-256 key in OpenSSH signature format.

Only if you are bootstrapping an independent release channel:
```sh
swift -swift-version 6 Scripts/Release/EnclaveSigner.swift create
sh Scripts/Release/configure-signer.sh /path/to/update-p256.pub
```
The hardware handle and public key are stored in `~/Library/Application Support/SecureKeyAgent Release/`, completely separate from your personal key library. Keep both the handle and the original Mac safe — before retiring or migrating that Mac, sign a transition release that includes your next update public key.

For each release:

1. Build the final image with `make dmg`, then run `make sign-update` (or `make release` to run both). Double-check the version and SHA-256 shown in the macOS approval prompt. The script verifies the local signing key, bundled `allowed_signers`, and resulting signature. (For isolated tests, `UPDATE_SIGNING_KEY` lets you point at a disposable OpenSSH key; it never falls back to your Git signing key.)
2. Create a GitHub Release tagged `vX.Y.Z`, attach `SecureKeyAgent-X.Y.Z-macOS-arm64.dmg`, and append the generated `.build/dist/*.dmg.update.md` HTML comment on its own line at the bottom of the raw release notes. If you repackage or staple the DMG later, sign it again.
3. Mark the stable release as **Latest**, then verify update discovery, installation, and service recovery from the previous release. Missing signatures, mismatched digests, or prerelease flags will intentionally block in-app installation.

## PR guidelines

- Keep the English and Simplified Chinese docs in sync when changing user-facing behavior.
- Use relative links inside docs, and make sure any screenshots only show disposable sample keys.
- Never commit real keys, `.skalibrary` backups, runtime sockets/state, or `.build/` artifacts.
- For security-sensitive issues, follow the private reporting steps in [SECURITY.md](SECURITY.md).
