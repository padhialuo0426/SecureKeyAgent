# Contributing to SecureKeyAgent

**English** · [简体中文](CONTRIBUTING.zh-CN.md) · [Home](README.md)

## Run an isolated build

Use an Apple silicon Mac with Xcode 27, Swift 6.4, Python 3 and Homebrew GnuPG under `/opt/homebrew`. The Swift package targets macOS 26. The app’s deployment floor is the highest minimum required by the bundled components. The 1.1.0 image requires macOS 27.

Run `make preview` and open `.build/SecureKeyAgent Preview.app`. Use disposable identities. The preview uses a separate Keychain service and the folder `~/Library/Application Support/SecureKeyAgent Preview`. Preview copies share that folder. Keep the app in one location. It cannot register production login services.

## Find the code

| Location | Responsibility |
| --- | --- |
| [App](Sources/App/) | SwiftUI window, [library and backup](Sources/App/Library/), [background service controls](Sources/App/Services/) |
| [Agent](Sources/Agent/) | Bundled helper, SSH and GPG services, authorization, key operations and local backup |
| [Shared](Sources/Shared/) | Inventory, algorithms, locales and build-specific library paths |
| [Resources](Resources/) | Icon Composer layers and app-scoped LaunchAgents |
| [Tests](Tests/) | View model and agent unit tests, isolated integration programs |
| [Scripts](Scripts/) | App assembly, release packaging and disk image verification |

The GUI sends requests to the helper in its own bundle. Key operations and policy checks belong in the helper. Keep authentication and filesystem work outside SwiftUI view bodies. Never enable simulated authorization in a distributed target.

## Choose a check

| Build target | Result |
| --- | --- |
| `make unit` | Run view model and agent tests. |
| `make integration` | Exercise temporary identities with simulated approval, system OpenSSH and the build machine’s GnuPG. |
| `make test-app` | Build the app and exercise the bundled GnuPG binaries in isolation. |
| `make keychain` | Write, verify and remove disposable entries in the local Keychain. |
| `make test-auth` | Verify real approval, reuse, revocation and cancellation with a temporary identity. |
| `make dmg` | Assemble and verify the disk image and produce a SHA-256 checksum in `.build/dist/`. |

For service or backup changes, use a dedicated test account. Check first launch, denied authentication, restart, empty-library restore, matching fingerprints and a real sign/verify and encrypt/decrypt round trip. Keep existing identities until verification succeeds.

## Prepare a release

Update the marketing version and build number in [package-app.sh](Scripts/Build/package-app.sh). The disk image name comes from the signed app. The first build installs pinned disk image tools in `.build/dmg-tools`. Packaging verifies upstream archives and patches against the Homebrew manifests, places them in **Sources** and tests the copied app after ejecting the image.

For external distribution, use a Developer ID Application identity with `SIGN_IDENTITY`. Complete [Apple notarization](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow), staple and verify the ticket, then recompute the final checksum. Building never uploads the app or publishes a release.

Keep the two language editions aligned. Use relative links and screenshots containing only sample identities. Follow the [security reporting guide](SECURITY.md) for private issues. Exclude real keys, library archives, runtime files and build products from changes.
