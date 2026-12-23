# Contributing to SecureKeyAgent

**English** · [简体中文](CONTRIBUTING.zh-CN.md) · [Home](README.md)

## Run an isolated build

Use an Apple silicon Mac with Xcode 27, Swift 6.4, Python 3 and Homebrew GnuPG under `/opt/homebrew`. The Swift package targets macOS 26. The app’s deployment floor is the highest minimum required by the bundled components. The 1.3.0 image requires macOS 27.

Run `make preview` and open `.build/SecureKeyAgent Preview.app`. Use disposable identities. The preview uses a separate Keychain service and the folder `~/Library/Application Support/SecureKeyAgent Preview`. Preview copies share that folder. Keep the app in one location. It cannot register production login services.

The [Argon2 reference library](Sources/ThirdParty/Argon2/) is compiled into the helper. No separate runtime installation is required. Run the archive tests with enough memory for the fixed 2 GiB Argon2id profile.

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
| `make test-update` | After `make dmg`, verify signing, installation and startup rollback using a temporary key and isolated directory. |

For service or backup changes, use a dedicated test account. Check first launch, denied authentication, restart, empty-library restore, matching fingerprints and a real sign/verify and encrypt/decrypt round trip. Keep existing identities until verification succeeds.

## Isolated update rehearsal

Embed the same disposable public key in two test builds. Sign the final test 1.3.0 update manifest. Put the 1.2.0 and 1.3.0 disk images and 1.3.0 `.dmg.update.md` in one folder. Run `SKA_OTA_PAIR="/path/to/pair" swift test --filter isolatedOTAPair`. The test reads the trust root from the old image, simulates GitHub metadata, verifies the new image and tests rollback and file exchange. It runs the new helper diagnostics without launching the GUI or registering login items. Never publish builds containing the disposable signer.

## Prepare a release

Update the marketing version and build number in [package-app.sh](Scripts/Build/package-app.sh). The disk image name comes from the signed app. The first build installs pinned disk image tools in `.build/dmg-tools`. Packaging verifies upstream archives and patches against the Homebrew manifests, places them in **Sources** and tests the copied app after ejecting the image.

For external distribution, use a Developer ID Application identity with `SIGN_IDENTITY`. Complete [Apple notarization](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow), staple and verify the ticket, then recompute the final checksum. Building never uploads the app or publishes a release.

### Sign in-app updates

[EnclaveSigner.swift](Scripts/Release/EnclaveSigner.swift) uses a dedicated Secure Enclave P-256 key and the OpenSSH signature format. Only when setting up an independent release channel, run `swift -swift-version 6 Scripts/Release/EnclaveSigner.swift create`. Enroll the public key with `sh Scripts/Release/configure-signer.sh /path/to/update-p256.pub` and rebuild. The device-bound handle and public key live in `~/Library/Application Support/SecureKeyAgent Release/`, separate from the personal library. Retain the handle and original Mac. Before migration, use the original signer to authorize a transition release containing the next public key.

1. Build with `make dmg`, then run `make sign-update` on the final image and review the version and digest in the system prompt. Use `make release` for both steps together. The tool checks the local signing key, bundled signers and resulting signature. An explicit `UPDATE_SIGNING_KEY` selects a dedicated OpenSSH identity for isolated testing. There is no Git key fallback.
2. Append the matching `.build/dist/*.dmg.update.md` comment on a separate line in the raw GitHub Release body. Use tag `vX.Y.Z` and attach `SecureKeyAgent-X.Y.Z-macOS-arm64.dmg`. Sign again after any repackaging or stapling.
3. Mark the stable release as latest. From the previous version, check discovery, installation and service recovery. Missing signatures, mismatched digests and prereleases block in-app installation.

Keep the two language editions aligned. Use relative links and screenshots containing only sample identities. Follow the [security reporting guide](SECURITY.md) for private issues. Exclude real keys, library archives, runtime files and build products from changes.
