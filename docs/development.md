# Development guide

**English** · [简体中文](development.zh-CN.md)

[Home](../README.md) · [Security and recovery](../SECURITY.md)

## Open the project

From the repository root, run `open -a Xcode Package.swift`. Select the **secure-key-agent** scheme and **My Mac**. Use ⌘B to build, ⌘U to run unit tests, and ⌘R to run the CLI in the console. To pass arguments, open Edit Scheme → Run → Arguments and add each argument separately. Try `probe` first.

The Swift package contains the CLI, the SwiftUI executable, their shared KeyModel and unit tests. Build both executables with **SecureKeyAgent-Package**. Use `make app` to bundle the [isolated preview](manager.md). It links against the macOS system library libbsm and has no external Swift package dependencies. The deployment target is macOS 26. The build SDK must include ML-DSA, ML-KEM, and their Secure Enclave APIs. Check the system OpenSSH algorithms and GnuPG version separately.

## Project layout

| Path | Responsibility |
|---|---|
| [KeyManager](../Sources/KeyManager/) | SwiftUI views and bundled CLI access |
| [KeyModel](../Sources/KeyModel/) | Algorithm catalog, languages and public metadata |
| [Manager](../Sources/SecureKeyAgent/Manager/) | Key generation, public export and key checks |
| [main.swift](../Sources/SecureKeyAgent/main.swift) | CLI routing, startup checks, and helper entry points |
| [CLI](../Sources/SecureKeyAgent/CLI/) | Localized help and shell completion |
| [Policy](../Sources/SecureKeyAgent/Policy/) | Access decisions, grants, and job identities |
| [Security](../Sources/SecureKeyAgent/Security/) | Secure Enclave operations, system authentication, localized prompts, passphrase derivation, and memory and process protections |
| [Runtime](../Sources/SecureKeyAgent/Runtime/) | Sockets, processes, terminal identity, shared timing logic, and authentication contexts |
| [SSH](../Sources/SecureKeyAgent/SSH/) | Agent protocol, signing, Keychain storage, import, export, and private signing workers |
| [GPG](../Sources/SecureKeyAgent/GPG/) | GnuPG backend, Assuan requests, Pinentry, and approval reuse |
| [LaunchAgents](../LaunchAgents/) | Templates for services that start at login |
| [Tests](../Tests/) | Swift Testing unit tests and standalone integration scripts |

## Build and verify

| Command | What it does |
|---|---|
| `make unit` | Runs Swift unit tests without installing the executable. |
| `make integration` | Builds a temporary executable with simulated authorization and runs it against real OpenSSH and GnuPG tools. |
| `make test` | Runs both test groups. |
| `make release` | Builds and checks a signed copy with Hardened Runtime enabled. Leaves the installed program untouched. |
| `make install` | Verifies the signature strictly, replaces the installed executable atomically, and runs a self-check. |
| `make keychain` | Builds a signed candidate and uses an isolated copy to create and remove temporary Keychain entries. |
| `make test-auth` | Interactive test using temporary identities and a private socket. Approve the first signature, check whether the next one reuses the approval, then cancel the request after revocation. |

The integration script finds Swift sources recursively and defines `INTEGRATION_FIXTURE` only for the temporary build. **Never enable this flag in a production build.** Some tests deliberately deny requests. Check the exit status to determine the outcome. The CLI integration tests require system support for ML-DSA-44 + Ed25519 and a Homebrew build of GnuPG with hybrid encryption support.

The signed executable is at `.build/signed/secure-key-agent`. By default, the build uses an ad hoc signature, which provides no developer identity or notarization. If you have a signing certificate, use `make release SIGN_IDENTITY="certificate name or fingerprint"`. Do not install the regular SwiftPM build product directly. The installed program checks for Hardened Runtime at startup.

For hardware checks, run `secure-key-agent probe` to verify that unattended access fails. Then run `secure-key-agent check` and approve two requests for temporary keys. Xcode builds and standalone copies use separate data directories. Never keep production identities in build directories.

## Contribute changes

Keep the Apache-2.0 identifiers in Swift files. Review staged files before committing. Exclude private and public keys, sockets, signatures, test reports, coverage data, and build products. When changing authorization, check denial paths, terminal isolation, and fixed deadlines. When changing the key format, test migration and recovery from failure with a separate test identity first.
