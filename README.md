# Colophon

**An open standard for a personal library that apps and AI agents are invited into.**

Your library lives on your devices. Your keys decide who gets access.

Colophon is a sync and identity protocol for the things a person reads, hears and writes: saved
articles, books, podcasts and notebooks. A library belongs to an **account**, a keyring of
controllers (passkeys, security keys, device owner keys, recovery kits) whose identifier is the
digest of its first authority record. Each app, device or agent joins as a **member**, with its own
key and a grant scoped to the namespaces it needs. Members write signed, encrypted operations, and
every client folds the admitted operations into the same state. A **home** keeps the history and
vouches for its head, but storage and transport never grant access: a home, a folder or iCloud
Drive only moves bytes it cannot read. There is no vendor account.

## Project status

Main builds as 0.8.0-dev. The [changelog](CHANGELOG.md) lists what each release changed.

The format of a library is 1.0, a candidate and not frozen yet. `colophon create` and the SDKs make
1.0 libraries. A library made before 1.0 still opens, unless it uses a name or a home's address that
1.0 refuses, and `colophon upgrade` moves it into a new one. Release 0.7.0 and earlier can't read a
1.0 library.

There is no prose specification of 1.0. It is defined by files that programs are held to:

| Read | For |
| --- | --- |
| [Format list](conformance/1.0/format.json) | Every version marker, kind of entry, bound and rule of 1.0, what is open, and what only one reader judges so far |
| [Signed cases for 1.0](conformance/1.0) | 421 law cases, 65 imports, 160 first entries, and the cases for records, with [a second reader](conformance/1.0/verifier/run.mjs) that shares no code with the core, and [cases of what it leaves to the core](conformance/1.0/second/run.mjs), answered by more of it |
| [Law](crates/colophon-law/README.md) and [rules](crates/colophon-rules/README.md) | Who may do what in a 1.0 library, and the part of Cedar a rule may use |
| [Translations](conformance/translation/README.md) | Reading and changing one app's records as another app's kind |
| Apps with their own library screens | What to draw and call: [Android](docs/android-app-screens.md), [web](docs/web-app-screens.md) |
| [Agents and chat apps](docs/agent-access.md) | How an agent asks, suggests and is held to its access |
| [0.5 specification](spec/colophon-0.5.md) and [guide](spec/colophon-0.5-guide.md) | The text 1.0 grew from: records, sealing, homes and pairing. Where it and the 1.0 files differ, the 1.0 files decide |
| [0.5 vectors](conformance/0.5/README.md) | 437 cases, still replayed: 1.0 keeps what they cover for older libraries |
| [Known issues](docs/known-issues.md) | Open gaps in the implementations |

## Use it

Choose a [release](https://github.com/luff-llc/colophon/releases) and check which files are
attached. Use packages and source from the same commit. If a package is missing, build it
from the tag using the [packaging guide](docs/release-packaging.md). Local builds are
unsigned. The packaging command records checksums and build inputs in the output directory.

| Package | File | Start with |
| --- | --- | --- |
| Apple XCFramework (macOS, iOS, visionOS) | `ColophonFFI-<version>.xcframework.zip` | [A new Apple app](docs/new-app.md), [the Apple session](docs/session.md), [native bindings](docs/native-bindings.md) |
| Android AAR (Kotlin) | `colophon-android-<version>.aar` | [Android and Kotlin](docs/android.md) |
| JavaScript package | `colophon-core-<version>.tgz` | [The JavaScript session](docs/js-session.md) |
| CLI launcher and platform binary | `colophon-cli-<version>.tgz` and `colophon-cli-<platform>-<arch>-<version>.tgz` | [Release packaging](docs/release-packaging.md) |
| Home bundle (Bun or Node) | `colophon-home-<version>.tar.gz` | [Reference relay and home](relay/README.md) |

The root Swift package is **ColophonSDK**. It expects the framework at
`sdk/apple/ColophonFFI.xcframework`: unzip the release's framework there, or build it with
`bash scripts/build-apple.sh`. Its products are `ColophonSession`, `ColophonHosts`,
`ColophonKeys`, `ColophonKit`, `ColophonKitStorage`, `ColophonFFI` (the
framework itself) and one kit per domain
(`ColophonSavedKit`, `ColophonBooksKit`, `ColophonListeningKit`, `ColophonNotesKit`).

Colophon is headless. LUFF’s own apps use a private suite package for their screens. Outside apps
build their own screens on `LibraryFlow`, `LibraryFlowScreen.decide` and `LibraryFlowWords`. See the
[SwiftUI gate sketch](docs/new-app.md#4-the-gate-and-what-it-shows).

The four domains are specified in [docs/domains](docs/domains/README.md):
[`reading.saved`](docs/domains/reading.saved.md), [`reading.books`](docs/domains/reading.books.md),
[`listening.podcasts`](docs/domains/listening.podcasts.md) and [`notes`](docs/domains/notes.md).

## Build and test from source

Rust 1.99.1, Bun, Node 24 with npm, wasm-bindgen CLI 0.2.130; Xcode for the Apple parts; JDK 17,
the Android SDK and NDK `30.0.16248370` for Android.

```sh
bash scripts/test-all.sh                 # before a push: all that needs no Mac or Android device
cargo test --workspace --locked          # Rust workspace (excludes ignored cases)
bash scripts/test-cli.sh                 # all CLI tests, relay cases and Concordance journeys
bash scripts/test-home.sh                # the home, with its kill loop
bash scripts/test-swift.sh               # the Apple SDK (builds the home module; needs the framework)
bash scripts/test-kotlin.sh              # the Kotlin SDK, with journeys against the real relay
bash scripts/test-js.sh                  # the JS session under Bun and in headless Chrome
bash scripts/package-release.sh --verify # build each package twice and compare
```

For the CLI and release checks, [select a Concordance build with interaction chains](spec/colophon/README.md). [Architecture](docs/architecture.md)
covers the crates and dependency pins, and
[performance](docs/performance.md) the measurements behind §21.1 item 11.

### Layout

| Path | What it is |
| --- | --- |
| `crates/colophon-core` | The sans-IO Rust core: records, the verifier for 1.0 and older libraries, and the engine |
| `crates/colophon-law`, `crates/colophon-rules` | What a library's law allows, installable modules, and the rules a law may ask |
| `crates/colophon-translate` | Reading and changing records of one kind as another's |
| `crates/colophon-agent` | The rules of a standing agent, run by `colophon agent` |
| `crates/colophon-outside` | What an agent may do in apps outside the library, run by `colophon outside` ([outside apps](docs/outside-apps.md)) |
| `crates/colophon-cli`, `spec/colophon` | Command line, MCP server and executable interaction catalog |
| `crates/colophon-{books,listening,notes,saved}` | Domain operations and folds |
| `crates/colophon-ffi`, `crates/colophon-wasm` | UniFFI (Swift, Kotlin) and WASM exports of the core |
| `crates/colophon-home-wasm`, `relay/` | The home as a WASM module and the Bun/Node relay that serves it |
| `swift/`, `Package.swift` | The Apple SDK (ColophonSDK) |
| `sdk/kotlin`, `sdk/android` | The Kotlin session and the Android library |
| `js/` | `@colophon/core`, the JavaScript session |
| `crates/colophon-conformance`, `crates/colophon-conformance-wasm` | The 0.6 session surface for a host's conformance tests; nothing shipped depends on it |
| `kinds/` | The shared kinds of record a library can declare |
| `conformance/` | Cases for 0.5, 0.6 sessions, 1.0, translations and devices; the keys in it are test keys, never for a real library |
| `apps/`, `examples/`, `playground/` | Test apps, a sample app and the historical 0.4 browser playground |

## Why

Personal AI is only as trustworthy as the place your memory lives. Today that place is
whichever app owns your data, and an agent either scrapes it or doesn't get in. Colophon
makes access explicit instead:

- **Scoped.** An agent can read your listening without seeing your reading.
- **Revocable.** Ending access stops future reads and writes. It doesn't rewrite the past: what
  a member already wrote stays, still attributed to it.
- **Attributed.** Who wrote something comes from their key, never from a field they fill in.
  AI-written notes carry `origin: ai`, so they can't pass for the person's words.
- **Portable.** Every client folds the same operations into the same meaning, so a person can
  change apps without losing what their history means.
- **Honest.** Missing history, keys or files remain visible, retryable states. Nothing is
  reported as an empty library because a member lacks permission.

## Earlier versions

[0.4](spec/colophon-0.4.md) replaced the single root key with a keyring
([keys](spec/colophon-0.4-keys.md)).
[0.3](spec/colophon-0.3.md) separated immutable intent from replaceable playback state.
[0.1](spec/colophon-0.1.md) is the baseline inside LUFF's shipped Swift apps, whose libraries
move to 0.5 by a verified succession. In LUFF's Marginalia repository, "Colophon 0.2"
([note](spec/colophon-0.2.md)) names the Swift layout-2 step that 0.3 absorbed.

## License

Apache License 2.0. See [LICENSE](LICENSE).
