# PrivChat Messenger — core

The shared core and the build of **PrivChat Messenger** (<https://privchat.wiki>): end-to-end encrypted,
peer-to-peer messaging over Tor, with no accounts.

Every app (Android, desktop, iPhone, bot) compiles this same core. **Start here to build any of them.**

| path | what it is |
|---|---|
| [`BUILDING.md`](BUILDING.md), `get-sources.sh` | how to build, and the script that brings the other modules |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/PROTOCOL.md`](docs/PROTOCOL.md) | how it works inside, and what travels on the wire |
| `nucleo/src/commonMain/` | cryptography, protocol, storage, transports and chat logic, common to all platforms (Kotlin Multiplatform) |
| `nucleo/src/jvmMain/` | the implementations for Android, desktop and the bot |
| `nucleo/src/iosMain/`, `nucleo/src/nativeInterop/` | the implementations for the iPhone and their bindings to the native libraries |
| `nucleo/src/*Test/` | the tests |
| `gradle/`, `gradlew`, `*.gradle.kts` | the build, with the checksum of every library in `gradle/verification-metadata.xml` |
| `herramientas/` | generators of the third-party notice, the language model packages and the built-in world map |

This snapshot corresponds to **Android 2.36.2 (build 110), desktop 1.28.0, iPhone 1.6.1 (55) and PrivChat Live 1.28.0**.

## Build it

The build lives in `privchat-core`:

```bash
git clone https://codeberg.org/privchat-messenger/privchat-core PrivChat
cd PrivChat
./get-sources.sh all
```

`get-sources.sh` lays the other repositories over it, each in its own place in
the source tree. [`BUILDING.md`](https://codeberg.org/privchat-messenger/privchat-core/src/branch/main/BUILDING.md)
has the steps for each platform, the native libraries and the tests.

## The other repositories

- `privchat-android` — the Android app
- `privchat-desktop` — the desktop app (Windows, Linux, macOS) and the interface, which the iPhone app also uses
- `privchat-ios` — the iPhone app shell (Swift entry point, screen-sharing extension, resources, Xcode project)
- `privchat-bot` — the bot daemon
- `privchat-native` — the native libraries (Tor, cryptography, camera, voice, wallet)
- `privchat-live` — PrivChat Live, the bootable USB system

Every repository gets one snapshot per release. Comments and names in the code
are in Spanish.

## Documentation

- [Architecture](https://codeberg.org/privchat-messenger/privchat-core/src/branch/main/docs/ARCHITECTURE.md)
- [Protocol](https://codeberg.org/privchat-messenger/privchat-core/src/branch/main/docs/PROTOCOL.md)
- [How to contribute](CONTRIBUTING.md)
- [Security policy](SECURITY.md)

## Licence

Copyright © SecureAudit. Developed by David Fdez Segoviano.

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version. See [`LICENSE`](LICENSE).

Third-party components keep their own licences; the full notice is shipped
inside each app.

The name "PrivChat Messenger" and the logo are not covered by that licence. If
you distribute a modified version, give it another name and icon.
