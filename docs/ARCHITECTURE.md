# PrivChat Messenger: architecture

This document describes how the source of PrivChat Messenger is organised: modules, repositories, native boundaries, threads and processes. It ends with a table that says where to look when auditing. The protocol is described in `PROTOCOL.md`.

## 1. Overview

```
   Android app          desktop app (Windows, Linux, macOS)    iPhone app     bot
     app/                        escritorio-app/                iosApp/    demonio/
       |                              |       \____________________/          |
       |                         escritorio/                                  |
       |                              |                                       |
       +------------------------------+----------------+----------------------+
                                      |
                                   nucleo/
        cryptography, protocol, storage, transports, chat logic
                                      |
              native libraries: Tor, cryptography (iPhone), Bluetooth,
              camera, Codec2, wallet, speech, translation
```

The core, `nucleo`, holds everything that decides what is sent and what is stored. The apps add the interface, the system's key store, the database driver, audio, camera and notifications.

The apps and the core are written in Kotlin. The core is Kotlin Multiplatform, with common code and one implementation per platform family. The native libraries are in Rust and C++.

## 2. Modules

| Module | What it is | Depends on |
|---|---|---|
| `nucleo` | shared core, without interface | native libraries |
| `app` | Android app, Jetpack Compose | `nucleo` |
| `escritorio` | services of the desktop and iPhone apps: opening the store, starting Tor, preferences, media codecs | `nucleo` |
| `escritorio-app` | interface of the desktop and iPhone apps, Compose Multiplatform | `escritorio`, `nucleo` |
| `demonio` | bot daemon for servers, with a local API | `nucleo` |
| `iosApp` | iPhone shell in Swift: entry point and screen-sharing extension | the framework built from `escritorio-app` |
| `live` | configuration of PrivChat Live, a bootable USB system based on Debian that runs the desktop app | desktop app |

The Android app has its own interface and does not use `escritorio` or `escritorio-app`. The name `escritorio` means "desktop", but its common code is also the base of the iPhone app.

### Inside the core

`nucleo/src/commonMain/kotlin/es/secureaudit/` is split into two package trees:

| Directory | Contents |
|---|---|
| `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/crypto/` | primitives, identity, prekeys, handshake, both ratchets |
| `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/` | wire formats: envelope, framing, invitations, groups, channels, calls |
| `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/storage/` | database schema, key derivation, file encryption, backups |
| `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/transport/` | Tor, nearby link, routing |
| `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/llamada/` | call encryption |
| `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/monero/` | optional wallet service |
| `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/traduccion/` | on-device translation and speech |
| `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/chat/` | chat engine, channels, cover traffic |
| `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/llamada/` | call and group call logic |
| `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/buzon/` | mailbox |
| `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/malla/` | radio mesh |
| `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/copia/` | backup and restore |

`nucleo/src/jvmMain/` serves Android, the desktop and the bot. `nucleo/src/iosMain/` serves the iPhone.

## 3. Repositories

The source is published as seven repositories. Each one keeps the paths of the original tree, so they can be laid over one another.

| Repository | Contents |
|---|---|
| privchat-core | `nucleo` and the build, with `gradle/libs.versions.toml` and `gradle/verification-metadata.xml` |
| privchat-android | `app` |
| privchat-desktop | `escritorio` and `escritorio-app` |
| privchat-ios | `iosApp` |
| privchat-bot | `demonio` |
| privchat-native | `arti-jni`, `ble-jni`, `camara-jni`, `codec2-jni`, `cripto`, `monero-jni`, `habla-jni`, `voz-jni`, `traductor-jni` |
| privchat-live | `live` |

`gradle/libs.versions.toml` lists the versions of the third-party Kotlin and Java libraries, and `gradle/verification-metadata.xml` their checksums. Each Rust crate has its own `Cargo.toml` and `Cargo.lock`.

## 4. Native libraries

| Directory | Language | Purpose | Android | Windows | Linux | macOS | iPhone |
|---|---|---|---|---|---|---|---|
| `arti-jni` | Rust | Tor through arti: onion services, streams, calls | yes | yes | yes | yes | yes |
| `cripto` | Rust | cryptographic primitives and SQLCipher database | no | no | no | no | yes |
| `codec2-jni` | Rust | low-rate voice codec for the radio | yes | yes | yes | yes | yes |
| `ble-jni` | Rust | Bluetooth LE | no | no | yes | yes | no |
| `camara-jni` | Rust | camera, H.264 and window capture | no | yes | yes | yes | no |
| `monero-jni` | C++ | Monero wallet over wallet2 | yes | yes | yes | no | no |
| `voz-jni` | C++ | speech to text over whisper.cpp | yes | yes | yes | yes | yes |
| `habla-jni` | C++ | text to speech | yes | yes | yes | yes | no |
| `traductor-jni` | C++ | translation over bergamot-translator | yes | yes | yes | yes | yes |

Where a library is missing, the platform's own interface is used (Bluetooth and camera on Android and the iPhone, for example) or the function is not available. On the iPhone, `cripto` and `codec2-jni` are linked inside the static library of `arti-jni`.

Lyrebird, the Tor Project's pluggable transport program, is shipped next to these libraries. On the iPhone it is compiled as a library with the wrapper in `arti-jni/lyrebird-ios`.

### The boundary

- **JVM platforms** use JNI. The Kotlin side is in `nucleo/src/jvmMain/`, for example `nucleo/src/jvmMain/kotlin/es/secureaudit/p2pmsg/transport/ArtiNative.jvm.kt`.
- **The iPhone** uses a C interface declared in headers such as `arti-jni/privchat_arti.h` and `cripto/privchat_cripto.h`, imported through the definitions in `nucleo/src/nativeInterop/cinterop/`.

Rules followed at the boundary, which an audit can check:

- The Tor, Bluetooth, camera and database libraries in Rust do not hand out pointers. Kotlin holds a number, and Rust looks it up in a table of live objects. A stale number is an error and does not access freed memory.
- The Tor, Bluetooth, camera and cryptography libraries in Rust catch panics and return an error, so that a panic does not cross into the caller.
- Lengths coming from outside have limits, and network reads have deadlines.
- The wallet library opens no sockets. It receives a transport function from the app, which accepts only `.onion` hosts and uses isolated Tor circuits. See `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/monero/TransporteMoneroTor.kt`.

## 5. Processes

| Platform | Processes |
|---|---|
| Android | one app process. It holds the interface and a foreground service, `app/src/main/java/es/secureaudit/privchat/service/PrivChatService.kt`, which keeps Tor and the onion service running. Lyrebird is a child process, only with bridges that need it |
| Desktop | one Java process with the interface and Tor. Lyrebird is a child process when needed |
| iPhone | the app process, with Tor and lyrebird inside. The screen-sharing extension is a separate process that passes frames through an app group container |
| Bot | one Java process without interface |
| PrivChat Live | the desktop app under an unprivileged user. Updates and shutdown are handled by separate system services |

The bot's API listens on a Unix socket readable only by its user, or by a chosen group. TCP is optional, on `127.0.0.1`, and requires a token. See `demonio/src/main/kotlin/es/secureaudit/privchat/demonio/ApiLocal.kt`.

## 6. Threads

- **Tor.** `arti-jni` runs its own asynchronous runtime with two worker threads. Incoming envelopes are passed to Kotlin.
- **Chat engine.** `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/chat/ChatEngine.kt` holds the sessions. Reading and advancing a ratchet happens under one lock, so encryption and state changes are serialised. Network sending happens outside that lock, in four lanes, so a slow contact does not stop the rest. Acknowledgements have their own thread.
- **Database.** `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/storage/SecureStorage.kt` serialises access with its own lock.
- **Nearby links.** Each link has its own thread, apart from the threads that open and accept links.
- **Calls.** A call uses one thread for the sending rhythm, one for reading, one for tasks and, with video, one more.
- **Periodic work.** Retries, cover traffic, channel polling and expiry of disappearing messages are started by each app's service layer.

`nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/comun/Concurrencia.kt` declares the locks and worker threads used by the common code.

## 7. Path of a message

```
send:     interface -> ChatEngine -> Framing (padding) -> DoubleRatchet -> Envelope
          -> SecureStorage (queue) -> RoutingTransport -> nearby link | Tor | radio

receive:  nearby link | Tor | radio -> Envelope (who sent it) -> DoubleRatchet
          -> Framing -> ChatEngine (by packet type) -> SecureStorage -> interface
          -> acknowledgement through the same path
```

All transports carry the same envelopes. A transport never sees the content or the sender's identifier.

## 8. Network connections outside messaging

| Purpose | Route |
|---|---|
| Check for a new version, only in copies not installed from a store | Tor, to privchat.wiki |
| Download of language packages for translation | Tor, to privchat.wiki |
| Online maps, off by default | Tor |
| Monero wallet, off by default | Tor, to `.onion` nodes only |
| Fetch bridges, only when the user asks | Tor, then direct HTTPS as a last resort |
| Local network discovery, while "In person" is on | multicast and TCP on the local network |

PrivChat Live adds a firewall that rejects incoming connections. Apart from DHCP, only the app's user can open new connections: TCP, to public IPv4 addresses. If the user states that the network blocks Tor, DNS queries are also allowed for that session.

## 9. Where to look

| Topic | Start here | Then |
|---|---|---|
| Primitives | `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/crypto/CryptoPrimitives.kt` | `nucleo/src/jvmMain/kotlin/es/secureaudit/p2pmsg/crypto/Primitivas.jvm.kt`, `cripto/src/lib.rs`, `cripto/src/ffi.rs` |
| Identity and prekeys | `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/crypto/Identity.kt` | `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/storage/PrekeyStore.kt` |
| Handshake and ratchet | `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/crypto/X3DH.kt` | `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/crypto/DoubleRatchet.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/crypto/RatchetPq.kt` |
| Envelope and padding | `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/Envelope.kt` | `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/Framing.kt` |
| Message handling | `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/chat/ChatEngine.kt` | `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/RetryPolicy.kt` |
| Untrusted input from invitations | `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/Invitation.kt` | `app/src/main/java/es/secureaudit/privchat/chat/EnlaceEntrante.kt` |
| Groups and channels | `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/Grupo.kt` | `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/protocol/Canal.kt` |
| Tor | `arti-jni/src/lib.rs` | `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/transport/TorTransport.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/transport/Guardianes.kt` |
| Calls | `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/llamada/CifradoLlamada.kt` | `arti-jni/src/llamada.rs` |
| Store and keys | `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/storage/DatabaseKey.kt` | `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/storage/ContentVault.kt`, `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/storage/SecureStorage.kt` |
| Key sealing, Android | `app/src/main/java/es/secureaudit/p2pmsg/storage/KeystoreVault.kt` | `app/src/main/java/es/secureaudit/privchat/chat/AlmacenAndroid.kt` |
| Key sealing, iPhone | `escritorio/src/iosMain/kotlin/es/secureaudit/privchat/escritorio/SelladoLlavero.kt` | `cripto/src/db.rs` |
| Key sealing, desktop and bot | `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/storage/SelladoPassphrase.kt` | `nucleo/src/jvmMain/kotlin/es/secureaudit/p2pmsg/storage/AlmacenJdbc.kt` |
| Nearby network | `nucleo/src/commonMain/kotlin/es/secureaudit/p2pmsg/transport/EnlaceCerca.kt` | `nucleo/src/jvmMain/kotlin/es/secureaudit/p2pmsg/transport/MedioRedLocal.kt`, `ble-jni/src/lib.rs` |
| Radio | `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/malla/TransporteMalla.kt` | `nucleo/src/commonMain/kotlin/es/secureaudit/privchat/malla/TramaMalla.kt` |
| Permissions, Android | `app/src/main/AndroidManifest.xml` | `app/src/main/java/es/secureaudit/privchat/service/BootReceiver.kt` |
| Permissions, iPhone | `iosApp/Info.plist` | `iosApp/Entitlements.plist`, `iosApp/PrivacyInfo.xcprivacy` |
| Local API of the bot | `demonio/src/main/kotlin/es/secureaudit/privchat/demonio/ApiLocal.kt` | `demonio/src/main/kotlin/es/secureaudit/privchat/demonio/Operaciones.kt` |
| PrivChat Live | `live/imagen/config/includes.chroot/etc/nftables.conf` | `live/imagen/config/includes.chroot/usr/lib/privchat-live/actualizar.py`, `live/imagen/config/includes.chroot/usr/lib/privchat-live/volumen.py` |
| Third-party code | `gradle/libs.versions.toml` | `gradle/verification-metadata.xml`, `arti-jni/Cargo.lock`, `cripto/Cargo.lock` |

Vulnerabilities should be reported as described in `SECURITY.md`, at the root of each repository.
