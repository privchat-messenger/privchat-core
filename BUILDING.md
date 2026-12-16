# Building PrivChat Messenger

## 1. Get the sources

The source is split into seven repositories that share one directory tree. Start from this one and let the script bring the rest, at the same version:

```
git clone https://codeberg.org/privchat-messenger/privchat-core PrivChat
cd PrivChat
./get-sources.sh android        # or: desktop, ios, bot, all
```

On Windows, run the script from Git Bash. The same repositories are on GitHub and GitLab under the same account name. Only the modules that are present are built, so the desktop app and the bot need no Android SDK.

PrivChat Live is built from its own repository, `privchat-live`.

## 2. Tools

| For | You need |
|---|---|
| everything | JDK 21 and git. Gradle comes with `./gradlew` |
| the Android app | Android SDK with platform 37, and `ANDROID_HOME` set or `sdk.dir` in `local.properties` |
| the Rust libraries | Rust; on Linux also `pkg-config` and the headers of ALSA, D-Bus, V4L, X11 and PipeWire that the crates ask for |
| the Rust libraries for Android | [cargo-ndk](https://github.com/bbqsrc/cargo-ndk) and NDK 27.2.12479018, with `ANDROID_NDK_HOME` set |
| lyrebird | Go 1.24 or later |
| the C++ libraries | CMake, a C++17 compiler, Python 3; for Monero also autoconf, automake, libtool, bison, gperf |
| the Windows C++ libraries | MinGW-w64 on Linux |
| macOS and iPhone | a Mac with Xcode |

Gradle checks every library it downloads against `gradle/verification-metadata.xml`.

## 3. Native libraries

The apps load them at run time, so the Kotlin code compiles without them. To run an app you need at least the Tor library; without one of the others, its function is shown as not available.

| Library | Source | Used by |
|---|---|---|
| `privchat_arti` | `arti-jni/` | all; this is Tor |
| `lyrebird` | Tor Project, commit `fc105a0` | all, for bridges |
| `privchat_codec2` | `codec2-jni/` | voice notes over the radio mesh |
| `privchat_ble` | `ble-jni/` | Bluetooth on Linux and macOS, and the bot |
| `privchat_camara` | `camara-jni/` | camera and video on the desktop |
| `privchat_monero` | `monero-jni/` | the wallet |
| `privchat_voz` | `voz-jni/` | speech recognition |
| `privchat_habla` | `habla-jni/` | speech synthesis |
| `privchat_traductor` | `traductor-jni/` | translation |
| `cripto` | `cripto/` | cryptography and database on the iPhone |

They go in these directories:

- Android: `app/src/main/jniLibs/<abi>/`
- desktop and bot: `nativo/linux-x86_64/`, `nativo/windows-x86_64/`, `nativo/macos-aarch64/`
- iPhone: `nativo/ios-arm64/`, `nativo/ios-sim-arm64/`

If you only want to work on the Kotlin code, you can also take them from a published package: an APK is a ZIP file with the libraries in `lib/<abi>/`. The checksums of the packages are in `SHA256SUMS`, signed, at <https://privchat.wiki>.

### Rust

```
bash arti-jni/build-linux.sh            # also ble-jni, camara-jni and codec2-jni
./gradlew :app:buildArti                # Android, the three ABIs
./gradlew :app:buildCodec2              # Android
```

On Windows and macOS run `cargo build --release --locked` in the directory of the library and copy the result from `target/release/` to `nativo/`. For the iPhone, on the Mac: `sh arti-jni/construir-ios.sh` and `sh cripto/construir-ios.sh`.

### lyrebird

```
./gradlew :app:buildLyrebird                  # Android
./gradlew :escritorio-app:buildLyrebirdPc     # Windows, Linux and macOS
sh arti-jni/construir-lyrebird-ios.sh         # iPhone
```

### C++

`get-third-party.sh` fetches whisper.cpp, bergamot-translator, sherpa-onnx and Monero at the pinned commits. The build scripts find them through `RAIZ`:

```
bash get-third-party.sh                 # or only some: whisper bergamot sherpa monero
export RAIZ="$PWD/third-party"
bash voz-jni/construir-linux.sh
bash traductor-jni/construir-linux.sh
bash habla-jni/construir-linux.sh
```

For Android there is one script that builds all of them, the Rust ones and lyrebird included, on Linux. It checks the versions of Rust, Go and the NDK that it needs, and the result does not depend on the folder:

```
bash get-third-party.sh
NDK=/path/to/android-ndk-r27c bash build-android-libs.sh
```

Next to each `construir-linux.sh` there is a `construir-android.sh`, a `construir-windows.sh` (run on Linux, with MinGW-w64) and a `construir-apple.sh` (run on the Mac). The Android scripts take the ABI as their argument and the NDK from `NDK`. The comments at the top of each script say what it needs and where it leaves the library.

Monero has one step more, which builds its wallet library and its dependencies and takes a while:

```
bash pruebas/monero/oficial/construir.sh x86_64-linux-gnu      # or x86_64-w64-mingw32, aarch64-linux-android
bash monero-jni/construir-linux.sh
```

## 4. Android

```
./gradlew :app:assembleDebug
```

The APK is left in `app/build/outputs/apk/debug/`. For a release build, copy `keystore.properties.example` to `keystore.properties`, point it at your own key and run `./gradlew :app:assembleRelease`.

## 5. Desktop

```
./gradlew :escritorio-app:run
./gradlew :escritorio-app:createDistributable      # the app with its own Java runtime
./gradlew :escritorio-app:packageDeb               # on Linux
./gradlew :escritorio-app:packageMsi               # on Windows
```

Packages are built on the system they are for. They need a JDK with `jpackage`; `JDK_JPACKAGE` selects it. The AppImage, snap and macOS packages are built by the scripts in `escritorio-app/appimage`, `escritorio-app/snap` and `escritorio-app/macos`.

## 6. Bot

```
./gradlew :demonio:installDist        # demonio/build/install/
```

`demonio/README.md` and `docs/guia-bots.md` explain how to configure and use it.

## 7. iPhone

On a Mac with Xcode, with the libraries of section 3 in `nativo/`:

```
cd iosApp
sh construir-sim.sh                   # builds it and opens it in the simulator
python3 generar-xcodeproj.py          # writes the Xcode project
```

To run it on a device, put your own team in `EQUIPO` in `generar-xcodeproj.py`, and your own bundle identifier.

## 8. Tests

```
./gradlew :nucleo:jvmTest
./gradlew :app:testDebugUnitTest
./gradlew :escritorio:jvmTest :escritorio-app:jvmTest -Duser.language=es
./gradlew :demonio:test
```

The screen tests of the desktop app check the Spanish texts, and draw Chinese ones: on Linux they need a font that has them, such as `fonts-noto-cjk`. Some tests of `:nucleo` read files of `app/`, so lay the Android sources too. Tests that need a native library, a display, the Tor network or a Monero node are skipped unless what they need is there. The Rust libraries have their own, with `cargo test`.
