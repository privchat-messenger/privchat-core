import org.jetbrains.kotlin.gradle.dsl.JvmTarget

/**
 * `:nucleo` — el protocolo y el motor de PrivChat, sin una sola clase de
 * Android (docs/diseno-bots.md §4).
 *
 * Existe para que la app y el demonio de bots hablen EXACTAMENTE el mismo
 * cable con EXACTAMENTE el mismo codigo: criptografia, framing, sobres,
 * ratchet, cola de reintentos, grupos y canales. Lo que aqui vive no sabe si
 * corre en un telefono o en una Raspberry; lo que depende de la plataforma
 * (sellado de claves, base SQLCipher, registro) entra por interfaces
 * —`Sellado`, `Almacen`, `Registro`— que cada lado implementa a su manera.
 *
 * La frontera la vigila el compilador: este modulo no tiene el SDK de
 * Android en el classpath, asi que un `import android.*` no compila.
 *
 * **Desde el 2026-09-18 es un modulo Kotlin Multiplatform** (fase B0 de
 * docs/diseno-apple.md, que es la fase 2 de docs/diseno-multiplataforma.md):
 * el mismo codigo, el mismo bytecode 11 y los mismos consumidores (app,
 * demonio, escritorio), pero con el codigo repartido entre `commonMain` (lo
 * que no toca la JVM: protocolo, ratchet, motor) y `jvmMain` (BouncyCastle,
 * JDBC, JNI). Android, el demonio y el escritorio consumen `jvmMain` sin
 * notar nada; iOS, el dia que llegue, consumira `commonMain` con un `iosMain`
 * propio. Nada de lo observable cambia: ni el cable, ni el esquema, ni el
 * comportamiento.
 */
plugins {
    alias(libs.plugins.kotlin.multiplatform)
}

// Bytecode 11, el mismo que la app: el modulo se consume desde AGP y desde
// el demonio, y 11 es lo que los dos tienen garantizado.
java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
}

kotlin {
    jvm {
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_11)
        }
    }

    // Un segundo objetivo, nativo, que NADIE consume todavia: existe para que
    // el compilador vigile `commonMain` (docs/diseno-apple.md, B0). Con un solo
    // objetivo, `commonMain` se compila junto a `jvmMain` y un `ByteBuffer` o
    // un `Charsets` colados en codigo comun pasan sin aviso; con este, no.
    // Sus `actual` son de relleno (`linuxMain`, todo `TODO()`): lo de verdad
    // llega con iOS (B1, Rust por FFI) en `iosMain`. linuxX64 y no mingwX64 porque se
    // cruza desde Windows y desde Linux por igual, y porque el `actual` de
    // iOS sera POSIX, no Win32. Solo se compila si se pide su tarea
    // (`compileKotlinLinuxX64`); `jvmTest` y los consumidores no lo tocan.
    linuxX64()

    // Los objetivos de iOS (docs/diseno-apple.md, B1). En Windows y Linux el
    // plugin los desactiva con un aviso y no pasa nada; solo compilan en un
    // Mac con Xcode. Sus `actual` van en `iosMain` (cinterop con la caja
    // `cripto/` de Rust y con arti); los de relleno de `linuxMain` NO se
    // heredan: el de vigilancia sigue siendo linuxX64, con relleno, y iOS
    // tiene los de verdad.
    // El cinterop de la caja `cripto/` (Rust): la cabecera esta en cripto/ y la
    // biblioteca estatica de cada arquitectura en nativo/ios-<arq>/ (la deja
    // `cargo build --release --lib --target aarch64-apple-ios[-sim]` en el Mac).
    listOf(iosArm64() to "ios-arm64", iosSimulatorArm64() to "ios-sim-arm64").forEach { (objetivo, carpeta) ->
        objetivo.compilations.getByName("main").cinterops.create("cripto") {
            definitionFile.set(project.file("src/nativeInterop/cinterop/cripto.def"))
            includeDirs(rootProject.file("cripto"))
            extraOpts("-libraryPath", rootProject.file("nativo/$carpeta").absolutePath)
        }
        // Y la hermana extern "C" de la frontera de arti (arti-jni/src/capi.rs),
        // compilada con `--no-default-features --features capi` (sin JNI y sin
        // transportes conectables) como libprivchat_arti.a en la misma carpeta.
        // Y lyrebird, el MISMO del Tor Project que usa Android, compilado como
        // biblioteca porque iOS no deja lanzar procesos
        // (arti-jni/construir-lyrebird-ios.sh, docs/diseno-puentes-apple.md).
        objetivo.compilations.getByName("main").cinterops.create("lyrebird") {
            definitionFile.set(project.file("src/nativeInterop/cinterop/lyrebird.def"))
            includeDirs(rootProject.file("arti-jni/lyrebird-ios"))
            extraOpts("-libraryPath", rootProject.file("nativo/$carpeta").absolutePath)
        }
        objetivo.compilations.getByName("main").cinterops.create("arti") {
            definitionFile.set(project.file("src/nativeInterop/cinterop/arti.def"))
            includeDirs(rootProject.file("arti-jni"))
            extraOpts("-libraryPath", rootProject.file("nativo/$carpeta").absolutePath)
        }
        // Codec2 para la nota de voz por la malla (docs/diseno-codec2-voip.md
        // §2, §7): sus simbolos van dentro de libprivchat_arti.a (arti-jni los
        // reexporta en capi.rs), asi que aqui no se enlaza otra biblioteca.
        objetivo.compilations.getByName("main").cinterops.create("codec2") {
            definitionFile.set(project.file("src/nativeInterop/cinterop/codec2.def"))
            includeDirs(rootProject.file("codec2-jni"))
            extraOpts("-libraryPath", rootProject.file("nativo/$carpeta").absolutePath)
        }
        // La traduccion en el aparato (docs/diseno-traduccion-chats.md §4.5):
        // bergamot-translator (MPL-2.0) con nuestra API C, en una .a aparte
        // (traductor-jni/construir-ios.sh), como lyrebird.
        objetivo.compilations.getByName("main").cinterops.create("traductor") {
            definitionFile.set(project.file("src/nativeInterop/cinterop/traductor.def"))
            includeDirs(rootProject.file("traductor-jni"))
            extraOpts("-libraryPath", rootProject.file("nativo/$carpeta").absolutePath)
        }
        // Transcribir notas de voz (docs/diseno-traduccion-chats.md §9):
        // whisper.cpp (MIT) con nuestra API C, en otra .a (voz-jni/construir-apple.sh).
        objetivo.compilations.getByName("main").cinterops.create("voz") {
            definitionFile.set(project.file("src/nativeInterop/cinterop/voz.def"))
            includeDirs(rootProject.file("voz-jni"))
            extraOpts("-libraryPath", rootProject.file("nativo/$carpeta").absolutePath)
        }
    }

    // Las pruebas de `commonTest` corren en la JVM (`jvmTest`) y en el simulador
    // de iPhone (`iosSimulatorArm64Test`, solo en un Mac): son las mismas
    // pruebas contra los `actual` de cada plataforma, que es lo que demuestra
    // que un iPhone abre lo que cifra un Android.
    iosSimulatorArm64 {
        testRuns.configureEach { deviceId = "iPhone 17 Pro" }
    }

    sourceSets {
        commonMain.dependencies {
            implementation(libs.kotlinx.coroutines.core)
        }
        commonTest.dependencies {
            implementation(kotlin("test"))
        }
        jvmMain.dependencies {
            implementation(libs.bouncycastle)
            // org.json lo trae la plataforma en Android (RatchetStateCodec lo usa
            // desde el primer dia); en la JVM lo pone quien nos consuma. Como
            // compileOnly no se cuela en el APK ni duplica las clases del sistema.
            compileOnly(libs.org.json)
        }
        jvmTest.dependencies {
            implementation(libs.junit)
            implementation(libs.org.json)
            // El almacen JDBC (AlmacenJdbc) solo habla java.sql: el driver con
            // SQLCipher dentro se carga por ServiceLoader en tiempo de ejecucion, asi
            // que en la app no hace falta y en los tests si.
            implementation(libs.sqlite.jdbc.cifrado)
        }
    }
}

// Criterio 5 de la fase 0 de docs/diseno-bots.md: `-Pformato=<ruta>` apunta a
// una base creada por sqlcipher-android en un dispositivo (la deja
// FormatoSqlcipherTest, en androidTest) y FormatoAppTest la abre por JDBC.
tasks.withType<Test>().configureEach {
    (project.findProperty("vector") as String?)?.let {
        systemProperty("privchat.vector", it)
    }
    // La traduccion con el motor y los paquetes de verdad (TraduccionRealJvmTest):
    // -Ppaquetes=<carpeta con m/> y, si la biblioteca no esta en nativo/, -Ptraductor=<ruta>.
    (project.findProperty("paquetes") as String?)?.let { systemProperty("privchat.paquetes", it) }
    (project.findProperty("traductor") as String?)?.let { systemProperty("privchat.traductor", it) }
    (project.findProperty("formato") as String?)?.let {
        systemProperty("privchat.formato", it)
        outputs.upToDateWhen { false }
    }
}
