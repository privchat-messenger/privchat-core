package es.secureaudit.p2pmsg.storage

import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Diagnóstico del **fallo 124** (`docs/fallo-124-base-perdida-al-poner-pin.md`):
 * poner el PIN dos veces solapadas dejó la base de un usuario cifrada con una
 * clave que solo existió en la memoria del proceso.
 *
 * Aquí no hay Android: se reproduce el **orden exacto** de
 * `PrivChatServices.enablePin` → `migrate` (`PrivChatServices.kt:187-292`)
 * con las mismas piezas del núcleo —[DatabaseKey], [ContentVault] y una base
 * SQLCipher real por JDBC ([AlmacenJdbc])— sobre un directorio temporal:
 *
 *   1. `prepareWithPin(pin)` → claves nuevas con una **sal aleatoria nueva**;
 *   2. `cambiarPassphrase` de la base (PRAGMA rekey) sobre la conexión abierta;
 *   3. `ContentVault.rewrite` de identidad y prekeys con la clave de contenido
 *      que había en el campo `keys` al empezar;
 *   4. `rewriteDirectory` de los adjuntos;
 *   5. `keys.borrar()`, `commitPin(sal)`, `keys = nuevas`.
 *
 * Las aserciones afirman lo que DEBE pasar (regla §4.1 del fallo 124: **una
 * sola operación de claves a la vez, y todo o nada**). Con el motor de la
 * 2.23.1 salían ROJAS, y eso es lo que medían. En la 2.24.0 `Servicios`
 * hace lo mismo que `PrivChatServices.enablePin`: [OperacionDeClaves] y
 * [CambioDePin], con el diario y la recuperación del arranque. Las
 * aserciones no han cambiado.
 */
class CambioDePinDiagnosticoJvmTest {

    /** Sellado de mentira: aquí no hay Keystore, y no hace falta. */
    private class SelladoFalso : Sellado {
        override fun sellar(alias: String, claro: ByteArray): ByteArray =
            ByteArray(claro.size) { (claro[it].toInt() xor 0x5A).toByte() }
        override fun abrir(alias: String, sellado: ByteArray): ByteArray =
            ByteArray(sellado.size) { (sellado[it].toInt() xor 0x5A).toByte() }
        override fun existe(alias: String): Boolean = true
        override fun destruir(alias: String) = Unit
    }

    private lateinit var dir: File
    private lateinit var adjuntos: File
    private val pin = "1234"
    private val ficherosDeContenido = listOf("identity.bin", "prekeys.bin")
    private val claroIdentidad = "identidad de prueba".toByteArray()

    @Before
    fun preparar() {
        dir = Files.createTempDirectory("privchat-cambio-pin").toFile()
        adjuntos = File(dir, "attachments").also { it.mkdirs() }
    }

    @After
    fun limpiar() {
        dir.deleteRecursively()
    }

    private fun claves() = DatabaseKey(dir, SelladoFalso())
    private fun base() = File(dir, "privchat.db")

    private inline fun <R> Almacen.use2(bloque: (Almacen) -> R): R =
        try { bloque(this) } finally { cerrar() }

    /** Un almacén «sin PIN» recién estrenado, como el de cualquier instalación nueva. */
    private fun sembrar(): DatabaseKey.Keys {
        val k = claves().derive()
        AlmacenJdbc.abrir(base().absolutePath, k.databasePassphrase).use2 {
            it.ejecutar("CREATE TABLE contactos (id INTEGER PRIMARY KEY, nombre TEXT)")
            it.ejecutar("INSERT INTO contactos (id, nombre) VALUES (1, 'Olga')")
        }
        for (nombre in ficherosDeContenido) File(dir, nombre).writeBytes(ContentVault.wrap(k.contentKey, claroIdentidad))
        repeat(3) { i -> File(adjuntos, "adj$i").writeBytes(ContentVault.wrap(k.contentKey, ByteArray(4096) { i.toByte() })) }
        return k
    }

    private fun reabrir(pass: CharArray): Almacen = AlmacenJdbc.abrir(base().absolutePath, pass)

    /**
     * Lo que hace `PrivChatServices` con el PIN desde la 2.24.0: el mismo
     * campo `keys` compartido, la base abierta dentro de un [SecureStorage],
     * y [CambioDePin] bajo [OperacionDeClaves]. Los ganchos detienen (o
     * matan) un intento en el mismo punto en que el teléfono
     * tenía al otro a medias.
     */
    private inner class Servicios(@Volatile var keys: DatabaseKey.Keys) {
        val storage = SecureStorage(AlmacenJdbc.abrir(base().absolutePath, keys.databasePassphrase))

        fun cerrar() = runCatching { storage.close() }

        fun enablePin(
            pin: String,
            trasRekey: () -> Unit = {},
            trasIdentidad: () -> Unit = {},
            morirTrasRekey: Boolean = false,
        ) = OperacionDeClaves.ejecutar(OperacionDeClaves.Tipo.PONER_PIN) { progreso ->
            val cambio = CambioDePin(
                material = claves(),
                ficherosCriticos = ficherosDeContenido.map { File(dir, it) },
                directorios = listOf(adjuntos),
                bases = listOf(CambioDePin.Base(base(), storage, ::reabrir)),
                pararEscritores = { it() },
                espacioLibre = { dir.usableSpace },
            )
            val ganchos = object : CambioDePin.Ganchos {
                override fun trasBases() {
                    trasRekey()
                    if (morirTrasRekey) throw CambioDePin.Muerte("tras el rekey")
                }
                override fun trasFicheroCritico(nombre: String) {
                    if (nombre == "identity.bin") trasIdentidad()
                }
            }
            val viejas = keys
            try {
                cambio.poner(pin, viejas, progreso, ganchos) { nuevas -> keys = nuevas }
            } catch (e: CambioDePin.Muerte) {
                // El proceso muere: nada se deshace; lo mide el arranque en frío.
                return@ejecutar
            }
            viejas.borrar()
        }
    }

    /** El «arranque en frío» de `PrivChatServices.create`: recuperación del diario, identidad, base. */
    private data class Frio(val identidadAbre: Boolean, val baseAbre: Boolean, val detalle: String)

    private fun arranqueEnFrio(pin: String?): Frio {
        runCatching {
            CambioDePin.recuperar(claves(), ficherosDeContenido.map { File(dir, it) }, listOf(adjuntos), listOf(base() to ::reabrir), pin)
        }.onFailure { return Frio(false, false, "recuperar: $it") }
        val k = try {
            claves().derive(pin)
        } catch (e: Exception) {
            return Frio(false, false, "derive: $e")
        }
        val identidad = runCatching { ContentVault.unwrap(k.contentKey, File(dir, "identity.bin").readBytes()).contentEquals(claroIdentidad) }
        val base = runCatching {
            AlmacenJdbc.abrir(base().absolutePath, k.databasePassphrase).use2 { a ->
                a.consultar("SELECT nombre FROM contactos WHERE id = 1").use { f -> f.primera() && f.texto(0) == "Olga" }
            }
        }
        return Frio(
            identidad.getOrDefault(false),
            base.getOrDefault(false),
            "identidad=${identidad.exceptionOrNull()?.toString() ?: "abre"} base=${base.exceptionOrNull()?.let { raiz(it) } ?: "abre"}",
        )
    }

    private fun raiz(e: Throwable): String {
        var t: Throwable = e
        while (t.cause != null && t.cause !== t) t = t.cause!!
        return t.toString().take(140)
    }

    /**
     * 1. **Los dos intentos** (fallo 124 §6, con la secuencia del
     * teléfono): el primero recifra la base y la identidad y sigue con los
     * adjuntos; antes de que termine, el segundo vuelve a recifrar la base
     * con OTRA sal y falla al abrir la identidad con la clave vieja (el «cr4»
     * de la barra). El primero termina y confirma SU sal.
     *
     * Lo que debe pasar: ningún intento acaba en un error genérico (el
     * segundo espera o se rechaza con un motivo propio) y, al arrancar en
     * frío con el PIN, abren la identidad **y** la base.
     */
    @Test
    fun dosCambiosDePinSolapadosNoDejanLaBaseConUnaClaveQueNadieTiene() {
        val s = Servicios(sembrar())
        val segundoHaFallado = CountDownLatch(1)
        val primeroPasoLaIdentidad = CountDownLatch(1)
        var errorPrimero: Throwable? = null
        var errorSegundo: Throwable? = null

        val primero = Thread {
            errorPrimero = runCatching {
                s.enablePin(pin, trasIdentidad = {
                    primeroPasoLaIdentidad.countDown()
                    // Sigue con los adjuntos solo cuando el segundo ya pasó por aquí.
                    segundoHaFallado.await(30, TimeUnit.SECONDS)
                })
            }.exceptionOrNull()
        }
        val segundo = Thread {
            primeroPasoLaIdentidad.await(30, TimeUnit.SECONDS)
            errorSegundo = runCatching { s.enablePin(pin) }.exceptionOrNull()
            segundoHaFallado.countDown()
        }
        primero.start(); segundo.start()
        primero.join(60_000); segundo.join(60_000)
        s.cerrar()

        val frio = arranqueEnFrio(pin)
        System.err.println(
            "RESULTADO 1: primero=${errorPrimero?.let { it::class.simpleName } ?: "ok"} " +
                "segundo=${errorSegundo?.let { it::class.simpleName + " (" + it.message + ")" } ?: "ok"} " +
                "arranque en frío con el PIN: identidad abre=${frio.identidadAbre} base abre=${frio.baseAbre} [${frio.detalle}]",
        )
        assertTrue(
            "un segundo intento solapado acabó en un error genérico: ${errorSegundo?.let { it::class.simpleName }} (el «cr4» de la barra)",
            errorSegundo == null || errorSegundo is IllegalStateException,
        )
        assertTrue(
            "tras dos intentos con el mismo PIN, la identidad abre=${frio.identidadAbre} pero la base abre=${frio.baseAbre}: ${frio.detalle}",
            frio.identidadAbre && frio.baseAbre,
        )
    }

    /**
     * 2. **Un solo intento, muerto justo después del `PRAGMA rekey`** (el
     * proceso muere, o Android lo mata, antes de `commitPin`). El material
     * sigue diciendo «sin PIN» y la base ya está con una passphrase cuya sal
     * nunca se escribió.
     *
     * Lo que debe pasar (regla §4.1: todo o nada): el almacén abre como
     * antes, sin PIN.
     */
    @Test
    fun unCambioDePinCortadoTrasElRekeyDejaElAlmacenComoEstaba() {
        val s = Servicios(sembrar())
        s.enablePin(pin, morirTrasRekey = true)
        s.cerrar()

        val sinPin = arranqueEnFrio(null)
        val conPin = arranqueEnFrio(pin)
        System.err.println(
            "RESULTADO 2: material con PIN=${claves().pinEnabled()} " +
                "sin PIN: identidad=${sinPin.identidadAbre} base=${sinPin.baseAbre} [${sinPin.detalle}] " +
                "con el PIN: identidad=${conPin.identidadAbre} base=${conPin.baseAbre}",
        )
        assertTrue(
            "muerto tras el rekey, el almacén tiene que abrir como antes (sin PIN); sin PIN: ${sinPin.detalle}",
            sinPin.identidadAbre && sinPin.baseAbre,
        )
    }

    /**
     * 3. **Un intento que falla a mitad por un fichero que no abre** (la
     * «sospecha anterior» del anexo): la base ya recifrada, la identidad
     * también, y un adjunto que no abre con la clave vieja hace saltar
     * `WrongPinException` desde `rewriteDirectory`. No hay `commitPin`.
     *
     * Lo que debe pasar: todo o nada, así que el almacén abre como antes.
     */
    @Test
    fun unCambioDePinQueFallaEnUnAdjuntoDejaElAlmacenComoEstaba() {
        val s = Servicios(sembrar())
        // Un adjunto escrito con otra clave (un componente que siguió cifrando
        // con una clave vieja, o un fichero dañado).
        File(adjuntos, "adj_ajeno").writeBytes(ContentVault.wrap(ByteArray(32) { 7 }, ByteArray(100)))
        val error = runCatching { s.enablePin(pin) }.exceptionOrNull()
        s.cerrar()

        val sinPin = arranqueEnFrio(null)
        System.err.println(
            "RESULTADO 3: error=${error?.let { it::class.simpleName } ?: "ninguno"} material con PIN=${claves().pinEnabled()} " +
                "sin PIN: identidad=${sinPin.identidadAbre} base=${sinPin.baseAbre} [${sinPin.detalle}]",
        )
        assertTrue(
            "falló a mitad (${error?.let { it::class.simpleName }}) y el almacén no abre como antes: ${sinPin.detalle}",
            sinPin.identidadAbre && sinPin.baseAbre,
        )
    }
}
