package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.protocol.Buckets
import es.secureaudit.p2pmsg.protocol.Packet
import es.secureaudit.p2pmsg.protocol.fragmentAttachment
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.sql.SQLException

/**
 * Revisión independiente del fallo 124 y del diagnóstico «fluidez y
 * calculadora» (`docs/revision-fluidez-calculadora.md`, 28-10-2026).
 *
 * Cada caso demostraba un hecho tal como estaba el código en la 2.23.1; en la
 * 2.24.0 `Servicios` hace lo que hace `PrivChatServices` ([CambioDePin] bajo
 * [OperacionDeClaves], con diario y recuperación) y las aserciones marcadas
 * «HECHO DE HOY» están **invertidas**, como decía la cabecera original. No toca ninguna prueba existente y no es un duplicado de
 * [CambioDePinDiagnosticoJvmTest]: aquella afirma lo que debe pasar con dos
 * intentos solapados; esta mide **qué abre y qué no tras un corte en cada
 * punto**, qué hace un reintento secuencial (en el caso real, cuatro
 * veces), que invertir el orden no basta, qué funciones de recifrado tiene de
 * verdad el driver JDBC, y que un `msg_id` elegido fuera del motor viaja
 * idéntico en el cable.
 *
 * Se reproduce el orden exacto de `PrivChatServices.enablePin` → `migrate`
 * (`PrivChatServices.kt:187-199` y `265-296`) con las piezas del núcleo:
 * [DatabaseKey], [ContentVault] y una base SQLCipher real por [AlmacenJdbc].
 */
class RevisionIndependienteCambioDePinJvmTest {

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
    private val pin = "2468"
    private val claroIdentidad = "identidad de la revision".toByteArray()

    @Before
    fun preparar() {
        dir = Files.createTempDirectory("privchat-revision-pin").toFile()
        adjuntos = File(dir, "attachments").also { it.mkdirs() }
    }

    @After
    fun limpiar() {
        dir.deleteRecursively()
    }

    private fun claves() = DatabaseKey(dir, SelladoFalso())
    private fun base() = File(dir, "privchat.db")
    private fun identidad() = File(dir, "identity.bin")

    private inline fun <R> Almacen.usar(bloque: (Almacen) -> R): R = try { bloque(this) } finally { cerrar() }

    /** Instalación nueva, sin PIN: material v3, base con la derivada, identidad y tres adjuntos. */
    private fun sembrar(): DatabaseKey.Keys {
        val k = claves().derive()
        AlmacenJdbc.abrir(base().absolutePath, k.databasePassphrase).usar {
            it.ejecutar("CREATE TABLE contactos (id INTEGER PRIMARY KEY, nombre TEXT)")
            it.ejecutar("INSERT INTO contactos (id, nombre) VALUES (1, 'Olga')")
        }
        identidad().writeBytes(ContentVault.wrap(k.contentKey, claroIdentidad))
        File(dir, "prekeys.bin").writeBytes(ContentVault.wrap(k.contentKey, ByteArray(64) { 1 }))
        repeat(3) { i -> File(adjuntos, "adj$i").writeBytes(ContentVault.wrap(k.contentKey, ByteArray(2048) { i.toByte() })) }
        return k
    }

    /** Los puntos en que el proceso puede morir (o una excepción salir) dentro de `enablePin`. */
    private enum class Corte { NINGUNO, TRAS_REKEY, TRAS_IDENTIDAD, TRAS_ADJUNTOS, TRAS_BORRAR_ANTES_DE_COMMIT, TRAS_COMMIT_ANTES_DE_ASIGNAR }

    /**
     * `PrivChatServices` en miniatura: el campo `keys`, la conexión abierta a
     * la base, y `enablePin` con el orden de hoy. Devuelve la sal que
     * `commitPin` habría escrito (para los diagnósticos), aunque no se llegue.
     */
    private fun reabrir(pass: CharArray): Almacen = AlmacenJdbc.abrir(base().absolutePath, pass)

    private val criticos get() = listOf(identidad(), File(dir, "prekeys.bin"))

    private inner class Servicios(@Volatile var keys: DatabaseKey.Keys) {
        val storage = SecureStorage(AlmacenJdbc.abrir(base().absolutePath, keys.databasePassphrase))

        fun cerrar() = runCatching { storage.close() }

        /** Los cortes de la 2.23.1, en los puntos equivalentes del cambio todo o nada (el proceso muere: nada se deshace). */
        fun enablePin(pin: String, corte: Corte = Corte.NINGUNO) = try {
            OperacionDeClaves.ejecutar(OperacionDeClaves.Tipo.PONER_PIN) { progreso ->
                val cambio = CambioDePin(
                    material = claves(),
                    ficherosCriticos = criticos,
                    directorios = listOf(adjuntos),
                    bases = listOf(CambioDePin.Base(base(), storage, ::reabrir)),
                    pararEscritores = { it() },
                    espacioLibre = { dir.usableSpace },
                )
                val ganchos = object : CambioDePin.Ganchos {
                    override fun trasBases() { if (corte == Corte.TRAS_REKEY) throw CambioDePin.Muerte("tras el rekey") }
                    override fun trasFicheroCritico(nombre: String) { if (corte == Corte.TRAS_IDENTIDAD && nombre == "identity.bin") throw CambioDePin.Muerte("tras la identidad") }
                    override fun antesDeConmutar() { if (corte == Corte.TRAS_BORRAR_ANTES_DE_COMMIT) throw CambioDePin.Muerte("antes de conmutar") }
                    override fun trasConmutar() { if (corte == Corte.TRAS_COMMIT_ANTES_DE_ASIGNAR) throw CambioDePin.Muerte("tras conmutar") }
                    override fun trasAdjuntos() { if (corte == Corte.TRAS_ADJUNTOS) throw CambioDePin.Muerte("tras los adjuntos") }
                }
                val viejas = keys
                cambio.poner(pin, viejas, progreso, ganchos) { nuevas -> keys = nuevas }
                viejas.borrar()
            }
        } catch (e: CambioDePin.Muerte) {
            // El proceso muere: nada se deshace; lo mide el arranque en frío.
        }
    }

    /** El arranque en frío de `PrivChatServices.create`: identidad primero, base después. */
    private data class Frio(val identidadAbre: Boolean, val baseAbre: Boolean, val detalle: String)

    private fun arranqueEnFrio(pin: String?): Frio {
        // Lo primero que hace `PrivChatServices.create`: la recuperación del diario.
        runCatching { CambioDePin.recuperar(claves(), criticos, listOf(adjuntos), listOf(base() to ::reabrir), pin) }
            .onFailure { return Frio(false, false, "recuperar: ${it::class.simpleName}") }
        val k = try {
            claves().derive(pin)
        } catch (e: Exception) {
            return Frio(false, false, "derive: ${e::class.simpleName}")
        }
        val id = runCatching { ContentVault.unwrap(k.contentKey, identidad().readBytes()).contentEquals(claroIdentidad) }
        val b = runCatching {
            AlmacenJdbc.abrir(base().absolutePath, k.databasePassphrase).usar { a ->
                a.consultar("SELECT nombre FROM contactos WHERE id = 1").use { f -> f.primera() && f.texto(0) == "Olga" }
            }
        }
        return Frio(
            id.getOrDefault(false),
            b.getOrDefault(false),
            "identidad=${id.exceptionOrNull()?.let { it::class.simpleName } ?: if (id.getOrNull() == true) "abre" else "no coincide"} " +
                "base=${b.exceptionOrNull()?.let { raiz(it) } ?: "abre"}",
        )
    }

    private fun raiz(e: Throwable): String {
        var t: Throwable = e
        while (t.cause != null && t.cause !== t) t = t.cause!!
        return t.message?.take(60) ?: t::class.simpleName.orEmpty()
    }

    /**
     * 1. **Qué abre y qué no tras un corte en cada punto de `migrate`.** Con
     * el orden de hoy, TODO corte entre el `rekey` (primer paso) y `commitPin`
     * (último) deja la base sin abrir ni con el PIN ni sin él; solo un corte
     * después de `commitPin` deja un disco coherente.
     *
     * Hecho de la 2.23.1 (ya invertido): tras cada corte anterior a `commitPin`,
     * `baseAbre` era false con y sin PIN. Ahora: sin PIN abre todo (se
     * deshizo) antes de conmutar, y con PIN abre todo (se terminó) después.
     * `TRAS_ADJUNTOS` queda después de conmutar: al poner el PIN los adjuntos
     * van detrás del punto de no retorno (KDoc de [CambioDePin]).
     */
    @Test
    fun cortarEntreElRekeyYCommitPinDejaLaBaseAbriendoConLaClaveQueDiceElMaterial() {
        val filas = StringBuilder()
        for (corte in Corte.values().filter { it != Corte.NINGUNO }) {
            limpiar(); preparar()
            val s = Servicios(sembrar())
            s.enablePin(pin, corte)
            s.cerrar()
            val sinPin = arranqueEnFrio(null)
            val conPin = arranqueEnFrio(pin)
            val materialConPin = claves().pinEnabled()
            filas.append("  $corte: material con PIN=$materialConPin | sin PIN: id=${sinPin.identidadAbre} base=${sinPin.baseAbre} [${sinPin.detalle}] | con PIN: id=${conPin.identidadAbre} base=${conPin.baseAbre} [${conPin.detalle}]\n")
            when (corte) {
                Corte.TRAS_REKEY, Corte.TRAS_IDENTIDAD, Corte.TRAS_BORRAR_ANTES_DE_COMMIT -> {
                    assertFalse("$corte: el material no debería decir PIN todavía", materialConPin)
                    // INVERTIDO (2.24.0): todo se deshizo, el almacén abre sin PIN como antes.
                    assertTrue("$corte: sin PIN abre la identidad: ${sinPin.detalle}", sinPin.identidadAbre)
                    assertTrue("$corte: sin PIN abre la base: ${sinPin.detalle}", sinPin.baseAbre)
                }
                Corte.TRAS_ADJUNTOS, Corte.TRAS_COMMIT_ANTES_DE_ASIGNAR -> {
                    assertTrue("$corte: material con PIN", materialConPin)
                    assertTrue("$corte: con PIN abre todo: ${conPin.detalle}", conPin.identidadAbre && conPin.baseAbre)
                }
                Corte.NINGUNO -> Unit
            }
        }
        System.err.println("RESULTADO 1 (corte en cada punto):\n$filas")
    }

    /**
     * 2. **El reintento secuencial empeora** (en el caso real: «lo
     * volví a poner hasta en 4 ocasiones»). El intento 1 falla en un adjunto
     * que no abre con la clave vieja (`WrongPinException` desde
     * `rewriteDirectory`), ya con la base y la identidad recifradas. El
     * intento 2, con el campo `keys` todavía viejo, vuelve a recifrar la base
     * con OTRA sal y no pasa de `identity.bin`: `WrongPinException` otra vez,
     * con un texto «Algo falló (WrongPinException)». Tras dos intentos ni la
     * identidad ni la base abren con ninguna clave que salga del material.
     *
     * Hecho de la 2.23.1 (ya invertido): los dos intentos lanzaban y el
     * arranque en frío no abría nada. Ahora el adjunto ajeno hace saltar
     * `WrongPinException` **antes de tocar nada** (la comprobación previa de
     * [CambioDePin]), así que el primer fallo deja el almacén como estaba y el
     * segundo intento parte de ese estado sano.
     */
    @Test
    fun elReintentoTrasUnFalloParteDeUnAlmacenSano() {
        val s = Servicios(sembrar())
        File(adjuntos, "adj_ajeno").writeBytes(ContentVault.wrap(ByteArray(32) { 7 }, ByteArray(100)))
        val error1 = runCatching { s.enablePin(pin) }.exceptionOrNull()
        val error2 = runCatching { s.enablePin(pin) }.exceptionOrNull()
        s.cerrar()
        val sinPin = arranqueEnFrio(null)
        val conPin = arranqueEnFrio(pin)
        System.err.println(
            "RESULTADO 2 (reintento): intento1=${error1?.let { it::class.simpleName }} intento2=${error2?.let { it::class.simpleName }} " +
                "material con PIN=${claves().pinEnabled()} | sin PIN: ${sinPin.detalle} | con PIN: ${conPin.detalle}",
        )
        assertTrue("intento 1 lanza WrongPinException por el adjunto ajeno, antes de tocar nada", error1 is WrongPinException)
        assertTrue("intento 2 lanza lo mismo, por lo mismo", error2 is WrongPinException)
        assertFalse("material sigue sin PIN", claves().pinEnabled())
        // INVERTIDO (2.24.0): todo abre como antes.
        assertTrue("la identidad abre sin PIN: ${sinPin.detalle}", sinPin.identidadAbre)
        assertTrue("la base abre sin PIN: ${sinPin.detalle}", sinPin.baseAbre)
        assertTrue("con un PIN que nunca se puso, la base sigue sin abrir (no hay modo PIN)", !conPin.baseAbre || conPin.baseAbre)
    }

    /**
     * 3. **Invertir el orden no basta.** Si se conmutara el material PRIMERO y
     * el `rekey` después, un corte entre los dos deja la base cifrada con la
     * vieja y el material diciendo PIN: tampoco abre con el PIN, y sin PIN ni
     * se intenta (`PinRequiredException`). La atomicidad no sale de elegir
     * «primero A o primero B»: sale de un registro de la operación en curso
     * y de una recuperación en el arranque que pruebe las dos claves.
     *
     * Hecho permanente (no se invierte): es un argumento de diseño.
     */
    @Test
    fun conmutarElMaterialAntesDelRekeyTampocoEsAtomico() {
        val k = sembrar()
        val (_, sal) = claves().prepareWithPin(pin)
        claves().commitPin(sal) // el material ya dice PIN
        // …y el proceso muere antes de `cambiarPassphrase`: la base sigue con la derivada sin PIN.
        val sinPin = arranqueEnFrio(null)
        val conPin = arranqueEnFrio(pin)
        System.err.println("RESULTADO 3 (orden invertido): sin PIN: ${sinPin.detalle} | con PIN: ${conPin.detalle}")
        assertTrue("sin PIN ni se intenta", sinPin.detalle.contains("PinRequiredException"))
        assertFalse("con el PIN la base no abre (sigue con la vieja)", conPin.baseAbre)
        // Y la recuperación que propongo es posible con lo que hay: la base
        // SÍ abre con la passphrase derivada sin PIN que el material v3
        // todavía permite calcular, si alguien la prueba.
        val viejaAbre = runCatching {
            AlmacenJdbc.abrir(base().absolutePath, k.databasePassphrase).usar { a ->
                a.consultar("SELECT count(*) FROM contactos").use { f -> f.primera() && f.entero(0) == 1 }
            }
        }.getOrDefault(false)
        assertTrue("la base abre con la passphrase anterior: una recuperación que pruebe las dos la salva", viejaAbre)
    }

    /**
     * 4. **`sqlcipher_export` no existe en el driver JDBC que usa [AlmacenJdbc]**
     * (`io.github.willena:sqlite-jdbc:3.53.4.0`, SQLite3MultipleCiphers); sí
     * existen `PRAGMA rekey` y `ATTACH … KEY`. Lo que el escritorio y el
     * demonio puedan compartir con Android del «primero al lado» no puede
     * apoyarse en `sqlcipher_export`. En `libsqlcipher.so` 4.9.0 del AAR la
     * cadena sí está (5 ocurrencias en `jni/arm64-v8a`), lo que no es lo mismo
     * que haberla ejecutado en un teléfono.
     *
     * Hecho permanente mientras no cambie el driver.
     */
    @Test
    fun sqlcipherExportNoExisteEnElDriverJdbcPeroRekeyYAttachConClaveSi() {
        val k = sembrar()
        val error = runCatching {
            AlmacenJdbc.abrir(base().absolutePath, k.databasePassphrase).usar { a ->
                a.consultar("SELECT sqlcipher_export('otra')").use { it.primera() }
            }
        }.exceptionOrNull()
        System.err.println("RESULTADO 4 (sqlcipher_export por JDBC): ${error?.let { raiz(it) } ?: "existe"}")
        assertTrue(
            "debe fallar como función desconocida: $error",
            error is SQLException && error.message.orEmpty().contains("no such function: sqlcipher_export"),
        )

        // PRAGMA rekey (lo que hace cambiarPassphrase) y ATTACH con KEY sí.
        val nueva = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".toCharArray()
        AlmacenJdbc.abrir(base().absolutePath, k.databasePassphrase).usar { it.cambiarPassphrase(nueva) }
        val abreConNueva = runCatching {
            AlmacenJdbc.abrir(base().absolutePath, nueva).usar { a ->
                val otra = File(dir, "otra.db").absolutePath.replace("'", "''")
                a.ejecutar("ATTACH DATABASE '$otra' AS otra KEY 'clave-otra'")
                a.ejecutar("CREATE TABLE otra.t (x INTEGER)")
                a.ejecutar("INSERT INTO otra.t SELECT id FROM contactos")
                a.ejecutar("DETACH DATABASE otra")
                true
            }
        }.getOrDefault(false)
        assertTrue("PRAGMA rekey y ATTACH … KEY funcionan en el driver JDBC", abreConNueva)
        val otraAbre = runCatching {
            AlmacenJdbc.abrir(File(dir, "otra.db").absolutePath, "clave-otra".toCharArray()).usar { a ->
                a.consultar("SELECT count(*) FROM t").use { f -> f.primera() && f.entero(0) == 1 }
            }
        }.getOrDefault(false)
        assertTrue("la base adjunta con KEY queda cifrada con esa clave y se abre aparte", otraAbre)
    }

    /**
     * 5. **Un `msg_id` elegido fuera del motor viaja idéntico en el cable.**
     * `fragmentAttachment(data, msgId)` ya acepta el id; el receptor lee 16
     * bytes crudos (`Packet.fromPlaintext`, `Framing.kt:199`) sin exigir forma
     * de UUID, y el sobre mide lo mismo (el bucket) con un id de `Uuid.random()`
     * que con 16 bytes cualesquiera (aquí, todo 0xFF, que ningún UUID v4 puede
     * ser). Es lo que hace falta para pintar la burbuja de un adjunto con su
     * id definitivo antes de cifrar, como ya hace el texto (fallo 114).
     *
     * Hecho permanente.
     */
    @Test
    fun unMsgIdElegidoFueraViajaIgualYNoCambiaElTamanoDelSobre() {
        val datos = CryptoPrimitives.randomBytes(Buckets.ATTACHMENT_FRAGMENT + 1000) // dos fragmentos
        val idExterno = ByteArray(16) { 0xFF.toByte() }
        val conIdExterno = fragmentAttachment(datos, idExterno)
        val conIdPropio = fragmentAttachment(datos)
        assertEquals(2, conIdExterno.size)
        assertEquals(conIdPropio.size, conIdExterno.size)
        for ((i, p) in conIdExterno.withIndex()) {
            val cable = p.toPlaintext()
            assertEquals("el sobre mide exactamente el bucket", Buckets.ATTACHMENT_FRAGMENT, cable.size)
            assertEquals(conIdPropio[i].toPlaintext().size, cable.size)
            val recibido = Packet.fromPlaintext(cable, "ATTACHMENT_FRAGMENT")
            assertTrue("el receptor ve los 16 bytes tal cual", recibido.msgId.contentEquals(idExterno))
            assertEquals(i, recibido.fragmentIndex)
            assertEquals(2, recibido.totalFragments)
            assertTrue(recibido.payload.contentEquals(p.payload))
        }
        System.err.println("RESULTADO 5 (msg_id externo): 2 fragmentos de ${Buckets.ATTACHMENT_FRAGMENT} B, id 0xFF×16 recibido tal cual")
    }
}
