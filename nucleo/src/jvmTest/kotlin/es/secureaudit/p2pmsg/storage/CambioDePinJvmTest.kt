package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.comun.PuertaDeFicheros
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * El cambio de PIN todo o nada de la 2.24.0 (fallo 124;
 * docs/diagnostico-fluidez-calculadora.md §1.5 y §7), con las piezas reales
 * del núcleo: [DatabaseKey] con su diario, [ContentVault], [SecureStorage]
 * sobre una base SQLCipher por JDBC, [CambioDePin] y [OperacionDeClaves].
 *
 * Lo que exige el anexo (§1.6 del diagnóstico): cuatro `enablePin` a la vez
 * con el mismo PIN (uno aplica, tres se rechazan con motivo propio, todo
 * abre); sin espacio, nada se toca; un corte en CADA fase, en las dos
 * direcciones, y el siguiente arranque abre como antes o termina lo que
 * faltaba, sin pedir nada; y la pausa de ficheros frena al que conmuta
 * hasta que el escritor termina.
 */
class CambioDePinJvmTest {

    private class SelladoFalso : Sellado {
        override fun sellar(alias: String, claro: ByteArray): ByteArray = ByteArray(claro.size) { (claro[it].toInt() xor 0x5A).toByte() }
        override fun abrir(alias: String, sellado: ByteArray): ByteArray = ByteArray(sellado.size) { (sellado[it].toInt() xor 0x5A).toByte() }
        override fun existe(alias: String): Boolean = true
        override fun destruir(alias: String) = Unit
    }

    private lateinit var dir: File
    private lateinit var adjuntos: File
    private val pin = "1357"
    private val criticosNombres = listOf("identity.bin", "prekeys.bin")
    private val claroIdentidad = "identidad".toByteArray()

    @Before
    fun preparar() {
        dir = Files.createTempDirectory("privchat-cambio-pin-2").toFile()
        adjuntos = File(dir, "attachments").also { it.mkdirs() }
    }

    @After
    fun limpiar() {
        dir.deleteRecursively()
    }

    private fun claves() = DatabaseKey(dir, SelladoFalso())
    private fun base() = File(dir, "privchat.db")
    private fun criticos() = criticosNombres.map { File(dir, it) }
    private fun reabrir(pass: CharArray): Almacen = AlmacenJdbc.abrir(base().absolutePath, pass)

    private inline fun <R> Almacen.usar(bloque: (Almacen) -> R): R = try { bloque(this) } finally { cerrar() }

    /** Instalación sin PIN: base, identidad, prekeys y N adjuntos (uno de ellos v2 en flujo). */
    private fun sembrar(adjuntosN: Int = 3): DatabaseKey.Keys {
        val k = claves().derive()
        AlmacenJdbc.abrir(base().absolutePath, k.databasePassphrase).usar {
            it.ejecutar("CREATE TABLE contactos (id INTEGER PRIMARY KEY, nombre TEXT)")
            it.ejecutar("INSERT INTO contactos (id, nombre) VALUES (1, 'Olga')")
        }
        for (n in criticosNombres) File(dir, n).writeBytes(ContentVault.wrap(k.contentKey, claroIdentidad))
        repeat(adjuntosN) { i -> File(adjuntos, "adj$i").writeBytes(ContentVault.wrap(k.contentKey, ByteArray(3000) { i.toByte() })) }
        ContentVault.escribir(k.contentKey, File(adjuntos, "flujo"), 5000).use { it.write(ByteArray(5000) { 9 }) }
        return k
    }

    /** Un `PrivChatServices` en miniatura. */
    private inner class Servicios(@Volatile var keys: DatabaseKey.Keys, val espacio: () -> Long = { dir.usableSpace }) {
        val storage = SecureStorage(AlmacenJdbc.abrir(base().absolutePath, keys.databasePassphrase))
        val puerta = PuertaDeFicheros()

        fun cambio() = CambioDePin(
            material = claves(),
            ficherosCriticos = criticos(),
            directorios = listOf(adjuntos),
            bases = listOf(CambioDePin.Base(base(), storage, ::reabrir)),
            pararEscritores = { b -> puerta.parados { b() } },
            espacioLibre = espacio,
        )

        fun poner(ganchos: CambioDePin.Ganchos = CambioDePin.Ganchos.NINGUNO) = OperacionDeClaves.ejecutar(OperacionDeClaves.Tipo.PONER_PIN) { p ->
            val viejas = keys
            cambio().poner(pin, viejas, p, ganchos) { keys = it }
            viejas.borrar()
        }

        fun quitar(ganchos: CambioDePin.Ganchos = CambioDePin.Ganchos.NINGUNO) = OperacionDeClaves.ejecutar(OperacionDeClaves.Tipo.QUITAR_PIN) { p ->
            val viejas = keys
            cambio().quitar(viejas, p, ganchos) { keys = it }
            viejas.borrar()
        }

        fun cerrar() = runCatching { storage.close() }
    }

    private data class Frio(val identidad: Boolean, val base: Boolean, val adjuntos: Int, val detalle: String)

    /** `PrivChatServices.create`: recuperación, derivación, identidad, base, y cuántos adjuntos abren. */
    private fun arranqueEnFrio(pin: String?): Frio {
        runCatching { CambioDePin.recuperar(claves(), criticos(), listOf(adjuntos), listOf(base() to ::reabrir), pin) }
            .onFailure { return Frio(false, false, 0, "recuperar: $it") }
        val k = try {
            claves().derive(pin)
        } catch (e: Exception) {
            return Frio(false, false, 0, "derive: ${e::class.simpleName}")
        }
        val id = criticos().all { runCatching { ContentVault.unwrap(k.contentKey, it.readBytes()).contentEquals(claroIdentidad) }.getOrDefault(false) }
        val b = runCatching {
            AlmacenJdbc.abrir(base().absolutePath, k.databasePassphrase).usar { a ->
                a.consultar("SELECT nombre FROM contactos WHERE id = 1").use { f -> f.primera() && f.texto(0) == "Olga" }
            }
        }
        val abiertos = adjuntos.listFiles()!!.filter { it.isFile && !it.name.endsWith(".tmp") }.count { ContentVault.abreCon(k.contentKey, it) }
        return Frio(id, b.getOrDefault(false), abiertos, "base=${b.exceptionOrNull()?.message?.take(60) ?: "abre"}")
    }

    private fun sinRestos(): Boolean =
        dir.walkTopDown().none { it.isFile && (it.name.endsWith(".tmp") || it.name.endsWith(".rewrap") || it.name.endsWith(".antes") || it.name == "pin_cambio.bin") }

    @Test
    fun cuatroPonerElPinALaVezAplicanUnoYRechazanTresConMotivoPropio() {
        val s = Servicios(sembrar())
        val salida = CountDownLatch(1)
        val errores = java.util.Collections.synchronizedList(mutableListOf<Throwable?>())
        val hilos = (1..4).map {
            Thread {
                salida.await(10, TimeUnit.SECONDS)
                errores.add(runCatching { s.poner() }.exceptionOrNull())
            }
        }
        hilos.forEach { it.start() }
        salida.countDown()
        hilos.forEach { it.join(120_000) }
        s.cerrar()
        val rechazados = errores.count { it is OperacionDeClaves.OperacionEnCurso }
        val ok = errores.count { it == null }
        val frio = arranqueEnFrio(pin)
        System.err.println("RESULTADO 4 a la vez: ok=$ok rechazados=$rechazados otros=${errores.filter { it != null && it !is OperacionDeClaves.OperacionEnCurso }} frío=$frio")
        assertEquals("uno aplica", 1, ok)
        assertEquals("tres se rechazan con OperacionEnCurso", 3, rechazados)
        assertTrue("con el PIN abre todo: $frio", frio.identidad && frio.base && frio.adjuntos == 4)
        assertTrue("sin restos", sinRestos())
    }

    @Test
    fun sinEspacioNoSeTocaNada() {
        val s = Servicios(sembrar(), espacio = { 1L })
        val error = runCatching { s.poner() }.exceptionOrNull()
        s.cerrar()
        assertTrue("falta espacio: $error", error is SinEspacioParaCambiarElPin)
        assertFalse(claves().pinEnabled())
        assertNull(claves().cambioEnCurso())
        val frio = arranqueEnFrio(null)
        assertTrue("todo como estaba: $frio", frio.identidad && frio.base && frio.adjuntos == 4)
        assertTrue(sinRestos())
    }

    private class Corte(val donde: String, val ganchos: CambioDePin.Ganchos, val conmutado: Boolean)

    private fun cortes(quitar: Boolean): List<Corte> = listOfNotNull(
        Corte("tras el diario", object : CambioDePin.Ganchos { override fun trasDiario() = throw CambioDePin.Muerte("diario") }, false),
        // Al poner el PIN los adjuntos van despues de conmutar: no hay «previos».
        if (quitar) Corte("tras los adjuntos previos", object : CambioDePin.Ganchos { override fun trasAdjuntosPrevios() = throw CambioDePin.Muerte("previos") }, false) else null,
        Corte("tras la identidad al lado", object : CambioDePin.Ganchos { override fun trasFicheroCritico(nombre: String) { if (nombre == "identity.bin") throw CambioDePin.Muerte("identidad") } }, false),
        Corte("tras las bases", object : CambioDePin.Ganchos { override fun trasBases() = throw CambioDePin.Muerte("bases") }, false),
        Corte("antes de conmutar", object : CambioDePin.Ganchos { override fun antesDeConmutar() = throw CambioDePin.Muerte("antes") }, false),
        Corte("tras conmutar", object : CambioDePin.Ganchos { override fun trasConmutar() = throw CambioDePin.Muerte("conmutado") }, true),
        Corte("tras los adjuntos", object : CambioDePin.Ganchos { override fun trasAdjuntos() = throw CambioDePin.Muerte("adjuntos") }, true),
    )

    @Test
    fun ponerElPinCortadoEnCadaFaseSeDeshaceOSeTerminaEnElSiguienteArranque() {
        val filas = StringBuilder()
        for (corte in cortes(quitar = false)) {
            limpiar(); preparar()
            val s = Servicios(sembrar())
            val e = runCatching { s.poner(corte.ganchos) }.exceptionOrNull()
            s.cerrar()
            assertTrue("${corte.donde}: tiene que morir, no fallar: $e", e is CambioDePin.Muerte)
            val conPin = claves().pinEnabled()
            val frio = if (conPin) arranqueEnFrio(pin) else arranqueEnFrio(null)
            filas.append("  poner, ${corte.donde}: material con PIN=$conPin → $frio\n")
            assertEquals("${corte.donde}: el material dice lo que toca", corte.conmutado, conPin)
            assertTrue("${corte.donde}: abre todo con la clave del material: $frio", frio.identidad && frio.base && frio.adjuntos == 4)
            assertTrue("${corte.donde}: sin restos", sinRestos())
        }
        System.err.println("RESULTADO cortes al poner:\n$filas")
    }

    @Test
    fun quitarElPinCortadoEnCadaFaseSeDeshaceOSeTerminaEnElSiguienteArranque() {
        val filas = StringBuilder()
        for (corte in cortes(quitar = true)) {
            limpiar(); preparar()
            val s0 = Servicios(sembrar())
            s0.poner()
            s0.cerrar()
            val k = claves().derive(pin)
            val s = Servicios(k)
            val e = runCatching { s.quitar(corte.ganchos) }.exceptionOrNull()
            s.cerrar()
            assertTrue("${corte.donde}: tiene que morir, no fallar: $e", e is CambioDePin.Muerte)
            val conPin = claves().pinEnabled()
            // Con PIN la persona lo teclea; sin PIN la app arranca sola.
            val frio = if (conPin) arranqueEnFrio(pin) else arranqueEnFrio(null)
            filas.append("  quitar, ${corte.donde}: material con PIN=$conPin → $frio\n")
            assertEquals("${corte.donde}: el material dice lo que toca", !corte.conmutado, conPin)
            assertTrue("${corte.donde}: abre todo con la clave del material: $frio", frio.identidad && frio.base && frio.adjuntos == 4)
            assertTrue("${corte.donde}: sin restos", sinRestos())
        }
        System.err.println("RESULTADO cortes al quitar:\n$filas")
    }

    /**
     * Un PIN EQUIVOCADO en el primer arranque tras un corte no puede tocar
     * nada (hallazgo del 29-10 al llevar esto al escritorio): la recuperación
     * derivaba las claves del PIN tecleado y recifraba la base hacia ellas, y
     * después el PIN bueno ya no la abría (el estado roto del fallo 124). Con
     * el PIN malo, «PIN incorrecto» y nada cambia; con el bueno, todo abre.
     */
    @Test
    fun unPinEquivocadoTrasUnCorteNoTocaNadaYElBuenoLoAbreTodo() {
        val filas = StringBuilder()
        for (quitar in listOf(false, true)) {
            for (corte in cortes(quitar)) {
                limpiar(); preparar()
                val s0 = Servicios(sembrar())
                if (quitar) { s0.poner(); s0.cerrar() }
                val s = if (quitar) Servicios(claves().derive(pin)) else s0
                runCatching { if (quitar) s.quitar(corte.ganchos) else s.poner(corte.ganchos) }
                s.cerrar()
                if (!claves().pinEnabled()) continue
                val conMalo = arranqueEnFrio("0000")
                val conBueno = arranqueEnFrio(pin)
                filas.append("  ${if (quitar) "quitar" else "poner"}, ${corte.donde}: con el malo → $conMalo; con el bueno → $conBueno\n")
                assertTrue(
                    "${if (quitar) "quitar" else "poner"}, ${corte.donde}: tras un PIN equivocado el bueno ya no lo abre todo: $conBueno",
                    conBueno.identidad && conBueno.base && conBueno.adjuntos == 4,
                )
            }
        }
        System.err.println("RESULTADO PIN equivocado tras un corte:\n$filas")
    }

    @Test
    fun ponerYQuitarCompletosDejanTodoAbriendoYSinRestos() {
        val s = Servicios(sembrar())
        s.poner()
        assertTrue(claves().pinEnabled())
        assertTrue(arranqueEnFrio(pin).let { it.identidad && it.base && it.adjuntos == 4 })
        s.quitar()
        s.cerrar()
        assertFalse(claves().pinEnabled())
        val frio = arranqueEnFrio(null)
        assertTrue("$frio", frio.identidad && frio.base && frio.adjuntos == 4)
        assertTrue(sinRestos())
    }

    @Test
    fun laPausaDeFicherosEsperaAlEscritorQueEstaDentro() {
        val puerta = PuertaDeFicheros()
        val dentro = CountDownLatch(1)
        val suelta = CountDownLatch(1)
        val orden = AtomicInteger(0)
        val escritor = Thread {
            puerta.escribiendo {
                dentro.countDown()
                suelta.await(10, TimeUnit.SECONDS)
                orden.compareAndSet(0, 1)
            }
        }
        escritor.start()
        dentro.await(10, TimeUnit.SECONDS)
        var esperoA = -1
        val conmutador = Thread {
            puerta.parados(alEsperar = { esperoA = it }) { orden.compareAndSet(1, 2) }
        }
        conmutador.start()
        Thread.sleep(300)
        assertEquals("el conmutador sigue esperando al escritor", 0, orden.get())
        suelta.countDown()
        conmutador.join(10_000)
        escritor.join(10_000)
        assertEquals("primero termina el escritor, después conmuta", 2, orden.get())
        assertEquals(1, esperoA)
        // Y con la puerta abierta otra vez, un escritor nuevo entra.
        assertTrue(puerta.escribiendo { true })
    }

    @Test
    fun unaLecturaDelPinEsperaAQueTermineLaOperacionEnMarcha() {
        val dentro = CountDownLatch(1)
        val suelta = CountDownLatch(1)
        val op = Thread {
            OperacionDeClaves.ejecutar(OperacionDeClaves.Tipo.PONER_PIN) { _ ->
                dentro.countDown()
                suelta.await(10, TimeUnit.SECONDS)
            }
        }
        op.start()
        dentro.await(10, TimeUnit.SECONDS)
        assertEquals(OperacionDeClaves.Tipo.PONER_PIN, OperacionDeClaves.enCurso())
        var leido = false
        val lector = Thread { leido = OperacionDeClaves.leer { OperacionDeClaves.enCurso() == null } }
        lector.start()
        Thread.sleep(300)
        assertFalse("el lector espera", leido)
        suelta.countDown()
        op.join(10_000)
        lector.join(10_000)
        assertTrue("el lector lee con las claves ya asentadas (sin operación en marcha)", leido)
        assertNull(OperacionDeClaves.estado.value)
    }
}
