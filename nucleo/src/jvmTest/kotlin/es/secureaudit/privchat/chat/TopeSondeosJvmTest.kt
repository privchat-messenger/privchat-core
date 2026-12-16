package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.protocol.Canal
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.TransporteCanales
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.atomic.AtomicLong

/**
 * O291, opción 2 (29-11-2026): el tope de lo que este aparato sube contestando sondeos de sus canales
 * ([TopeSondeos]). Primero la cuenta del cubo, con un reloj a mano; después, por [Canales.servir] de verdad (SQLite,
 * firmas y cifrado reales; solo el transporte es un bus en memoria).
 */
class TopeSondeosJvmTest {

    private val t = AtomicLong(1_000_000)
    private fun tope() = TopeSondeos({ t.get() })

    /** Cuántas respuestas de [bytes] del canal [canal] salen seguidas, sin que pase el tiempo. */
    private fun seguidas(tope: TopeSondeos, canal: String, bytes: Int, limite: Int = 100_000): Int {
        var n = 0
        while (n < limite && tope.cabria(canal) && tope.pagar(canal, bytes, epocaActual = true)) n++
        return n
    }

    // ---------------- La cuenta ----------------

    @Test
    fun empiezaLlenoYCabenDosTandasDe64Lectores() {
        for (r in listOf(2 * KB, 16 * KB)) {
            val tope = tope()
            assertEquals("con respuestas de $r B", 128, seguidas(tope, "a", r))
            assertFalse("la 129 no cabe", tope.cabria("a"))
        }
        // Con respuestas grandes manda el tope de 2 MB, y nunca menos de dos respuestas.
        assertEquals(8, seguidas(tope(), "a", 256 * KB))
        assertEquals(2, seguidas(tope(), "a", 1024 * KB))
    }

    @Test
    fun seLlenaAVezYMediaLoQueCuestan64LectoresCada30Segundos() {
        val tope = tope()
        seguidas(tope, "a", 16 * KB)
        // Treinta segundos después han vuelto 1,5 × 64 respuestas: 96.
        t.addAndGet(30_000)
        assertEquals(96, seguidas(tope, "a", 16 * KB))
        assertEquals("16 KB: 51,2 KB/s", 1.5 * 64 * 16 * KB / 30.0, tope.medida().ritmoBps, 0.5)
        // 64 lectores con el segundo plano puesto (uno cada 30 s cada uno) caben siempre: diez minutos sin un fallo.
        val holgado = tope()
        var fallos = 0
        repeat(20) {
            repeat(64) { if (!(holgado.cabria("a") && holgado.pagar("a", 16 * KB, true))) fallos++ }
            t.addAndGet(30_000)
        }
        assertEquals("64 lectores de fondo no tocan el tope", 0, fallos)
    }

    @Test
    fun elTechoSonDe256KBPorSegundo_yAlAbusoNoLeSalenMasDe920MBALaHora() {
        val tope = tope()
        // Quien abusa pide la respuesta de 1 MB sin parar durante una hora (una petición cada 100 ms).
        var servido = 0L
        repeat(36_000) {
            if (tope.cabria("a") && tope.pagar("a", 1024 * KB, true)) servido += 1024L * KB
            t.addAndGet(100)
        }
        val techo = 256L * KB * 3600 + 2L * 1024 * KB
        assertTrue("no más de 256 KB/s y lo que cabía al empezar: $servido", servido <= techo)
        assertTrue("y casi todo eso sí sale (es lo que NO arregla el tope): $servido", servido >= 256L * KB * 3600 * 95 / 100)
        assertEquals(256.0 * KB, tope.medida().ritmoBps, 0.5)
        // Con el techo, de los lectores con el segundo plano puesto de un canal de 1 MB caben 7, no 64 (cada uno sondea
        // cada 30 s, repartidos: de golpe solo caben dos respuestas).
        fun fallosCon(lectores: Int): Int {
            val canalGrande = tope()
            var fallos = 0
            repeat(20 * lectores) {
                if (!(canalGrande.cabria("a") && canalGrande.pagar("a", 1024 * KB, true))) fallos++
                t.addAndGet(30_000L / lectores)
            }
            return fallos
        }
        val fallos7 = fallosCon(7)
        val fallos9 = fallosCon(9)
        assertEquals("siete lectores de fondo de un canal de 1 MB caben", 0, fallos7)
        assertTrue("nueve ya no: a alguno no se le contesta a ratos ($fallos9)", fallos9 > 0)
    }

    @Test
    fun conVariosCanalesLaMedidaEsLaSumaDeLoQuePesaCadaUno() {
        val tope = tope()
        assertTrue(tope.pagar("pequeño", 2 * KB, true))
        assertEquals(1.5 * 64 * 2 * KB / 30.0, tope.medida().ritmoBps, 0.5)
        assertTrue(tope.pagar("mediano", 16 * KB, true))
        assertEquals("2 KB + 16 KB", 1.5 * 64 * 18 * KB / 30.0, tope.medida().ritmoBps, 0.5)
        assertEquals("caben dos tandas de los dos, con tope de 2 MB", 2.0 * 1024 * KB, tope.medida().cabe, 0.5)
        // La respuesta de una época ANTERIOR (quien se pone al día) se paga, pero no cambia la medida del canal.
        assertTrue(tope.pagar("pequeño", 256 * KB, epocaActual = false))
        assertEquals(1.5 * 64 * 18 * KB / 30.0, tope.medida().ritmoBps, 0.5)
        // Un canal borrado deja de sumar.
        tope.olvidar("mediano")
        assertEquals(1.5 * 64 * 2 * KB / 30.0, tope.medida().ritmoBps, 0.5)
    }

    @Test
    fun unCanalMachacadoDejaAlOtroSinServirMientrasDura_yAlPararVuelveEnseguida() {
        val tope = tope()
        assertTrue(tope.pagar("b", 16 * KB, true))
        // Alguien con la invitación de «a» lo sondea cada 10 ms, sin parar: el cubo, que es uno, se queda vacío.
        seguidas(tope, "a", 2 * KB)
        var servidasAB = 0
        repeat(3_000) {
            if (tope.cabria("a")) tope.pagar("a", 2 * KB, true)
            // Un lector de verdad de «b» lo intenta cada segundo.
            if (it % 100 == 0 && tope.cabria("b") && tope.pagar("b", 16 * KB, true)) servidasAB++
            t.addAndGet(10)
        }
        assertEquals("LO QUE NO ARREGLA: mientras dura el abuso, al lector de «b» no se le contesta", 0, servidasAB)
        // El abuso para. «b» vuelve a servirse cuando el cubo repone lo que pesa su respuesta: 16 KB a 57,6 KB/s, 0,28 s.
        val ritmo = tope.medida().ritmoBps
        assertEquals(1.5 * 64 * 18 * KB / 30.0, ritmo, 0.5)
        val vuelveMs = (16.0 * KB / ritmo * 1000).toLong() + 1
        assertTrue("0,28 s: $vuelveMs ms", vuelveMs in 250..320)
        t.addAndGet(vuelveMs / 3)
        assertFalse("a un tercio de ese tiempo, todavía no", tope.cabria("b"))
        t.addAndGet(vuelveMs)
        assertTrue("pasado, sí", tope.cabria("b") && tope.pagar("b", 16 * KB, true))
    }

    @Test
    fun loQueNoCabeSoloDejaUnaCuentaYUnaLineaCadaDiezSegundos() {
        val tope = tope()
        assertNull("sin nada que decir, nada", tope.queDecir())
        seguidas(tope, "a", 16 * KB)
        repeat(5) { assertFalse(tope.cabria("a")) }
        // seguidas() ya contó la primera que no cupo.
        assertEquals(6L, tope.medida().sinContestar)
        val linea = tope.queDecir()
        assertEquals("Tope de los sondeos servidos: 6 sin contestar desde que se abrió la app", linea)
        assertNull("antes de diez segundos no se repite", tope.queDecir())
        t.addAndGet(10_000)
        assertNotNull(tope.queDecir())
    }

    // ---------------- Por Canales.servir ----------------

    private class Bus : TransporteCanales {
        var servidor: ((String, ByteArray) -> ByteArray?)? = null
        override fun addChannelService(seed: ByteArray): String = "canal" + seed.take(8).joinToString("") { "%02x".format(it) } + ".onion"
        override fun removeChannelService(onion: String): Boolean = true
        override fun channelFetch(onion: String, request: ByteArray): ByteArray? = servidor?.invoke(onion, request)
    }

    private lateinit var raiz: File
    private val bus = Bus()
    private val almacenes = mutableListOf<SecureStorage>()

    private fun gestor(etiqueta: String): Canales {
        val storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()))
        almacenes.add(storage)
        return Canales(File(raiz, "canales_$etiqueta"), storage, bus, ByteArray(32) { 1 })
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-tope-sondeos").toFile()
    }

    @After
    fun limpiar() {
        for (a in almacenes) runCatching { a.close() }
        raiz.deleteRecursively()
    }

    @Test
    fun elSondeoQueNoCabeNoSeContestaNiSeCuentaComoServido_yCuandoElCuboSeReponeVuelveAContestar() {
        val publicador = gestor("pub")
        val lector = gestor("lec")
        bus.servidor = publicador::servir
        // Un cubo pequeño para no tener que pedir cientos de veces: como si los lectores previstos fueran 2.
        publicador.topeSondeos = TopeSondeos({ t.get() }, lectores = 2)
        val canalId = publicador.crearCanal("Avisos", "Canal de pruebas")
        publicador.publicar(canalId, "hola")
        assertEquals(canalId, lector.suscribirse(Canal.encodeInvitacion(publicador.invitacionDe(canalId)!!)))
        fun servidos() = publicador.state.value.propios.first { it.canalId == canalId }.sondeos

        assertEquals("el primero trae las dos publicaciones", 2, lector.sondear(canalId))
        // Caben dos tandas de dos: cuatro respuestas. Ya va una.
        repeat(3) { assertEquals(0, lector.sondear(canalId)) }
        publicador.refresh()
        val antes = servidos()
        assertEquals(4, antes)
        // La quinta, seguida, no cabe: para el lector es un canal que no responde.
        assertEquals("no cabe: no se contesta", -1, lector.sondear(canalId))
        assertEquals(-1, lector.sondear(canalId))
        publicador.refresh()
        assertEquals("y no se cuenta como servido", antes, servidos())
        assertEquals(2L, publicador.topeSondeos.medida().sinContestar)
        // Se repone a vez y media dos lectores cada 30 s: una respuesta cada 10 s.
        t.addAndGet(10_500)
        assertEquals("repuesto, contesta", 0, lector.sondear(canalId))
        assertEquals(-1, lector.sondear(canalId))
        // Lo publicado mientras tanto no se pierde: llega con el siguiente sondeo que quepa.
        publicador.publicar(canalId, "otra")
        t.addAndGet(10_500)
        assertEquals(1, lector.sondear(canalId))
    }

    @Test
    fun conDosCanalesPropiosElMachacadoNoDejaAlOtroSinServirParaSiempre() {
        val publicador = gestor("pub")
        val lector = gestor("lec")
        bus.servidor = publicador::servir
        publicador.topeSondeos = TopeSondeos({ t.get() }, lectores = 2)
        val a = publicador.crearCanal("A", "el machacado")
        val b = publicador.crearCanal("B", "el otro")
        publicador.publicar(a, "hola")
        publicador.publicar(b, "hola")
        assertEquals(a, lector.suscribirse(Canal.encodeInvitacion(publicador.invitacionDe(a)!!)))
        assertEquals(b, lector.suscribirse(Canal.encodeInvitacion(publicador.invitacionDe(b)!!)))
        assertTrue(lector.sondear(b) >= 0)
        // Se machaca «a» hasta que deja de contestar.
        var n = 0
        while (lector.sondear(a) >= 0) check(++n < 1_000)
        assertEquals("con el cubo vacío, «b» tampoco contesta", -1, lector.sondear(b))
        // Para el abuso: «b» vuelve en lo que tarda el cubo en reponer su respuesta.
        val m = publicador.topeSondeos.medida()
        val pesa = m.cabe / 2 / 2 / 2 // caben dos tandas de dos lectores de los dos canales, que pesan lo mismo
        val vuelveMs = (pesa / m.ritmoBps * 1000).toLong() + 50
        t.addAndGet(vuelveMs)
        assertTrue("«b» vuelve a contestar a los $vuelveMs ms de parar el abuso", lector.sondear(b) >= 0)
    }

    private companion object {
        const val KB = 1024
    }
}
