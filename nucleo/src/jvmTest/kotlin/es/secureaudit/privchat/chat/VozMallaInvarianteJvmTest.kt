package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.p2pmsg.transport.Transport
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList

/**
 * El invariante de la premisa (docs/diseno-codec2-voip.md §2): una nota de voz
 * Codec2 por la malla **solo sale por la malla, nunca por Tor**, porque su
 * sobre de tamaño exacto (bucket EXACTO) no es uno de los cuatro cuantos y por
 * Tor sería una fuga de P2. Y es compacto, no un cuanto de 16 KB.
 *
 * Se comprueba con un transporte espía que distingue `send` (Tor) de
 * `enviarSoloMalla` (radio): la nota pasa SIEMPRE por la malla, y cuando la
 * malla no está, **no cae a Tor**: espera.
 */
class VozMallaInvarianteJvmTest {

    private class EspiaMalla(private val interior: LoopbackTransport) : Transport {
        val porTor = CopyOnWriteArrayList<ByteArray>()
        val porMalla = CopyOnWriteArrayList<ByteArray>()

        @Volatile
        var mallaDisponible = true

        override fun listen(onMessage: (ByteArray) -> Unit) = interior.listen(onMessage)
        override fun send(address: String, data: ByteArray): Boolean {
            porTor.add(data.copyOf())
            return interior.send(address, data)
        }
        override fun enviarSoloMalla(address: String, data: ByteArray): Boolean {
            porMalla.add(data.copyOf())
            // La malla, cuando está, entrega por el mismo bus (es una prueba);
            // cuando no está, devuelve false: el motor NO debe caer a Tor.
            return if (mallaDisponible) interior.send(address, data) else false
        }
        override fun esPorRadio(address: String): Boolean = true
        override fun myAddress(): String = interior.myAddress()
    }

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()

    private fun motor(etiqueta: String): Pair<ChatEngine, EspiaMalla> {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        val espia = EspiaMalla(LoopbackTransport("loopback://${identity.peerId}"))
        val engine = ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = espia,
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 2 },
        ).also { it.start(); motores.add(it) }
        return engine to espia
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-voz-invariante").toFile()
    }

    @After
    fun limpiar() {
        for (m in motores) runCatching { m.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + 20_000
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun mensajes(m: ChatEngine, peer: String) = m.state.value.messages(peer)

    private fun emparejados(): Pair<Pair<ChatEngine, EspiaMalla>, Pair<ChatEngine, EspiaMalla>> {
        val ana = motor("ana")
        val bruno = motor("bruno")
        bruno.first.addContactFromInvitation(ana.first.createInvitation("ana"), "Ana")
        bruno.first.sendText(ana.first.peerId, "hola")
        espera("el saludo llega a Ana") { mensajes(ana.first, bruno.first.peerId).any { it.body == "hola" } }
        ana.first.sendText(bruno.first.peerId, "hola a ti")
        espera("la respuesta llega a Bruno") { mensajes(bruno.first, ana.first.peerId).any { it.body == "hola a ti" } }
        espera("Ana ve su respuesta confirmada") {
            mensajes(ana.first, bruno.first.peerId).any { it.body == "hola a ti" && it.state == MessageState.ACKED }
        }
        return ana to bruno
    }

    // 10 s de Codec2 1300: 250 tramas de 7 B = 1750 B. Bytes cualesquiera: el
    // códec es nativo y aquí no se toca.
    private val tramas10s = ByteArray(1750) { (it * 13 % 251).toByte() }

    @Test
    fun la_nota_de_voz_va_por_la_malla_y_nunca_por_tor() {
        val (ana, bruno) = emparejados()
        val torAntes = bruno.second.porTor.size
        bruno.second.mallaDisponible = true

        bruno.first.enviarVozMalla(ana.first.peerId, es.secureaudit.p2pmsg.protocol.VozMalla.MODO_1300, 10_000, tramas10s)

        espera("la nota llega a Ana") {
            mensajes(ana.first, bruno.first.peerId).any { it.attachment?.name?.endsWith(".c2") == true }
        }
        // Salió por la malla, y NI UN sobre nuevo por Tor.
        assertTrue("la nota salió por la malla", bruno.second.porMalla.isNotEmpty())
        assertEquals("ningún sobre de voz salió por Tor", torAntes, bruno.second.porTor.size)
        // Fallo 109 (17-10-2026, visto en los dos teléfonos reales): el EMISOR
        // tiene que ver su propia nota como adjunto .c2; la 2.20.0 ni la listaba.
        val propia = mensajes(bruno.first, ana.first.peerId).lastOrNull { it.outgoing && it.attachment != null }
        assertTrue("el emisor ve su nota: ${mensajes(bruno.first, ana.first.peerId).map { it.body }}", propia != null)
        assertTrue("y es un .c2: ${propia!!.attachment!!.name}", propia.attachment!!.name.endsWith(".c2"))
        assertTrue("con su tamaño", propia.attachment!!.sizeBytes > 0)
        // Y el sobre es compacto, no un cuanto de 16 KB.
        val sobre = bruno.second.porMalla.last()
        assertTrue("el sobre de voz es compacto: ${sobre.size} B", sobre.size < 2_300)
    }

    @Test
    fun sin_malla_la_nota_espera_y_no_cae_a_tor() {
        val (ana, bruno) = emparejados()
        val torAntes = bruno.second.porTor.size
        bruno.second.mallaDisponible = false

        val id = bruno.first.enviarVozMalla(ana.first.peerId, es.secureaudit.p2pmsg.protocol.VozMalla.MODO_1300, 10_000, tramas10s)

        // Se intentó por la malla varias veces; démosle margen.
        Thread.sleep(2_000)
        bruno.first.processRetryTick(ana.first.peerId)
        Thread.sleep(1_000)

        assertTrue("se intentó por la malla", bruno.second.porMalla.isNotEmpty())
        assertEquals("NADA salió por Tor aunque la malla no estuviera", torAntes, bruno.second.porTor.size)
        // La nota NO está entregada ni le llegó a Ana.
        val estado = bruno.first.state.value.messages(ana.first.peerId).firstOrNull { it.id == id }?.state
        assertTrue("la nota sigue pendiente, no entregada", estado != MessageState.ACKED)
        assertTrue(
            "a Ana no le llegó nada por Tor",
            mensajes(ana.first, bruno.first.peerId).none { it.attachment?.name?.endsWith(".c2") == true },
        )
    }
}
