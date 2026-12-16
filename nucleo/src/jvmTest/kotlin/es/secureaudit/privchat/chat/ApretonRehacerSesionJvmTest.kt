package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.RetryPolicy
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.p2pmsg.transport.Transport
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList

/**
 * El apreton de [ChatEngine.rehacerSesion] se reintenta como un texto que no
 * llega (decision propia del 25-10-2026, implementacion.md §4.122): los
 * MISMOS bytes, con el calendario de [RetryPolicy] (30 s, 1 min, 5 min,
 * 15 min, 30 min), solo por Tor, y se deja de insistir al llegar, al rehacer
 * otra vez o a las 24 h. Lo vio la medida por Tor real del 25-10: el caso (c)
 * de `RestauracionTorRealTest` esperaba media hora a que el otro escribiera.
 *
 * Transporte espia que puede negarse a entregar y apunta cada intento,
 * entregado o no.
 */
class ApretonRehacerSesionJvmTest {

    private class TransporteEspia(private val interior: LoopbackTransport) : Transport {
        /** Cada intento de escribir un sobre, llegue o no. */
        val intentos = CopyOnWriteArrayList<ByteArray>()

        @Volatile var rechaza: Boolean = false

        override fun listen(onMessage: (ByteArray) -> Unit) = interior.listen(onMessage)
        override fun send(address: String, data: ByteArray): Boolean {
            intentos.add(data.copyOf())
            if (rechaza) return false
            return interior.send(address, data)
        }
        override fun myAddress(): String = interior.myAddress()
    }

    private lateinit var raiz: File

    private inner class Nodo(val etiqueta: String) {
        val identity: IdentityKeyPair = IdentityKeyPair.generate()
        val prekeys = PrekeyBundle.generate(identity)
        val espia = TransporteEspia(LoopbackTransport("loopback://${identity.peerId}"))
        var storage: SecureStorage = abrirAlmacen()
            private set
        var engine: ChatEngine = crear()
            private set

        private fun abrirAlmacen(): SecureStorage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()),
        )

        private fun crear(): ChatEngine = ChatEngine(
            identity = identity,
            prekeys = prekeys,
            storage = storage,
            transport = espia,
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also { it.start() }

        val peerId: String get() = identity.peerId

        fun reiniciar() {
            engine.close()
            storage = abrirAlmacen()
            engine = crear()
        }

        fun cerrar() {
            runCatching { engine.close() }
            runCatching { storage.close() }
        }
    }

    private val nodos = mutableListOf<Nodo>()

    private fun nodo(etiqueta: String): Nodo = Nodo(etiqueta).also { nodos.add(it) }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-apreton").toFile()
    }

    @After
    fun limpiar() {
        for (n in nodos) n.cerrar()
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

    private fun mensajes(n: Nodo, peer: String) = n.engine.state.value.messages(peer)

    /** Ana invita, Bruno acepta: Bruno guarda la invitacion y es quien puede rehacer. */
    private fun emparejados(): Pair<Nodo, Nodo> {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        bruno.engine.addContactFromInvitation(ana.engine.createInvitation("ana"), "Ana")
        bruno.engine.sendText(ana.peerId, "hola")
        espera("el saludo llega a Ana") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }
        ana.engine.sendText(bruno.peerId, "hola a ti")
        espera("la respuesta llega a Bruno") { mensajes(bruno, ana.peerId).any { it.body == "hola a ti" } }
        espera("Ana ve confirmado") {
            mensajes(ana, bruno.peerId).any { it.body == "hola a ti" && it.state == MessageState.ACKED }
        }
        Thread.sleep(300)
        return ana to bruno
    }

    private fun cuantasVeces(espia: TransporteEspia, sobre: ByteArray) = espia.intentos.count { it.contentEquals(sobre) }

    /**
     * Con el otro inalcanzable, el apreton se reintenta con los mismos bytes en
     * los plazos de un texto; al volver la red llega, el otro adopta la sesion
     * nueva y se habla en los dos sentidos sin que Bruno escriba nada.
     */
    @Test
    fun sinRedSeReintentaConLosMismosBytesYElCalendarioDeUnTexto() {
        val (ana, bruno) = emparejados()
        bruno.espia.rechaza = true
        bruno.espia.intentos.clear()
        assertTrue(bruno.engine.rehacerSesion(ana.peerId))

        val (intentos0, falta0) = bruno.engine.apretonPendienteDe(ana.peerId)!!
        assertEquals(1, intentos0)
        assertEquals("primer hueco: 30 s", 30.0, falta0, 2.0)
        val sobre = bruno.engine.sobreDelApreton(ana.peerId)!!
        assertEquals("el primer intento salio", 1, cuantasVeces(bruno.espia, sobre))

        // Antes de su plazo, el tick no lo repite.
        bruno.engine.processRetryTick()
        Thread.sleep(200)
        assertEquals(1, cuantasVeces(bruno.espia, sobre))

        // Cada adelanto (la señal de «vuelve la red» o el boton «Ahora»)
        // gasta un intento con los mismos bytes y deja el hueco siguiente de
        // RetryPolicy, igual que un texto.
        val huecos = listOf(60.0, 300.0, 900.0, 1800.0, 1800.0)
        for ((i, hueco) in huecos.withIndex()) {
            bruno.engine.retryNow(ana.peerId)
            espera("intento ${i + 2}") { cuantasVeces(bruno.espia, sobre) == i + 2 }
            val (n, falta) = bruno.engine.apretonPendienteDe(ana.peerId)!!
            assertEquals(i + 2, n)
            assertEquals("hueco tras el intento ${i + 2}", hueco, falta, 2.0)
            assertArrayEquals("mismos bytes", sobre, bruno.engine.sobreDelApreton(ana.peerId))
        }
        assertEquals(RetryPolicy.BACKOFF_SECONDS.drop(1) + 1800.0, huecos)
        // Ni un sobre distinto mientras tanto: sin texto ni relleno nuevo hacia Ana.
        assertEquals(bruno.espia.intentos.size, cuantasVeces(bruno.espia, sobre))

        // Vuelve la red: llega, se olvida y no se repite mas.
        bruno.espia.rechaza = false
        bruno.engine.retryNow(ana.peerId)
        espera("el apreton se entrega y se olvida") { bruno.engine.apretonPendienteDe(ana.peerId) == null }
        assertNull(bruno.storage.getSetting(PREFIJO_APRETON + ana.peerId))
        val tras = cuantasVeces(bruno.espia, sobre)
        bruno.engine.retryNow(ana.peerId)
        bruno.engine.processRetryTick()
        Thread.sleep(300)
        assertEquals(tras, cuantasVeces(bruno.espia, sobre))

        // Ana adopto la sesion nueva sin que Bruno escribiera: se hablan.
        ana.engine.sendText(bruno.peerId, "ya te leo")
        espera("Bruno lee a Ana con la sesion nueva") { mensajes(bruno, ana.peerId).any { it.body == "ya te leo" } }
        bruno.engine.sendText(ana.peerId, "y yo a ti")
        espera("Ana lee a Bruno") { mensajes(ana, bruno.peerId).any { it.body == "y yo a ti" } }
    }

    /** El sistema mata el proceso: el apreton sobrevive en los ajustes cifrados y sale con los mismos bytes. */
    @Test
    fun sobreviveAUnReinicioConLosMismosBytes() {
        val (ana, bruno) = emparejados()
        bruno.espia.rechaza = true
        assertTrue(bruno.engine.rehacerSesion(ana.peerId))
        val sobre = bruno.engine.sobreDelApreton(ana.peerId)!!
        bruno.reiniciar()
        val (n, _) = bruno.engine.apretonPendienteDe(ana.peerId)!!
        assertEquals(1, n)
        assertArrayEquals(sobre, bruno.engine.sobreDelApreton(ana.peerId))
        bruno.espia.rechaza = false
        bruno.espia.intentos.clear()
        bruno.engine.retryNow(ana.peerId)
        espera("sale el mismo sobre tras reiniciar") { cuantasVeces(bruno.espia, sobre) == 1 }
        espera("y se olvida") { bruno.engine.apretonPendienteDe(ana.peerId) == null }
        ana.engine.sendText(bruno.peerId, "tras reiniciar")
        espera("Bruno lee a Ana") { mensajes(bruno, ana.peerId).any { it.body == "tras reiniciar" } }
    }

    /** A las 24 h se rinde como un texto, sin mandar nada. */
    @Test
    fun alas24HorasSeRindeSinMandarNada() {
        val (ana, bruno) = emparejados()
        bruno.espia.rechaza = true
        assertTrue(bruno.engine.rehacerSesion(ana.peerId))
        val sobre = bruno.engine.sobreDelApreton(ana.peerId)!!
        // Lo guardado, con la hora de creacion de hace 25 h.
        val clave = PREFIJO_APRETON + ana.peerId
        val partes = bruno.storage.getSetting(clave)!!.split(';')
        val viejo = System.currentTimeMillis() / 1000.0 - 25 * 3600
        bruno.storage.setSetting(clave, "$viejo;${partes[1]};0.0;${partes[3]}")
        bruno.reiniciar()
        bruno.espia.intentos.clear()
        bruno.engine.processRetryTick()
        Thread.sleep(300)
        assertEquals(0, cuantasVeces(bruno.espia, sobre))
        assertNull(bruno.engine.apretonPendienteDe(ana.peerId))
        assertNull(bruno.storage.getSetting(clave))
    }

    /** Rehacer otra vez sustituye el apreton viejo: nunca salen los dos. */
    @Test
    fun rehacerOtraVezSustituyeAlViejo() {
        val (ana, bruno) = emparejados()
        bruno.espia.rechaza = true
        assertTrue(bruno.engine.rehacerSesion(ana.peerId))
        val primero = bruno.engine.sobreDelApreton(ana.peerId)!!
        assertTrue(bruno.engine.rehacerSesion(ana.peerId))
        val segundo = bruno.engine.sobreDelApreton(ana.peerId)!!
        assertTrue(!primero.contentEquals(segundo))
        bruno.espia.intentos.clear()
        bruno.espia.rechaza = false
        bruno.engine.retryNow(ana.peerId)
        espera("sale el nuevo") { cuantasVeces(bruno.espia, segundo) == 1 }
        Thread.sleep(300)
        assertEquals("el viejo no vuelve a salir", 0, cuantasVeces(bruno.espia, primero))
    }
}
