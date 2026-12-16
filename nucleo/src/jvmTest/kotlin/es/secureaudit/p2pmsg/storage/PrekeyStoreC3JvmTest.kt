package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.Invitation
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.privchat.chat.ChatEngine
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * El fallo de C-3 de la segunda pasada por Tor real (29-10-2026,
 * `scratchpad/tor-real-informe.md`): el que atendía una petición C-3 creaba la
 * OTP con el id `"peer:" + emisor`, y `prekeys.bin` guarda ese id en
 * hexadecimal. La escritura lanzaba `NumberFormatException`; y como la OTP ya
 * estaba en la lista, desde ese momento TODA escritura del fichero (rotación,
 * consumir una OTP, las OTP normales) fallaba hasta reiniciar el proceso. Las
 * pruebas de la recuperación invisible no lo vieron porque usan almacenes de
 * prekeys en memoria, que nunca serializan.
 *
 * Aquí, con el `PrekeyStore` de verdad, en disco.
 */
class PrekeyStoreC3JvmTest {

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()

    /** Sellado de mentira: aquí no hay Keystore, y no hace falta. */
    private class SelladoFalso : Sellado {
        override fun sellar(alias: String, claro: ByteArray): ByteArray = ByteArray(claro.size) { (claro[it].toInt() xor 0x5A).toByte() }
        override fun abrir(alias: String, sellado: ByteArray): ByteArray = ByteArray(sellado.size) { (sellado[it].toInt() xor 0x5A).toByte() }
        override fun existe(alias: String): Boolean = true
        override fun destruir(alias: String) {}
    }

    private val DIA = 24L * 60 * 60 * 1000

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-prekeys-c3").toFile()
    }

    @After
    fun limpiar() {
        for (m in motores) runCatching { m.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    /** Cuántas OTP vivas guarda un almacén (el campo es privado: solo para la prueba). */
    private fun otpsDe(almacen: PrekeyStore): Int {
        val campo = PrekeyStore::class.java.getDeclaredField("otps").also { it.isAccessible = true }
        return (campo.get(almacen) as Collection<*>).size
    }

    /** Un id que no es hexadecimal se rechaza sin tocar la lista, y las escrituras de después funcionan. */
    @Test
    fun unIdQueNoEsHexadecimalNoEnvenenaLasEscriturasSiguientes() {
        val dir = File(raiz, "solo").also { it.mkdirs() }
        val identidad = IdentityKeyPair.generate()
        val almacen = PrekeyStore(dir, SelladoFalso()).cargar(identidad)
        val error = runCatching { almacen.nuevaOtp("peer:" + identidad.peerId) }.exceptionOrNull()
        assertTrue("un id que no es hexadecimal se rechaza con IllegalArgumentException, no con $error", error is IllegalArgumentException)
        assertEquals("y no queda en la lista", 0, otpsDe(almacen))
        // Las escrituras siguientes: una rotación (8 días de reloj) y una OTP normal.
        assertTrue("la rotación se escribe", almacen.mantenimiento(System.currentTimeMillis() + 8 * DIA))
        val otp = almacen.nuevaOtp("ab".repeat(16))
        val releido = PrekeyStore(dir, SelladoFalso()).cargar(identidad)
        assertArrayEquals("la generación nueva está en disco", almacen.vigente().bundle.signedPrekeyPublic, releido.vigente().bundle.signedPrekeyPublic)
        assertNotNull("y la OTP también", releido.otpPrivada(otp))
    }

    private fun motor(etiqueta: String, identidad: IdentityKeyPair, prekeys: PrekeyStore?): ChatEngine {
        val storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()))
        val transporte = LoopbackTransport("loopback://${identidad.peerId}")
        val adjuntos = File(raiz, "att_$etiqueta")
        val engine = if (prekeys != null) {
            ChatEngine(
                identity = identidad, prekeys = prekeys.cargar(identidad), storage = storage, transport = transporte,
                displayName = "", attachmentsDir = adjuntos, contentKey = ByteArray(32) { 1 },
            )
        } else {
            ChatEngine(
                identity = identidad, prekeys = PrekeyBundle.generate(identidad), storage = storage, transport = transporte,
                displayName = "", attachmentsDir = adjuntos, contentKey = ByteArray(32) { 1 },
            )
        }
        engine.direccionesLocalesPermitidas = true
        engine.start()
        motores.add(engine)
        return engine
    }

    private fun espera(descripcion: String, ms: Long = 30_000, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < limite) {
            if (runCatching(condicion).getOrDefault(false)) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    /**
     * Ana (el `peer_id` menor: a ella le toca rehacer y pedir el paquete) pulsa
     * «Arreglar la conversación»; Bruno, con su `PrekeyStore` en disco, atiende
     * la petición C-3: crea una OTP y la guarda. Después rota, y lo releído del
     * disco tiene la generación nueva.
     */
    @Test
    fun servirUnaPeticionC3NoRompeLasEscriturasDePrekeysBin() {
        val identidadBruno = IdentityKeyPair.generate()
        var identidadAna = IdentityKeyPair.generate()
        while (identidadAna.peerId >= identidadBruno.peerId) identidadAna = IdentityKeyPair.generate()
        val dirBruno = File(raiz, "bruno").also { it.mkdirs() }
        val almacenBruno = PrekeyStore(dirBruno, SelladoFalso())
        val bruno = motor("bruno", identidadBruno, almacenBruno)
        val ana = motor("ana", identidadAna, null)

        val inviteId = Invitation.decode(bruno.createInvitation("Ana")).inviteId
        ana.addContactFromInvitation(bruno.invitationText(inviteId), "Bruno")
        espera("Ana tiene sesión con Bruno") { ana.state.value.contacts.any { it.peerId == bruno.peerId && it.tieneSesion } }
        ana.sendText(bruno.peerId, "hola")
        espera("Bruno lee a Ana") { bruno.state.value.messages(ana.peerId).any { it.body == "hola" } }
        bruno.sendText(ana.peerId, "hola de vuelta")
        espera("Ana lee a Bruno") { ana.state.value.messages(bruno.peerId).any { it.body == "hola de vuelta" } }

        val antes = otpsDe(PrekeyStore(dirBruno, SelladoFalso()).cargar(identidadBruno))
        assertTrue("Ana puede pedir el arreglo", ana.arreglarConversacion(bruno.peerId))
        espera("Bruno sirve la petición C-3 y guarda su OTP en disco") {
            otpsDe(PrekeyStore(dirBruno, SelladoFalso()).cargar(identidadBruno)) > antes
        }

        // Y las escrituras de después: la rotación semanal.
        assertTrue("la rotación se escribe", almacenBruno.mantenimiento(System.currentTimeMillis() + 8 * DIA))
        val releido = PrekeyStore(dirBruno, SelladoFalso()).cargar(identidadBruno)
        assertArrayEquals(
            "la generación nueva de Bruno está en disco",
            almacenBruno.vigente().bundle.signedPrekeyPublic,
            releido.vigente().bundle.signedPrekeyPublic,
        )
    }
}
