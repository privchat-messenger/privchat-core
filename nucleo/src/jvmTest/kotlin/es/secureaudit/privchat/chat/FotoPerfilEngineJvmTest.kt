package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.p2pmsg.transport.Transport
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList

/**
 * La foto de perfil entre dos motores de verdad (docs/diseno-foto-perfil.md).
 *
 * Lo que fija esta prueba:
 *
 * 1. La foto **no sale hacia quien no ha enseñado el bit** FLAG_PERFIL: sin
 *    un texto suyo, ni un sobre de 16 KB; en cuanto escribe, la foto va.
 * 2. Entre dos que ya se han escrito, poner la foto la entrega, y **no es un
 *    mensaje**: la conversacion no cambia de tamaño en ningun lado.
 * 3. **La mas nueva manda**: dos cambios seguidos acaban en la ultima, y
 *    quitarla la quita.
 * 4. Con «solo a verificados», un contacto sin verificar no la recibe; al
 *    verificarlo, la recibe.
 */
class FotoPerfilEngineJvmTest {

    private val SOBRE_TEXT_LARGE = 16 * 1024 + (1201 - 1024)

    private class TransporteEspia(private val interior: LoopbackTransport) : Transport {
        val enviados = CopyOnWriteArrayList<ByteArray>()
        val tamanos: List<Int> get() = enviados.map { it.size }
        override fun listen(onMessage: (ByteArray) -> Unit) = interior.listen(onMessage)
        override fun send(address: String, data: ByteArray): Boolean {
            enviados.add(data.copyOf())
            return interior.send(address, data)
        }
        override fun myAddress(): String = interior.myAddress()
    }

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()

    private fun motor(etiqueta: String): Pair<ChatEngine, TransporteEspia> {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        val espia = TransporteEspia(LoopbackTransport("loopback://${identity.peerId}"))
        val engine = ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = espia,
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also { it.start(); motores.add(it) }
        return engine to espia
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-foto-perfil").toFile()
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
    private fun fotoDe(m: ChatEngine, peer: String): ByteArray? =
        m.state.value.contacts.firstOrNull { it.peerId == peer }?.foto

    private fun emparejados(): Pair<Pair<ChatEngine, TransporteEspia>, Pair<ChatEngine, TransporteEspia>> {
        val ana = motor("ana")
        val bruno = motor("bruno")
        bruno.first.addContactFromInvitation(ana.first.createInvitation("ana"), "Ana")
        bruno.first.sendText(ana.first.peerId, "hola")
        espera("el saludo llega a Ana") { mensajes(ana.first, bruno.first.peerId).any { it.body == "hola" } }
        ana.first.sendText(bruno.first.peerId, "hola a ti")
        espera("la respuesta llega a Bruno") { mensajes(bruno.first, ana.first.peerId).any { it.body == "hola a ti" } }
        return ana to bruno
    }

    private val foto1 = ByteArray(3_000) { (it % 251).toByte() }
    private val foto2 = ByteArray(2_500) { (it * 7 % 251).toByte() }

    /**
     * 2.0: no hay bit de capacidad que aprender (docs/diseno-firmas-postcuanticas.md
     * §4.9). En cuanto hay sesion, la foto sale, aunque el otro no haya
     * escrito nunca.
     */
    @Test
    fun laFotoSaleEnCuantoHaySesionSinEsperarUnTextoDelOtro() {
        val (ana, bruno) = motor("ana") to motor("bruno")
        ana.first.addContactFromInvitation(bruno.first.createInvitation("bruno"), "Bruno")
        ana.first.sendText(bruno.first.peerId, "te añadi")
        espera("el texto de Ana llega") { mensajes(bruno.first, ana.first.peerId).any { it.body == "te añadi" } }
        // Y hasta que a Ana le llegue la confirmacion de Bruno: mientras no
        // haya oido nada de el, cada sobre suyo sigue llevando el handshake (y
        // desde la 2.2 va hibrido, +1088 B), y la cuenta de abajo no cuadraria.
        // Era una carrera de la prueba con el ACK, no del motor (fallo en
        // una pasada bajo carga el 09-09-2026).
        // `pending` de ContactUi solo se enciende pasada la ventana previsible
        // (1.16.0), asi que no vale como espera: lo que hay que ver es el ACK
        // del propio mensaje.
        espera("Bruno confirma y Ana deja de adjuntar el handshake") {
            mensajes(ana.first, bruno.first.peerId).any { it.body == "te añadi" && it.state == MessageState.ACKED }
        }
        val antes = ana.second.tamanos.count { it == SOBRE_TEXT_LARGE }
        ana.first.ponerMiFoto(foto1)
        espera("la foto de Ana llega a Bruno sin que Bruno haya escrito") {
            fotoDe(bruno.first, ana.first.peerId)?.contentEquals(foto1) == true
        }
        assertEquals("y ha viajado en el sobre de 16 KB", antes + 1, ana.second.tamanos.count { it == SOBRE_TEXT_LARGE })
    }

    @Test
    fun laFotoLlegaYNoEsUnMensaje() {
        val (ana, bruno) = emparejados()
        val mensajesAna = mensajes(ana.first, bruno.first.peerId).size
        val mensajesBruno = mensajes(bruno.first, ana.first.peerId).size
        ana.first.ponerMiFoto(foto1)
        espera("Bruno ve la foto de Ana") { fotoDe(bruno.first, ana.first.peerId)?.contentEquals(foto1) == true }
        assertEquals("la conversacion de Ana no cambia", mensajesAna, mensajes(ana.first, bruno.first.peerId).size)
        assertEquals("ni la de Bruno", mensajesBruno, mensajes(bruno.first, ana.first.peerId).size)
        assertFalse("y Ana no ve nada pendiente", ana.first.state.value.contacts.first { it.peerId == bruno.first.peerId }.pending)
        // Bruno responde con la suya: Ana ya habia enseñado el bit.
        bruno.first.ponerMiFoto(foto2)
        espera("Ana ve la foto de Bruno") { fotoDe(ana.first, bruno.first.peerId)?.contentEquals(foto2) == true }
    }

    @Test
    fun laMasNuevaMandaYQuitarlaLaQuita() {
        val (ana, bruno) = emparejados()
        ana.first.ponerMiFoto(foto1)
        ana.first.ponerMiFoto(foto2)
        espera("Bruno acaba con la segunda") { fotoDe(bruno.first, ana.first.peerId)?.contentEquals(foto2) == true }
        Thread.sleep(1_000)
        assertArrayEquals("y no vuelve atras", foto2, fotoDe(bruno.first, ana.first.peerId))
        ana.first.ponerMiFoto(null)
        espera("Bruno se queda sin foto de Ana") { fotoDe(bruno.first, ana.first.peerId) == null }
        assertNull("Ana tampoco tiene foto propia", ana.first.miFoto())
    }

    @Test
    fun soloAVerificados() {
        val (ana, bruno) = emparejados()
        ana.first.setPerfilSoloVerificados(true)
        ana.first.ponerMiFoto(foto1)
        Thread.sleep(1_500)
        assertNull("Bruno no esta verificado: nada", fotoDe(bruno.first, ana.first.peerId))
        ana.first.setVerified(bruno.first.peerId, true)
        espera("verificado: la recibe") { fotoDe(bruno.first, ana.first.peerId)?.contentEquals(foto1) == true }
    }
}
