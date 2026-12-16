package es.secureaudit.auditoria

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.crypto.RatchetState
import es.secureaudit.p2pmsg.protocol.Buckets
import es.secureaudit.p2pmsg.protocol.Envelope
import es.secureaudit.p2pmsg.protocol.conversationAad
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.RatchetStateCodec
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.privchat.chat.ChatEngine
import es.secureaudit.privchat.chat.FALLOS_SESION_ROTA
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.ByteBuffer
import java.nio.file.Files

/**
 * AUDITORIA 2026-09 — que hace el receptor con una carga que abre el AEAD y
 * no cuadra por dentro. El emisor es un contacto legitimo: cualquiera que
 * tenga una invitacion viva puede serlo.
 */
class AuditoriaPeerHostilTest {

    private lateinit var raiz: File
    private val nodos = mutableListOf<Nodo>()

    private inner class Nodo(val etiqueta: String) {
        val identity: IdentityKeyPair = IdentityKeyPair.generate()
        val prekeys = PrekeyBundle.generate(identity)
        val storage: SecureStorage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave".toCharArray()),
        )
        val transporte = LoopbackTransport("loopback://${identity.peerId}")
        val engine: ChatEngine = ChatEngine(
            identity, prekeys, storage, transporte, "", File(raiz, "att_$etiqueta"), ByteArray(32) { 1 },
        ).also { it.start() }
        val peerId: String get() = identity.peerId
        fun cerrar() { runCatching { engine.close() }; runCatching { storage.close() } }
    }

    private fun nodo(e: String) = Nodo(e).also { nodos.add(it) }

    @Before fun preparar() { raiz = Files.createTempDirectory("auditoria-hostil").toFile() }
    @After fun limpiar() { for (n in nodos) n.cerrar(); LoopbackNetwork.unregisterAll(); raiz.deleteRecursively() }

    private fun espera(que: String, cond: () -> Boolean) {
        val fin = System.currentTimeMillis() + 20_000
        while (System.currentTimeMillis() < fin) { if (cond()) return; Thread.sleep(50) }
        assertTrue("tiempo agotado: $que", cond())
    }

    private fun mensajes(n: Nodo, p: String) = n.engine.state.value.messages(p)
    private fun contacto(n: Nodo, p: String) = n.engine.state.value.contacts.first { it.peerId == p }

    /** Un plaintext de bucket TEXT con la cabecera de framing que se le diga. */
    private fun plano(tipo: Byte, payloadLen: Int, payload: ByteArray = ByteArray(0)): ByteArray {
        val buf = ByteBuffer.allocate(Buckets.TEXT)
        buf.put(2); buf.put(tipo); buf.put(ByteArray(16))
        buf.putShort(0); buf.putShort(0); buf.putInt(payloadLen); buf.put(payload)
        return buf.array()
    }

    /**
     * El emisor cifra a mano con SU ratchet guardado y sella el sobre a la
     * identidad del destinatario: exactamente lo que hace `ChatEngine`, sin
     * pasar por `Packet`.
     */
    private fun enviarCargaCruda(de: Nodo, a: Nodo, plano: ByteArray, bucketId: Int = 0): ByteArray {
        val json = de.storage.loadRatchetStateJson(a.peerId)!!
        val estado: RatchetState = RatchetStateCodec.decode(json)
        val aad = conversationAad(de.peerId, a.peerId)
        val sessionBytes = estado.encrypt(plano, aad, bucketId)
        de.storage.saveRatchetState(a.peerId, RatchetStateCodec.encode(estado))
        val destino = de.storage.identityX25519(a.peerId)!!
        return Envelope.seal(destino, de.peerId, null, sessionBytes)
    }

    private fun emparejados(): Pair<Nodo, Nodo> {
        val ana = nodo("ana-h")
        val bruno = nodo("bruno-h")
        bruno.engine.addContactFromInvitation(ana.engine.createInvitation("ana"), "Ana")
        bruno.engine.sendText(ana.peerId, "hola")
        espera("saludo") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }
        ana.engine.sendText(bruno.peerId, "hola a ti")
        espera("respuesta") { mensajes(bruno, ana.peerId).any { it.body == "hola a ti" } }
        return ana to bruno
    }

    /**
     * F1 — tres paquetes con un `msg_type` que este cliente no conoce (lo que
     * hara cualquier version futura) y el receptor concluye «sesion rota»,
     * con la sesion perfecta. El diseño de MsgType promete «descarta el sobre
     * sin caerse»; desde la 1.25.0 ademas se cuenta como fallo de sesion.
     *
     * Todo el trafico de Ana en esta prueba sale por `enviarCargaCruda` para
     * que el ratchet de Ana avance en un solo sitio (su motor cachea sesiones
     * en memoria y mezclar los dos caminos desincroniza la prueba, no la app).
     */
    /** Desde la 2.3 (M-1): una carga ilegible se descarta sin contar como fallo de sesion. */
    @Test
    fun tresTiposDesconocidosYaNoMarcanLaSesionComoRota() {
        val (ana, bruno) = emparejados()
        repeat(FALLOS_SESION_ROTA) {
            LoopbackNetwork.deliver(bruno.transporte.myAddress(), enviarCargaCruda(ana, bruno, plano(0x7F, 0)))
            Thread.sleep(400)
        }
        Thread.sleep(800)
        println("F1 sesion rota tras 3 tipos desconocidos: ${contacto(bruno, ana.peerId).sesionRota}")
        org.junit.Assert.assertFalse("la sesion no se marca rota por una carga ilegible", contacto(bruno, ana.peerId).sesionRota)

        // Y ahora un MESSAGE bien formado por el mismo camino: si llega, la
        // sesion estaba viva y el diagnostico era falso.
        val texto = es.secureaudit.p2pmsg.protocol.TextPayload.encode("sigo aqui")
        LoopbackNetwork.deliver(
            bruno.transporte.myAddress(),
            enviarCargaCruda(ana, bruno, plano(0x01, texto.size, texto)),
        )
        Thread.sleep(1500)
        println("F1 pero la sesion estaba viva: ${mensajes(bruno, ana.peerId).any { it.body == "sigo aqui" }}")
        org.junit.Assert.assertTrue("y el siguiente mensaje bien formado llega", mensajes(bruno, ana.peerId).any { it.body == "sigo aqui" })
    }

    /**
     * F2 — `payload_len` hostil: el sobre no se confirma nunca, asi que la
     * cola del emisor lo reintenta con LOS MISMOS BYTES. Cada reintento
     * vuelve a fallar (la clave de mensaje ya se gasto) y suma un fallo de
     * sesion.
     */
    /** Desde la 2.3 (M-1, A-3): el paquete se descarta, el ratchet se persiste, y la sesion no se marca rota. */
    @Test
    fun payloadLenHostilYSusReintentosYaNoMarcanLaSesionComoRota() {
        val (ana, bruno) = emparejados()
        val antes = bruno.storage.loadRatchetStateJson(ana.peerId)!!
        val sobre = enviarCargaCruda(ana, bruno, plano(0x01, 0x7FFFFFFF))
        // El primero, y luego los reintentos que haria RetryPolicy.
        repeat(1 + FALLOS_SESION_ROTA) {
            LoopbackNetwork.deliver(bruno.transporte.myAddress(), sobre)
            Thread.sleep(400)
        }
        Thread.sleep(800)
        val despues = bruno.storage.loadRatchetStateJson(ana.peerId)!!
        println("F2 el ratchet PERSISTIDO de Bruno cambio: ${antes != despues} (el de memoria si avanzo)")
        println("F2 sesion rota tras el paquete y sus reintentos: ${contacto(bruno, ana.peerId).sesionRota}")
        org.junit.Assert.assertTrue("el ratchet persistido avanza con la memoria", antes != despues)
        org.junit.Assert.assertFalse("la sesion no se marca rota", contacto(bruno, ana.peerId).sesionRota)
        val texto = es.secureaudit.p2pmsg.protocol.TextPayload.encode("y ahora?")
        LoopbackNetwork.deliver(
            bruno.transporte.myAddress(),
            enviarCargaCruda(ana, bruno, plano(0x01, texto.size, texto)),
        )
        Thread.sleep(1500)
        println("F2 la sesion seguia viva: ${mensajes(bruno, ana.peerId).any { it.body == "y ahora?" }}")
        org.junit.Assert.assertTrue(mensajes(bruno, ana.peerId).any { it.body == "y ahora?" })
    }
}
