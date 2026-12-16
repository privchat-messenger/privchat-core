package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.Envelope
import es.secureaudit.p2pmsg.protocol.Invitation
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.p2pmsg.transport.Transport
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Revisión independiente de la atribución de sobres (docs/revision-atribucion-sobres.md).
 *
 * Cada prueba **demuestra un agujero tal como está hoy el código**: pasa
 * mientras el agujero exista. Cuando se arregle, la aserción final de cada
 * una hay que invertirla (está dicho en cada prueba cuál).
 *
 * No toca ninguna prueba existente; usa el mismo andamiaje que
 * ApretonRehacerSesionJvmTest (motores reales, almacén JDBC, Loopback).
 */
class RevisionIndependienteAtribucionJvmTest {

    private class TransporteEspia(private val interior: LoopbackTransport) : Transport {
        val intentos = CopyOnWriteArrayList<ByteArray>()
        override fun listen(onMessage: (ByteArray) -> Unit) = interior.listen(onMessage)
        override fun send(address: String, data: ByteArray): Boolean {
            intentos.add(data.copyOf())
            return interior.send(address, data)
        }
        override fun myAddress(): String = interior.myAddress()
    }

    private lateinit var raiz: File

    private inner class Nodo(val etiqueta: String) {
        val identity: IdentityKeyPair = IdentityKeyPair.generate()
        val prekeys = PrekeyBundle.generate(identity)
        val espia = TransporteEspia(LoopbackTransport("loopback://${identity.peerId}"))
        val storage: SecureStorage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        val engine: ChatEngine = ChatEngine(
            identity = identity,
            prekeys = prekeys,
            storage = storage,
            transport = espia,
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also { it.start() }
        val peerId: String get() = identity.peerId
        fun cerrar() {
            runCatching { engine.close() }
            runCatching { storage.close() }
        }
    }

    private val nodos = mutableListOf<Nodo>()
    private fun nodo(etiqueta: String): Nodo = Nodo(etiqueta).also { nodos.add(it) }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-revision-atribucion").toFile()
    }

    @After
    fun limpiar() {
        for (n in nodos) n.cerrar()
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, ms: Long = 20_000, condicion: () -> Boolean): Boolean {
        val limite = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return true
            Thread.sleep(100)
        }
        return condicion()
    }

    private fun exige(descripcion: String, condicion: () -> Boolean) =
        assertTrue("tiempo agotado esperando: $descripcion", espera(descripcion, condicion = condicion))

    private fun mensajes(n: Nodo, peer: String) = n.engine.state.value.messages(peer)

    /** Ana invita, Bruno acepta: Bruno guarda la invitación y es quien puede rehacer. */
    private fun emparejados(): Pair<Nodo, Nodo> {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        bruno.engine.addContactFromInvitation(ana.engine.createInvitation("ana"), "Ana")
        bruno.engine.sendText(ana.peerId, "hola")
        exige("el saludo llega a Ana") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }
        ana.engine.sendText(bruno.peerId, "hola a ti")
        exige("la respuesta llega a Bruno") { mensajes(bruno, ana.peerId).any { it.body == "hola a ti" } }
        Thread.sleep(300)
        return ana to bruno
    }

    /**
     * H1 por el camino más corto: el apretón de rehacer es un DUMMY, y los
     * DUMMY no se apuntan en `received_envelopes`. Repetirlo **un minuto
     * después**, sin esperar a que caduquen huellas, devuelve la sesión de Ana
     * al estado inicial de ese apretón y la conversación ya sana se rompe.
     *
     * Al arreglarlo: el último `assertFalse` pasa a `assertTrue`.
     */
    @Test
    fun repetirElApretonDeRehacerRompeUnaSesionYaSana() {
        val (ana, bruno) = emparejados()
        val antes = bruno.espia.intentos.size
        assertTrue(bruno.engine.rehacerSesion(ana.peerId))
        exige("sale el apretón") { bruno.espia.intentos.size > antes }
        val apreton = bruno.espia.intentos[antes].copyOf()

        // La sesión nueva funciona en los dos sentidos.
        ana.engine.sendText(bruno.peerId, "tras rehacer")
        exige("Bruno lee a Ana tras rehacer") { mensajes(bruno, ana.peerId).any { it.body == "tras rehacer" } }
        bruno.engine.sendText(ana.peerId, "y yo a ti")
        exige("Ana lee a Bruno tras rehacer") { mensajes(ana, bruno.peerId).any { it.body == "y yo a ti" } }
        Thread.sleep(300)

        // Un tercero que grabó el apretón (malla, Buzón, copia del aparato) lo repite.
        val estadoAntes = ana.storage.loadRatchetStateJson(bruno.peerId)
        ana.engine.onWire(apreton)
        val estadoDespues = ana.storage.loadRatchetStateJson(bruno.peerId)
        // 2.22.2 (arreglado, aserción invertida): la repetición ya no toca el ratchet de Ana.
        assertTrue("la repetición cambió el ratchet de Ana", estadoAntes == estadoDespues)

        bruno.engine.sendText(ana.peerId, "despues de la repeticion")
        val llega = espera("Ana lee lo siguiente de Bruno", 8_000) {
            mensajes(ana, bruno.peerId).any { it.body == "despues de la repeticion" }
        }
        // 2.22.2 (arreglado, aserción invertida): llega.
        assertTrue("la repetición del apretón rompió la sesión", llega)
    }

    /**
     * H3: quien tenga **cualquier** texto de invitación de Ana (el paquete de
     * prekeys es el mismo en todas) entra como contacto nuevo cambiando el
     * `invite_id` por uno inventado, aunque Ana haya revocado la invitación.
     *
     * Al arreglarlo: el último `assertTrue` pasa a `assertFalse`.
     */
    @Test
    fun inviteIdInventadoEntraAunqueLaInvitacionEsteRevocada() {
        val ana = nodo("ana")
        val eva = nodo("eva")
        val texto = ana.engine.createInvitation("para Bruno")
        val p = Invitation.decode(texto)
        ana.engine.revokeInvitation(p.inviteId)

        val inventado = CryptoPrimitives.randomBytes(Invitation.INVITE_ID_BYTES).joinToString("") { "%02x".format(it) }
        val falsa = Invitation.encode(inventado, p.address, p.suggestedName, p.bundle)
        eva.engine.addContactFromInvitation(falsa, "Ana")
        eva.engine.sendText(ana.peerId, "me cuelo")

        val entra = espera("Eva aparece como contacto de Ana", 10_000) {
            mensajes(ana, eva.peerId).any { it.body == "me cuelo" }
        }
        // 2.22.2 (arreglado, aserción invertida): no entra.
        assertFalse("con un invite_id inventado entró", entra)
    }

    /**
     * Premisa de H2: cualquiera que conozca la X25519 pública de identidad de
     * Ana (va en cada invitación suya) y el peer_id de Bruno fabrica el
     * cartel «sesión rota» con Bruno en el teléfono de Ana. No hace falta
     * tener nada de Bruno.
     *
     * Al arreglarlo (toque autenticado y fallos que solo cuenten con prueba
     * de origen): el `assertTrue` final pasa a `assertFalse`.
     */
    @Test
    fun unTerceroFabricaElCartelDeSesionRota() {
        val (ana, bruno) = emparejados()
        val x25519DeAna = ana.identity.publicBundle().x25519Public
        repeat(FALLOS_SESION_ROTA) {
            val ruido = CryptoPrimitives.randomBytes(69 + 12 + 1024 + 16)
            ana.engine.onWire(Envelope.seal(x25519DeAna, bruno.peerId, null, ruido))
        }
        val rota = espera("Ana ve rota la sesión con Bruno", 5_000) {
            ana.engine.state.value.contacts.firstOrNull { it.peerId == bruno.peerId }?.sesionRota == true
        }
        // 2.22.2 (arreglado, aserción invertida): el cartel no sale.
        assertFalse("un tercero fabricó el cartel", rota)
    }

    /**
     * Hueco nuevo de esta revisión: bloquear y luego borrar el contacto **pierde
     * el bloqueo** (vive en la fila de `contacts`), y la invitación sigue
     * «usada por él», así que su siguiente apretón lo vuelve a crear entero,
     * sin bloquear, y sus mensajes entran. Lo mismo conseguiría quien
     * repitiera un apretón suyo grabado.
     *
     * Al arreglarlo: el último `assertTrue` pasa a `assertFalse`.
     */
    @Test
    fun bloquearYBorrarNoImpideQueVuelva() {
        val (ana, bruno) = emparejados()
        ana.engine.setBloqueado(bruno.peerId, true)
        ana.engine.deleteContact(bruno.peerId)
        Thread.sleep(300)
        assertTrue(bruno.engine.rehacerSesion(ana.peerId))
        bruno.engine.sendText(ana.peerId, "he vuelto")
        val vuelve = espera("Bruno vuelve a escribir a Ana", 10_000) {
            mensajes(ana, bruno.peerId).any { it.body == "he vuelto" }
        }
        // 2.22.2 (arreglado, aserción invertida): no vuelve.
        assertFalse("el contacto borrado y bloqueado volvió", vuelve)
    }
}
