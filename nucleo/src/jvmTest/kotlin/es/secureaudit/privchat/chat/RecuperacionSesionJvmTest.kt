package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Rehacer una sesión rota (docs/diseno-recuperacion-sesion.md).
 *
 * El caso que motiva todo esto se vio dos veces probando la mudanza de
 * teléfono: los dos extremos dejan de compartir el estado del ratchet y
 * **ninguno puede descifrar al otro**, con el mismo síntoma en los dos
 * móviles a la vez. Hasta la 1.24.0 eso era definitivo y silencioso.
 *
 * La divergencia se provoca escribiendo un estado ajeno en la base y
 * reiniciando el motor, que es lo que de verdad pasa al restaurar una copia
 * vieja. Lo que se comprueba es lo de siempre: que se detecta, que se dice y
 * que rehacerla devuelve la conversación **sin volver a emparejarse ni
 * volver a verificar la huella**.
 */
class RecuperacionSesionJvmTest {

    private lateinit var raiz: File

    /** Un teléfono: su identidad, su almacén y un motor que se puede
     * reiniciar encima de los dos, como haría cerrar y abrir la app. */
    private inner class Nodo(val etiqueta: String) {
        val identity: IdentityKeyPair = IdentityKeyPair.generate()
        val prekeys = PrekeyBundle.generate(identity)
        // var: cerrar el motor cierra su almacen, asi que reiniciar exige
        // reabrirlo, igual que hace la app al volver a arrancar.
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
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also {
            // Esta clase prueba el camino manual de siempre; la cura automatica de la 2.24.0 se apaga aqui.
            it.curacionAutomatica = false
            it.start()
        }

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
        raiz = Files.createTempDirectory("privchat-recuperacion").toFile()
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

    private fun contacto(n: Nodo, peer: String) =
        n.engine.state.value.contacts.first { it.peerId == peer }

    /** Ana invita, Bruno acepta: Bruno es quien guarda la invitación. */
    private fun emparejados(): Pair<Nodo, Nodo> {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        bruno.engine.addContactFromInvitation(ana.engine.createInvitation("ana"), "Ana")
        bruno.engine.sendText(ana.peerId, "hola")
        espera("el saludo llega a Ana") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }
        ana.engine.sendText(bruno.peerId, "hola a ti")
        espera("la respuesta llega a Bruno") { mensajes(bruno, ana.peerId).any { it.body == "hola a ti" } }
        return ana to bruno
    }

    /**
     * Deja el ratchet de [quien] hacia [peer] desfasado, que es lo que hace
     * una copia vieja restaurada encima: cuadra en formato y no en claves.
     */
    private fun romperSesion(quien: Nodo, peer: String) {
        val ajeno = nodo("intruso")
        ajeno.engine.addContactFromInvitation(quien.engine.createInvitation("x"), "X")
        val estadoAjeno = ajeno.storage.loadRatchetStateJson(quien.peerId)!!
        assertFalse(quien.storage.loadRatchetStateJson(peer) == estadoAjeno)
        quien.storage.saveRatchetState(peer, estadoAjeno)
        // El motor cachea las sesiones en memoria: hay que reiniciarlo para
        // que lea el estado desfasado, igual que hace abrir la app.
        quien.reiniciar()
    }

    @Test
    fun laSesionRotaSeDetectaYSeDice() {
        val (ana, bruno) = emparejados()
        romperSesion(bruno, ana.peerId)

        repeat(FALLOS_SESION_ROTA) { i -> ana.engine.sendText(bruno.peerId, "no puedes leerme $i") }
        espera("Bruno marca la sesion como rota") { contacto(bruno, ana.peerId).sesionRota }
        assertFalse(
            "y no ha llegado ninguno",
            mensajes(bruno, ana.peerId).any { it.body.startsWith("no puedes leerme") },
        )
        // Bruno tiene la invitacion de Ana: puede repararlo el mismo.
        assertTrue(contacto(bruno, ana.peerId).puedoRehacerSesion)
        // Ana no: a ella la invitaron, no invito.
        assertFalse(contacto(ana, bruno.peerId).puedoRehacerSesion)
    }

    /** Lo que importa: rehacerla devuelve la conversación en los dos sentidos. */
    @Test
    fun rehacerLaSesionDevuelveLaConversacion() {
        val (ana, bruno) = emparejados()
        romperSesion(bruno, ana.peerId)
        repeat(FALLOS_SESION_ROTA) { i -> ana.engine.sendText(bruno.peerId, "perdido $i") }
        espera("se detecta") { contacto(bruno, ana.peerId).sesionRota }

        assertTrue(bruno.engine.rehacerSesion(ana.peerId))

        // De Bruno a Ana: el primer sobre lleva el handshake y Ana lo adopta
        // sin que su dueña haga nada.
        bruno.engine.sendText(ana.peerId, "ya me lees?")
        espera("Ana lee a Bruno otra vez") { mensajes(ana, bruno.peerId).any { it.body == "ya me lees?" } }

        // Y de Ana a Bruno, que es el sentido que estaba roto.
        ana.engine.sendText(bruno.peerId, "te leo")
        espera("Bruno lee a Ana otra vez") { mensajes(bruno, ana.peerId).any { it.body == "te leo" } }
        espera("y la marca de rota se cae") { !contacto(bruno, ana.peerId).sesionRota }
    }

    /** La identidad no se toca: rehacer no es volver a emparejarse. */
    @Test
    fun rehacerNoCambiaLaIdentidadNiLaVerificacion() {
        val (ana, bruno) = emparejados()
        bruno.engine.setVerified(ana.peerId, true)
        val huellaAntes = contacto(bruno, ana.peerId).fingerprint

        romperSesion(bruno, ana.peerId)
        repeat(FALLOS_SESION_ROTA) { i -> ana.engine.sendText(bruno.peerId, "x$i") }
        espera("se detecta") { contacto(bruno, ana.peerId).sesionRota }
        assertTrue(bruno.engine.rehacerSesion(ana.peerId))

        val despues = contacto(bruno, ana.peerId)
        assertTrue("la verificacion se pierde al rehacer", despues.verified)
        assertEquals("la huella cambio al rehacer", huellaAntes, despues.fingerprint)
    }

    /** Sin invitación guardada no se puede: y se dice, no se finge. */
    @Test
    fun sinInvitacionGuardadaNoSePuedeRehacer() {
        val (ana, bruno) = emparejados()
        // Sin copia propia (ni invitacion guardada ni paquete por el ratchet).
        assertFalse(ana.engine.puedoRehacerSesion(bruno.peerId))
        // 2.24.0 (C-3): con el otro en linea, el paquete fresco se pide, se sirve y queda guardado (sin OTP).
        assertTrue(ana.engine.rehacerSesion(bruno.peerId))
        assertTrue("la copia fresca se guardo", ana.engine.puedoRehacerSesion(bruno.peerId))
    }
}
