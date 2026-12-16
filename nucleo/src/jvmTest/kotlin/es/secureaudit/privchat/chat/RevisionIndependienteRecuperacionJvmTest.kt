package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.Registro
import es.secureaudit.p2pmsg.SumideroConsola
import es.secureaudit.p2pmsg.crypto.AlmacenPrekeys
import es.secureaudit.p2pmsg.crypto.ClavePrivadaX25519
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.Invitation
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.AtiendeInvitaciones
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.p2pmsg.transport.Transport
import es.secureaudit.p2pmsg.transport.TransporteInvitaciones
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.Collections

/**
 * Revisión independiente del diseño de la recuperación invisible
 * (docs/revision-recuperacion-invisible.md, §1.5). Como en
 * `RevisionIndependienteAtribucionJvmTest`: cada prueba **demuestra algo tal
 * como está hoy el código** (2.23.1) y dice qué aserción se invierte cuando
 * la 2.24.0 lo arregle. No toca ninguna prueba existente.
 *
 * Papeles: **Ana invitó**, **Bruno usó la invitación** y guarda `peer_bundle`
 * (es quien puede pulsar «Rehacer la sesión»).
 */
class RevisionIndependienteRecuperacionJvmTest {

    private lateinit var raiz: File

    /** Transporte de Bruno que apunta cada `PCIF` que manda y lo que le contestan. */
    private class Espia(private val dentro: LoopbackTransport) :
        Transport by dentro, TransporteInvitaciones by dentro, AtiendeInvitaciones by dentro {
        class Peticion(val onion: String, val respuestaBytes: ByteArray?, val invitacion: ByteArray?)
        val peticiones: MutableList<Peticion> = Collections.synchronizedList(mutableListOf())
        override fun invitationFetch(onion: String, request: ByteArray): ByteArray? {
            val respuesta = dentro.invitationFetch(onion, request)
            val invitacion = respuesta?.let { runCatching { Invitation.decodeRespuesta(it) }.getOrNull() }
            peticiones.add(Peticion(onion, respuesta, invitacion))
            return respuesta
        }
    }

    /** Prekeys que rotan como `PrekeyStore` (una generación nueva delante, cuatro como mucho). */
    private class PrekeysQueRotan(private val identity: IdentityKeyPair) : AlmacenPrekeys {
        private val gens = mutableListOf(PrekeyBundle.generate(identity, numOneTime = 0))
        private val otps = LinkedHashMap<String, ClavePrivadaX25519>()
        private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
        @Synchronized fun rotar() {
            gens.add(0, PrekeyBundle.generate(identity, numOneTime = 0))
            while (gens.size > 4) gens.removeAt(gens.size - 1)
        }
        @Synchronized override fun vigente() = gens.first()
        @Synchronized override fun generaciones() = gens.toList()
        @Synchronized override fun nuevaOtp(inviteId: String): ByteArray {
            val par = CryptoPrimitives.generateX25519()
            otps[hex(par.publicKey)] = par.jcaPrivate
            return par.publicKey
        }
        @Synchronized override fun otpPrivada(publica: ByteArray) = otps[hex(publica)]
        @Synchronized override fun consumirOtp(publica: ByteArray) { otps.remove(hex(publica)) }
        override fun mantenimiento(ahoraMs: Long) = false
        override fun rotarAhora(): Boolean { rotar(); return true }
        override fun olvidarClaves() {}
    }

    private inner class Nodo(val etiqueta: String) {
        val identity: IdentityKeyPair = IdentityKeyPair.generate()
        val prekeys = PrekeysQueRotan(identity)
        val direccion = "loopback://${identity.peerId}"
        val espia = Espia(LoopbackTransport(direccion))
        val storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave".toCharArray()))
        val engine = ChatEngine(identity, prekeys, storage, espia, "", File(raiz, "att_$etiqueta"), ByteArray(32) { 1 }).also { it.start() }
        val peerId: String get() = identity.peerId
        fun cerrar() { runCatching { engine.close() }; runCatching { storage.close() } }
    }

    private val nodos = mutableListOf<Nodo>()
    private fun nodo(e: String) = Nodo(e).also { nodos.add(it) }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-revision-recuperacion").toFile()
        Registro.sumidero = SumideroConsola(Registro.Nivel.INFO)
    }

    @After
    fun limpiar() {
        for (n in nodos) n.cerrar()
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
        Registro.sumidero = SumideroConsola(Registro.Nivel.AVISO)
    }

    private fun llega(ms: Long = 20_000, c: () -> Boolean): Boolean {
        val fin = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < fin) { if (c()) return true; Thread.sleep(100) }
        return c()
    }

    private fun lee(n: Nodo, de: Nodo, t: String) = n.engine.state.value.messages(de.peerId).any { it.body == t && !it.outgoing }

    private fun confirmado(n: Nodo, a: Nodo, t: String) =
        n.engine.state.value.messages(a.peerId).any { it.body == t && it.outgoing && it.state == MessageState.ACKED }

    private fun bandaRota(n: Nodo, con: Nodo): Boolean {
        n.engine.refresh()
        return n.engine.state.value.contacts.firstOrNull { it.peerId == con.peerId }?.sesionRota == true
    }

    private fun idNuevo() = CryptoPrimitives.randomBytes(16).joinToString("") { "%02x".format(it) }

    /** Ana invita, Bruno la usa, y hablan en los dos sentidos con confirmación. */
    private fun emparejados(): Pair<Nodo, Nodo> {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        bruno.engine.addContactFromInvitation(ana.engine.createInvitation("Bruno"), "Ana")
        bruno.engine.sendText(ana.peerId, "hola")
        assertTrue(llega { lee(ana, bruno, "hola") })
        ana.engine.sendText(bruno.peerId, "hola a ti")
        assertTrue(llega { lee(bruno, ana, "hola a ti") })
        assertTrue(llega { confirmado(ana, bruno, "hola a ti") })
        assertTrue(llega { confirmado(bruno, ana, "hola") })
        Thread.sleep(500)
        return ana to bruno
    }

    /**
     * Lo que hoy hace «Rehacer la sesión» con un contacto que ya se emparejó,
     * medido con los dos motores:
     *
     * (a) `rehacerSesion` pide la invitación fresca por `PCIF` (CE
     *     `invitacionFresca`) y Ana contesta **«no disponible»**: su
     *     `atenderPeticionInvitacion` solo sirve si `use_count == 0`, y el
     *     primer apretón de Bruno ya lo subió a 1 (`commitHandshake` →
     *     `markInvitationUsed`). Así que en producción se rehace SIEMPRE con la
     *     invitación guardada, por fresca que pudiera estar la del onion.
     *
     * (b) Si la generación de prekeys de esa invitación ya no está en Ana
     *     (cuatro rotaciones = más de 28 días, o `rotarAhora` tras restaurar
     *     una copia), `rehacerSesion` devuelve `true` igual, Bruno recifra su
     *     cola con una sesión que Ana no podrá derivar nunca, y la conversación
     *     **muere en los dos sentidos sin que salga la banda «sesión rota» en
     *     ninguno de los dos**: el apretón no descifra en Ana pero no cuenta
     *     (va a la identidad, sin prueba de origen, H2), y lo que Ana manda por
     *     la vieja ya ni abre la cabecera en Bruno (tiró sus claves de sobre al
     *     rehacer) y tampoco cuenta. Y Bruno sigue con `puedoRehacerSesion`
     *     en verdadero y la misma invitación vieja guardada: volvería a hacer lo
     *     mismo. Un rehacer automático contra el paquete guardado heredaría
     *     exactamente esto.
     *
     * Cuando la 2.24.0 sirva el paquete fresco al contacto que ya lo es (C-3) o
     * se lo haya dado por el ratchet (C-4): el `assertTrue(respuesta null)`
     * pasa a `assertFalse` y los dos `assertFalse(... lee ...)` del final pasan
     * a `assertTrue`. Las dos aserciones de «sin banda» se quedan: con la
     * sesión curada tampoco tiene que haber banda.
     */
    @Test
    fun rehacerContraUnaGeneracionRetiradaMataLaConversacionSinBandaYLaFrescaNuncaSeSirve() {
        val (ana, bruno) = emparejados()
        val inviteId = bruno.storage.peerInviteId(ana.peerId)!!
        assertTrue("Ana debería tener la invitación como usada", (ana.storage.invitation(inviteId)?.useCount ?: 0) >= 1)

        // (a) Rehacer con todo sano: la fresca se pide y no se sirve.
        assertTrue(bruno.engine.rehacerSesion(ana.peerId))
        val pedidas = bruno.espia.peticiones.filter { it.onion == ana.direccion }
        assertTrue("Bruno no pidió la invitación fresca a Ana", pedidas.isNotEmpty())
        val ultima = pedidas.last()
        assertTrue("Ana no contestó al PCIF (sin respuesta)", ultima.respuestaBytes != null)
        // 2.23.1: «no disponible». Arreglado en la 2.24.0 (C-3): se sirve el paquete fresco al contacto.
        assertFalse("Ana no sirvió el paquete fresco (C-3) a un contacto ya emparejado", ultima.invitacion == null)
        // Y aun así la sesión se cura, porque la generación guardada sigue viva en Ana.
        bruno.engine.sendText(ana.peerId, "tras rehacer con la guardada")
        assertTrue(llega { lee(ana, bruno, "tras rehacer con la guardada") })
        ana.engine.sendText(bruno.peerId, "te leo")
        assertTrue(llega { lee(bruno, ana, "te leo") })
        Thread.sleep(500)

        // (b) Ana rota cuatro veces (más de 28 días): la generación de la invitación guardada ya no existe.
        repeat(4) { ana.prekeys.rotar() }
        assertTrue("puedoRehacerSesion", bruno.engine.puedoRehacerSesion(ana.peerId))
        assertTrue("rehacerSesion devolvió false", bruno.engine.rehacerSesion(ana.peerId))
        val idBruno = idNuevo()
        bruno.engine.sendText(ana.peerId, "¿me lees?", msgId = idBruno)
        val anaLee = llega(6_000) { lee(ana, bruno, "¿me lees?") }
        ana.engine.sendText(bruno.peerId, "¿y tú a mí?")
        val brunoLee = llega(6_000) { lee(bruno, ana, "¿y tú a mí?") }
        // Tres entregas de lo de Bruno (el plazo del ACK vencido, como tres ticks del servicio).
        val ahora = System.currentTimeMillis() / 1000.0
        repeat(3) {
            bruno.storage.debugSeedTimes(idBruno, ahora - 60, ahora - 1)
            bruno.engine.processRetryTick(ana.peerId)
            Thread.sleep(300)
        }
        ana.engine.processRetryTick(bruno.peerId)
        Thread.sleep(1_000)
        val bandaAna = bandaRota(ana, bruno)
        val bandaBruno = bandaRota(bruno, ana)
        val fallosAna = ana.storage.listContacts().first { it.peerId == bruno.peerId }.fallosSesion
        val fallosBruno = bruno.storage.listContacts().first { it.peerId == ana.peerId }.fallosSesion
        System.err.println(
            "RESULTADO revisión: PCIF servido=${ultima.invitacion != null}; tras rotar 4 veces y rehacer: " +
                "Ana lee=$anaLee Bruno lee=$brunoLee banda en Ana=$bandaAna (fallos=$fallosAna) banda en Bruno=$bandaBruno (fallos=$fallosBruno) " +
                "candidatas en Ana=${ana.storage.candidatas(bruno.peerId).size} puedoRehacer(Bruno)=${bruno.engine.puedoRehacerSesion(ana.peerId)}",
        )
        // 2.23.1: muerta en los dos sentidos. Arreglado en la 2.24.0 (paquete fresco por C-3 y la sesión anterior en lectura).
        assertTrue("Ana no leyó a Bruno tras rehacer con el paquete fresco", anaLee)
        assertTrue("Bruno no leyó a Ana tras rehacer con el paquete fresco", brunoLee)
        // Y ninguno de los dos lo sabe. Estas dos se quedan tal cual cuando se arregle.
        assertFalse("a Ana le salió la banda", bandaAna)
        assertFalse("a Bruno le salió la banda", bandaBruno)
        assertTrue("Bruno volvería a rehacer con la misma invitación vieja", bruno.engine.puedoRehacerSesion(ana.peerId))
    }
}
