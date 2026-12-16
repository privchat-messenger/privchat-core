package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.Registro
import es.secureaudit.p2pmsg.SumideroConsola
import es.secureaudit.p2pmsg.comun.ahoraMs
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
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.Collections

/**
 * DIAGNÓSTICO (26-10-2026, noche): con la 2.22.2/2.23.0 en los dos teléfonos, la
 * conversación sigue rota tras «Rehacer la sesión». Estas
 * pruebas reproducen las causas encontradas en el código y FALLABAN con la 2.23.0:
 * cada una afirma lo que debería pasar (que la conversación vuelve). La causa 2 la
 * arregla la 2.23.1 (D: sin la regla del msg_id); la causa 1 la arregla la
 * 2.24.0 (C-3: el paquete fresco se sirve al contacto emparejado; C-4: el
 * paquete viaja por el ratchet), y sus dos pruebas dejan de ignorarse.
 *
 * Papeles: **Ana** (invitó), **Bruno**
 * (usó la invitación de Ana hace tiempo y es quien guarda `peer_bundle`, así que
 * es quien puede rehacer).
 *
 * Causas:
 * 1. **La invitación guardada envejece y nadie la renueva.** `rehacerSesion` pide
 *    primero la invitación fresca por `PCIF`, pero Ana NO sirve una invitación ya
 *    usada (`atenderPeticionInvitacion`: `useCount == 0`), así que Bruno usa SIEMPRE
 *    la que guardó al emparejarse. (a) Pasados 28 días `Invitation.decode` la
 *    rechaza por caducada y `rehacerSesion` devuelve false: no sale nada. (b) Antes
 *    de eso, si Ana ya rotó cuatro veces sus prekeys (una por semana), su
 *    generación ya no existe y el apretón no deriva en Ana: el rehacer sale,
 *    pero nada de lo que manda Bruno se puede leer.
 * 2. **La regla del msg_id envenena el registro de apretones.** Al rehacer, Bruno
 *    recifra su cola con la sesión nueva (fallo 79) y los mensajes CONSERVAN su id.
 *    Si el primero que Ana procesa por el apretón nuevo es uno que ya tenía (su
 *    ACK se había perdido: el caso «saludo»), la regla lo toma por un
 *    apretón viejo, lo anota como ADOPTADO sin adoptarlo y desde entonces todo lo
 *    que traiga ese apretón se descarta como «repetido», en silencio.
 */
class RehacerOlgaDiagnosticoJvmTest {

    private lateinit var raiz: File

    private class Espia(private val dentro: LoopbackTransport) :
        Transport by dentro, TransporteInvitaciones by dentro, AtiendeInvitaciones by dentro {
        val intentos: MutableList<Pair<String, ByteArray>> = Collections.synchronizedList(mutableListOf())
        override fun send(address: String, data: ByteArray): Boolean {
            intentos.add(address to data.copyOf())
            return dentro.send(address, data)
        }
        override fun enviarRelleno(address: String, data: ByteArray): Boolean = send(address, data)
    }

    /** Prekeys que rotan como `PrekeyStore` (una generación nueva delante, cuatro como mucho). */
    private class PrekeysQueRotan(private val identity: IdentityKeyPair) : AlmacenPrekeys {
        val gens = mutableListOf(PrekeyBundle.generate(identity, numOneTime = 0))
        private val otps = LinkedHashMap<String, ClavePrivadaX25519>()
        @Synchronized fun rotar() {
            gens.add(0, PrekeyBundle.generate(identity, numOneTime = 0))
            while (gens.size > 4) gens.removeAt(gens.size - 1)
        }
        @Synchronized override fun vigente() = gens.first()
        @Synchronized override fun generaciones() = gens.toList()
        @Synchronized override fun nuevaOtp(inviteId: String): ByteArray {
            val par = CryptoPrimitives.generateX25519()
            otps[par.publicKey.joinToString("") { "%02x".format(it) }] = par.jcaPrivate
            return par.publicKey
        }
        @Synchronized override fun otpPrivada(publica: ByteArray) = otps[publica.joinToString("") { "%02x".format(it) }]
        @Synchronized override fun consumirOtp(publica: ByteArray) { otps.remove(publica.joinToString("") { "%02x".format(it) }) }
        override fun mantenimiento(ahoraMs: Long) = false
        override fun rotarAhora(): Boolean { rotar(); return true }
        override fun olvidarClaves() {}
    }

    private inner class Nodo(val etiqueta: String) {
        val identity: IdentityKeyPair = IdentityKeyPair.generate()
        val prekeys = PrekeysQueRotan(identity)
        val direccion = "loopback://${identity.peerId}"
        val espia = Espia(LoopbackTransport(direccion))
        var storage = abrir()
        var engine = crear()
        val peerId: String get() = identity.peerId
        private fun abrir() = SecureStorage(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave".toCharArray()))
        private fun crear() = ChatEngine(identity, prekeys, storage, espia, "", File(raiz, "att_$etiqueta"), ByteArray(32) { 1 }).also { it.start() }
        fun reiniciar() {
            engine.close(); storage = abrir(); engine = crear()
        }
        fun cerrar() { runCatching { engine.close() }; runCatching { storage.close() } }
    }

    private val nodos = mutableListOf<Nodo>()
    private fun nodo(e: String) = Nodo(e).also { nodos.add(it) }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-olga").toFile()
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

    /** Ana invita «con nombre», Bruno (Olga) la usa, y hablan. */
    private fun emparejados(): Pair<Nodo, Nodo> {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        bruno.engine.addContactFromInvitation(ana.engine.createInvitation("Olga"), "Daniel")
        bruno.engine.sendText(ana.peerId, "hola")
        assertTrue(llega { lee(ana, bruno, "hola") })
        ana.engine.sendText(bruno.peerId, "hola a ti")
        assertTrue(llega { lee(bruno, ana, "hola a ti") })
        Thread.sleep(500)
        return ana to bruno
    }

    /** La sesión de Ana con Bruno, rota como la dejaba H1 (la sesión de un apretón viejo). */
    private fun romperEnAna(ana: Nodo, bruno: Nodo) {
        val ajeno = nodo("ajeno")
        ajeno.engine.addContactFromInvitation(ana.engine.createInvitation("x"), "X")
        ana.storage.saveRatchetState(bruno.peerId, ajeno.storage.loadRatchetStateJson(ana.peerId)!!)
        ana.reiniciar()
    }

    /**
     * Causa 1 (b): emparejados hace más de cuatro semanas (cuatro rotaciones de las
     * prekeys de Ana), sesión rota, Ana pide que la rehaga (toque) y Bruno rehace a
     * la vez. Lo nuevo de Bruno tiene que leerse en Ana, y lo de Ana en Bruno.
     */
    @Test
    fun rehacerTrasCuatroRotacionesDeLasPrekeysDelQueInvito() {
        val (ana, bruno) = emparejados()
        repeat(4) { ana.prekeys.rotar() }
        romperEnAna(ana, bruno)
        ana.engine.enviarToqueDeSesion(bruno.peerId)
        assertTrue("Bruno no pudo rehacer", bruno.engine.rehacerSesion(ana.peerId))
        bruno.engine.sendText(ana.peerId, "Holi")
        ana.engine.sendText(bruno.peerId, "no llega")
        val anaLee = llega { lee(ana, bruno, "Holi") }
        val brunoLee = llega(5_000) { lee(bruno, ana, "no llega") }
        System.err.println("RESULTADO rotaciones: Ana lee a Bruno=$anaLee, Bruno lee a Ana=$brunoLee")
        assertTrue("Ana no lee lo nuevo de Bruno tras rehacer (sus prekeys de entonces ya no existen)", anaLee)
        assertTrue("Bruno no lee a Ana tras rehacer", brunoLee)
    }

    /**
     * Causa 1 (a): la invitación que Bruno guardó tiene más de 28 días. Se monta con
     * una generación de Ana de hace 30 días firmada por su identidad, exactamente
     * lo que Bruno tendría guardado.
     */
    @Test
    fun rehacerConLaInvitacionGuardadaDeHaceMasDe28Dias() {
        val (ana, bruno) = emparejados()
        val vieja = PrekeyBundle.generate(ana.identity, numOneTime = 0, ahoraMs = ahoraMs() - 30L * 86_400_000)
        val inviteId = ana.storage.listInvitations().first { it.label == "Olga" }.inviteId
        bruno.storage.setPeerBundle(ana.peerId, Invitation.encode(inviteId, ana.direccion, "", vieja.bundle))
        romperEnAna(ana, bruno)
        val rehecha = bruno.engine.rehacerSesion(ana.peerId)
        System.err.println("RESULTADO caducada: rehacerSesion=$rehecha")
        assertTrue("rehacerSesion devolvio false: la invitacion guardada esta caducada y la fresca no se sirve", rehecha)
    }

    /**
     * Causa 2: el «saludo». Bruno manda m1, Ana lo lee pero su ACK se pierde;
     * Bruno rehace con Ana fuera de alcance (el apretón y m1 recifrado se quedan sin
     * salir) y al volver Ana le llega PRIMERO m1. Después llegan el apretón y lo nuevo.
     */
    @Test
    fun unMensajeRecifradoQueAnaYaTeniaEnvenenaElApreton() {
        val (ana, bruno) = emparejados()
        LoopbackNetwork.unregister(bruno.direccion)
        bruno.engine.sendText(ana.peerId, "saludo")
        assertTrue(llega { lee(ana, bruno, "saludo") })
        Thread.sleep(500)
        bruno.espia.listen { bruno.engine.onWire(it) }
        LoopbackNetwork.unregister(ana.direccion)
        bruno.espia.intentos.clear()
        assertTrue(bruno.engine.rehacerSesion(ana.peerId))
        assertTrue("sin intentos de Bruno", llega { bruno.espia.intentos.count { it.first == ana.direccion } >= 2 })
        val salidos = bruno.espia.intentos.filter { it.first == ana.direccion }.map { it.second }
        // El primero es el apretón (relleno); el segundo, «saludo» recifrado.
        val apreton = salidos[0]
        val saludo = salidos[1]
        ana.espia.listen { ana.engine.onWire(it) }
        ana.engine.onWire(saludo)
        ana.engine.onWire(apreton)
        bruno.engine.sendText(ana.peerId, "Holi")
        val anaLee = llega { lee(ana, bruno, "Holi") }
        System.err.println("RESULTADO msg_id: Ana lee Holi=$anaLee")
        assertTrue("el «saludo» recifrado marco el apreton nuevo como adoptado y todo lo de Bruno se descarta", anaLee)
    }

    /** Control de la causa 2: con el apretón PRIMERO, lo mismo funciona. */
    @Test
    fun controlConElApretonPrimeroLaConversacionVuelve() {
        val (ana, bruno) = emparejados()
        LoopbackNetwork.unregister(bruno.direccion)
        bruno.engine.sendText(ana.peerId, "saludo")
        assertTrue(llega { lee(ana, bruno, "saludo") })
        Thread.sleep(500)
        bruno.espia.listen { bruno.engine.onWire(it) }
        LoopbackNetwork.unregister(ana.direccion)
        bruno.espia.intentos.clear()
        assertTrue(bruno.engine.rehacerSesion(ana.peerId))
        assertTrue(llega { bruno.espia.intentos.count { it.first == ana.direccion } >= 2 })
        val salidos = bruno.espia.intentos.filter { it.first == ana.direccion }.map { it.second }
        ana.espia.listen { ana.engine.onWire(it) }
        ana.engine.onWire(salidos[0])
        ana.engine.onWire(salidos[1])
        bruno.engine.sendText(ana.peerId, "Holi")
        assertTrue("con el apreton primero tampoco vuelve", llega { lee(ana, bruno, "Holi") })
    }
}
