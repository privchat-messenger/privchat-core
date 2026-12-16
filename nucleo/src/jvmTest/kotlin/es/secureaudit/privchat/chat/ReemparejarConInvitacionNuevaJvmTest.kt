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
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.Collections

/**
 * 2.23.1 (A, D, E): una conversación rota, recuperada.
 *
 * El caso real del 26-10-2026: Ana invitó a Bruno hace más de
 * 28 días, con cuatro rotaciones de las prekeys de Ana de por medio, y la sesión
 * está rota en Ana. «Rehacer la sesión» no sirve desde Bruno (su invitación
 * guardada está caducada, o su generación de prekeys ya no existe en Ana: las
 * pruebas de [RehacerOlgaDiagnosticoJvmTest]). Con la 2.23.1, quien escanea una
 * invitación NUEVA del otro rehace la sesión con ella, sin perder el historial, la
 * cola ni la verificación, y en cualquiera de los dos sentidos.
 */
class ReemparejarConInvitacionNuevaJvmTest {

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
            otps[hex(par.publicKey)] = par.jcaPrivate
            return par.publicKey
        }
        @Synchronized override fun otpPrivada(publica: ByteArray) = otps[hex(publica)]
        @Synchronized override fun consumirOtp(publica: ByteArray) { otps.remove(hex(publica)) }
        @Synchronized fun otpsVivas() = otps.size
        override fun mantenimiento(ahoraMs: Long) = false
        override fun rotarAhora(): Boolean { rotar(); return true }
        override fun olvidarClaves() {}
        private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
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
        // Esta clase prueba el camino manual (la invitacion nueva); la cura automatica de la 2.24.0 se apaga aqui.
        private fun crear() = ChatEngine(identity, prekeys, storage, espia, "", File(raiz, "att_$etiqueta"), ByteArray(32) { 1 }).also { it.curacionAutomatica = false; it.start() }
        fun reiniciar() {
            engine.close(); storage = abrir(); engine = crear()
        }
        fun cerrar() { runCatching { engine.close() }; runCatching { storage.close() } }
    }

    private val nodos = mutableListOf<Nodo>()
    private fun nodo(e: String) = Nodo(e).also { nodos.add(it) }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-reemparejar").toFile()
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
    private fun tiene(n: Nodo, de: Nodo, t: String) = n.engine.state.value.messages(de.peerId).any { it.body == t }
    private fun confirmado(n: Nodo, a: Nodo, t: String) =
        n.engine.state.value.messages(a.peerId).any { it.body == t && it.outgoing && it.state == MessageState.ACKED }
    private fun contacto(n: Nodo, de: Nodo) = n.engine.state.value.contacts.first { it.peerId == de.peerId }

    /**
     * Ana invita «Olga», Bruno la usa, hablan, Ana verifica a Bruno y Bruno a Ana.
     * Luego el paso del tiempo: la invitación que Bruno guardó pasa a tener 30 días
     * (una generación de Ana de entonces, firmada por su identidad) y Ana rota sus
     * prekeys cuatro veces. Y la sesión, rota en Ana como la dejaba H1.
     */
    private fun carolDeHaceUnMes(): Pair<Nodo, Nodo> {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        bruno.engine.addContactFromInvitation(ana.engine.createInvitation("Olga"), "Daniel")
        bruno.engine.sendText(ana.peerId, "hola")
        assertTrue(llega { lee(ana, bruno, "hola") })
        ana.engine.sendText(bruno.peerId, "hola a ti")
        assertTrue(llega { lee(bruno, ana, "hola a ti") })
        ana.engine.setVerified(bruno.peerId, true)
        bruno.engine.setVerified(ana.peerId, true)
        Thread.sleep(500)
        val vieja = PrekeyBundle.generate(ana.identity, numOneTime = 0, ahoraMs = ahoraMs() - 30L * 86_400_000)
        val inviteId = ana.storage.listInvitations().first { it.label == "Olga" }.inviteId
        bruno.storage.setPeerBundle(ana.peerId, Invitation.encode(inviteId, ana.direccion, "", vieja.bundle))
        repeat(4) { ana.prekeys.rotar() }
        val ajeno = nodo("ajeno")
        ajeno.engine.addContactFromInvitation(ana.engine.createInvitation("x"), "X")
        ana.storage.saveRatchetState(bruno.peerId, ajeno.storage.loadRatchetStateJson(ana.peerId)!!)
        ana.reiniciar()
        ana.espia.listen { ana.engine.onWire(it) }
        // Lo de Bruno ya no se lee en Ana: la sesión está rota de verdad.
        bruno.engine.sendText(ana.peerId, "saludo")
        Thread.sleep(1_500)
        assertFalse("la sesión no quedó rota", lee(ana, bruno, "saludo"))
        // La invitación guardada caducó (en la 2.24.0 «Rehacer» pediría el paquete fresco por C-3;
        // aquí lo que se prueba es el camino de la invitación nueva de la 2.23.1).
        assertTrue(runCatching { Invitation.decode(bruno.storage.peerBundle(ana.peerId)!!) }.isFailure)
        return ana to bruno
    }

    /** Lo que se exige tras recuperar: los dos se leen, nada se perdió, sigue verificado. */
    private fun comprobarRecuperada(ana: Nodo, bruno: Nodo, etiqueta: String) {
        // La cola recifrada (fallo 79): el «saludo» que Ana no pudo leer llega.
        assertTrue("$etiqueta: Ana no recibió lo que Bruno tenía en cola", llega { lee(ana, bruno, "saludo") })
        bruno.engine.sendText(ana.peerId, "Holi $etiqueta")
        assertTrue("$etiqueta: Ana no lee a Bruno", llega { lee(ana, bruno, "Holi $etiqueta") })
        ana.engine.sendText(bruno.peerId, "te leo $etiqueta")
        assertTrue("$etiqueta: Bruno no lee a Ana", llega { lee(bruno, ana, "te leo $etiqueta") })
        assertTrue("$etiqueta: lo de Ana no se confirmó", llega { confirmado(ana, bruno, "te leo $etiqueta") })
        assertTrue("$etiqueta: lo de Bruno no se confirmó", llega { confirmado(bruno, ana, "Holi $etiqueta") })
        // Y otra vuelta, para que la sesión dé varios pasos DH.
        bruno.engine.sendText(ana.peerId, "otra $etiqueta")
        assertTrue(llega { lee(ana, bruno, "otra $etiqueta") })
        ana.engine.sendText(bruno.peerId, "y otra $etiqueta")
        assertTrue(llega { lee(bruno, ana, "y otra $etiqueta") })
        // El historial de antes sigue en los dos.
        assertTrue(tiene(ana, bruno, "hola") && tiene(ana, bruno, "hola a ti"))
        assertTrue(tiene(bruno, ana, "hola") && tiene(bruno, ana, "hola a ti"))
        // La verificación y los nombres, intactos; sin banda de sesión rota.
        assertTrue("$etiqueta: Ana perdió la verificación", contacto(ana, bruno).verified)
        assertTrue("$etiqueta: Bruno perdió la verificación", contacto(bruno, ana).verified)
        assertEquals("Olga", contacto(ana, bruno).name)
        assertEquals("Daniel", contacto(bruno, ana).name)
        assertTrue("$etiqueta: sigue la banda en Ana", llega(5_000) { !contacto(ana, bruno).sesionRota })
        assertFalse(contacto(bruno, ana).sesionRota)
        // Un solo contacto en cada lado.
        assertEquals(1, ana.engine.state.value.contacts.count { it.peerId == bruno.peerId })
        assertEquals(1, bruno.engine.state.value.contacts.count { it.peerId == ana.peerId })
    }

    /** El caso de Olga: Ana (que invitó) hace una invitación nueva y Bruno la añade. */
    @Test
    fun brunoAnadeLaInvitacionNuevaDeAnaYLaConversacionVuelve() {
        val (ana, bruno) = carolDeHaceUnMes()
        val nueva = ana.engine.createInvitation("Olga otra vez")
        val r = bruno.engine.anadirOReemparejar(nueva, "lo que sea")
        assertTrue("no se tomó como rehacer: $r", r is ChatEngine.ResultadoAnadir.Rehecha)
        comprobarRecuperada(ana, bruno, "A")
        // La invitación nueva quedó usada por Bruno y no creó a nadie más.
        assertEquals(1, ana.storage.listInvitations().first { it.label == "Olga otra vez" }.useCount)
        // Y Bruno guardó la nueva: su próximo «Rehacer» ya no está caducado.
        assertTrue(bruno.engine.rehacerSesion(ana.peerId))
        bruno.engine.sendText(ana.peerId, "tras rehacer")
        assertTrue(llega { lee(ana, bruno, "tras rehacer") })
    }

    /** El otro sentido: Bruno (que fue invitado) hace la invitación y Ana la añade. */
    @Test
    fun anaAnadeLaInvitacionNuevaDeBrunoYLaConversacionVuelve() {
        val (ana, bruno) = carolDeHaceUnMes()
        assertFalse("Ana no debería poder rehacer: no guarda invitación de Bruno", ana.engine.puedoRehacerSesion(bruno.peerId))
        val nueva = bruno.engine.createInvitation("Daniel otra vez")
        val r = ana.engine.anadirOReemparejar(nueva, "")
        assertTrue("no se tomó como rehacer: $r", r is ChatEngine.ResultadoAnadir.Rehecha)
        comprobarRecuperada(ana, bruno, "B")
        // Ahora Ana sí guarda una invitación de Bruno: puede rehacer ella.
        assertTrue(ana.engine.puedoRehacerSesion(bruno.peerId))
    }

    /** Con el QR compacto (el enlace https://privchat.wiki/i#…): las claves se piden por el onion. */
    @Test
    fun conLaInvitacionCompactaTambienSeRecupera() {
        val (ana, bruno) = carolDeHaceUnMes()
        ana.engine.createInvitation("Olga compacta")
        val inv = ana.storage.listInvitations().first { it.label == "Olga compacta" }
        val compacta = ana.engine.invitationQrPayload(inv.inviteId)
        val r = bruno.engine.anadirOReemparejar(compacta, "")
        assertTrue("no se tomó como rehacer: $r", r is ChatEngine.ResultadoAnadir.Rehecha || r is ChatEngine.ResultadoAnadir.Rehaciendo)
        comprobarRecuperada(ana, bruno, "C")
    }

    /** Escanear dos veces la misma invitación nueva no la vuelve a romper (la OTP ya se gastó). */
    @Test
    fun escanearDosVecesLaMismaInvitacionNoRompeNada() {
        val (ana, bruno) = carolDeHaceUnMes()
        val nueva = ana.engine.createInvitation("Olga otra vez")
        assertTrue(bruno.engine.anadirOReemparejar(nueva, "") is ChatEngine.ResultadoAnadir.Rehecha)
        comprobarRecuperada(ana, bruno, "1")
        assertTrue(bruno.engine.anadirOReemparejar(nueva, "") is ChatEngine.ResultadoAnadir.Rehecha)
        bruno.engine.sendText(ana.peerId, "segunda vez")
        assertTrue("la segunda vez rompió la sesión", llega { lee(ana, bruno, "segunda vez") })
        ana.engine.sendText(bruno.peerId, "vale")
        assertTrue(llega { lee(bruno, ana, "vale") })
    }

    /** Una invitación de OTRA identidad no toca al contacto: es un contacto nuevo, como siempre. */
    @Test
    fun laInvitacionDeOtraIdentidadNoTocaLaSesion() {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        bruno.engine.addContactFromInvitation(ana.engine.createInvitation("Olga"), "Daniel")
        bruno.engine.sendText(ana.peerId, "hola")
        assertTrue(llega { lee(ana, bruno, "hola") })
        val mallory = nodo("mallory")
        val r = bruno.engine.anadirOReemparejar(mallory.engine.createInvitation("x"), "Mallory")
        assertTrue(r is ChatEngine.ResultadoAnadir.Nuevo && r.peerId == mallory.peerId)
        bruno.engine.sendText(ana.peerId, "sigo")
        assertTrue(llega { lee(ana, bruno, "sigo") })
        ana.engine.sendText(bruno.peerId, "y yo")
        assertTrue(llega { lee(bruno, ana, "y yo") })
    }

    /** El camino interno (grupos, Buzón) sigue dando «ya existe» y no rehace nada. */
    @Test
    fun addContactFromInvitationSigueDiciendoYaExiste() {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        bruno.engine.addContactFromInvitation(ana.engine.createInvitation("Olga"), "Daniel")
        bruno.engine.sendText(ana.peerId, "hola")
        assertTrue(llega { lee(ana, bruno, "hola") })
        try {
            bruno.engine.addContactFromInvitation(ana.engine.createInvitation("otra"), "")
            fail("debía decir ya existe")
        } catch (e: Invitation.InvalidInvitation) {
            assertEquals(Invitation.MotivoInvitacionInvalida.YA_EXISTE, e.motivo)
        }
    }

    /**
     * E: el sondeo a la candidata se reintenta. Bruno rehace con la invitación nueva
     * y se va justo después de entregar el apretón: el sondeo de Ana no llega. Al
     * volver Bruno, el reintento lo entrega y la conversación vuelve sola, sin que
     * nadie escriba nada nuevo.
     */
    @Test
    fun elSondeoSeReintentaHastaQueLlega() {
        val (ana, bruno) = carolDeHaceUnMes()
        val nueva = ana.engine.createInvitation("Olga otra vez")
        // Bruno solo recibe a ratos: se apaga en cuanto rehace.
        LoopbackNetwork.unregister(bruno.direccion)
        assertTrue(bruno.engine.anadirOReemparejar(nueva, "") is ChatEngine.ResultadoAnadir.Rehecha)
        assertTrue("el sondeo no quedó pendiente", llega { ana.engine.sondeoPendienteDe(bruno.peerId) != null })
        bruno.espia.listen { bruno.engine.onWire(it) }
        // El tick de la cola (con el plazo vencido: el primer reintento es a los 30 s).
        assertTrue("el sondeo no se reintentó", llega(45_000) { ana.engine.processRetryTick(bruno.peerId); ana.engine.sondeoPendienteDe(bruno.peerId) == null })
        ana.engine.sendText(bruno.peerId, "ya te leo")
        assertTrue("Bruno no lee a Ana tras el sondeo reintentado", llega { lee(bruno, ana, "ya te leo") })
    }
}
