package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.Registro
import es.secureaudit.p2pmsg.SumideroConsola
import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.crypto.RatchetState
import es.secureaudit.p2pmsg.crypto.X3DH
import es.secureaudit.p2pmsg.protocol.Envelope
import es.secureaudit.p2pmsg.protocol.HandshakeBlock
import es.secureaudit.p2pmsg.protocol.Invitation
import es.secureaudit.p2pmsg.protocol.Packet
import es.secureaudit.p2pmsg.protocol.TextPayload
import es.secureaudit.p2pmsg.protocol.conversationAad
import es.secureaudit.p2pmsg.protocol.encryptPacket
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
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.Collections

/**
 * Quién puede fabricar un sobre a nombre de quién, y qué consigue con ello
 * (docs/analisis-atribucion-sobres.md, 26-10-2026).
 *
 * Cada prueba intenta un ataque o una repetición de verdad, con dos motores
 * reales sobre el bus local y un tercero («Mallory») que solo tiene claves
 * públicas. Se escribieron contra la 2.22.1 describiendo los huecos tal como
 * eran (las de nombre `hueco_*`); en la 2.22.2 los huecos se cerraron, las
 * aserciones se INVIRTIERON y el nombre dice ahora lo que se garantiza. Al
 * lado de cada una, lo que pasaba en la 2.22.1.
 *
 * Reparto de papeles: Ana invita, Bruno usa la
 * invitación. Bruno guarda la invitación de Ana (`peer_bundle`) y es el
 * único que puede rehacer la sesión.
 */
class AtribucionSobresJvmTest {

    private lateinit var raiz: File

    /** Un transporte del bus local que guarda copia de todo lo que manda. */
    private class Espia(private val dentro: LoopbackTransport) :
        Transport by dentro, TransporteInvitaciones by dentro, AtiendeInvitaciones by dentro {
        val enviados: MutableList<Pair<String, ByteArray>> = Collections.synchronizedList(mutableListOf())

        override fun send(address: String, data: ByteArray): Boolean {
            enviados.add(address to data.copyOf())
            return dentro.send(address, data)
        }

        override fun enviarRelleno(address: String, data: ByteArray): Boolean = send(address, data)
    }

    private inner class Nodo(val etiqueta: String) {
        val identity: IdentityKeyPair = IdentityKeyPair.generate()
        val prekeys = PrekeyBundle.generate(identity)
        val storage: SecureStorage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        val direccion = "loopback://${identity.peerId}"
        val espia = Espia(LoopbackTransport(direccion))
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

    private fun nodo(etiqueta: String) = Nodo(etiqueta).also { nodos.add(it) }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-atribucion").toFile()
        // Con INFO: lo que se documenta es lo que el motor dice que hace.
        Registro.sumidero = SumideroConsola(Registro.Nivel.INFO)
    }

    @After
    fun limpiar() {
        for (n in nodos) n.cerrar()
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
        Registro.sumidero = SumideroConsola(Registro.Nivel.AVISO)
    }

    private fun espera(descripcion: String, limiteMs: Long = 20_000, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + limiteMs
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    /** Espera un rato fijo y devuelve si la condicion llego a cumplirse. */
    private fun llega(limiteMs: Long = 4_000, condicion: () -> Boolean): Boolean {
        val limite = System.currentTimeMillis() + limiteMs
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return true
            Thread.sleep(100)
        }
        return condicion()
    }

    private fun lee(n: Nodo, de: Nodo, texto: String) =
        n.engine.state.value.messages(de.peerId).any { it.body == texto && !it.outgoing }

    private fun contacto(n: Nodo, peer: String) = n.engine.state.value.contacts.first { it.peerId == peer }

    private fun confirmado(n: Nodo, a: Nodo, texto: String) =
        n.engine.state.value.messages(a.peerId).any { it.body == texto && it.outgoing && it.state == MessageState.ACKED }

    private var textoInvitacionAna = ""

    /** Ana invita, Bruno acepta, y hablan hasta que los dos han confirmado algo. */
    private fun emparejados(): Pair<Nodo, Nodo> {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        textoInvitacionAna = ana.engine.createInvitation("bruno")
        bruno.engine.addContactFromInvitation(textoInvitacionAna, "Ana")
        conversar(ana, bruno, "inicio")
        return ana to bruno
    }

    /** Un ida y vuelta completo, con sus ACK. Cada vuelta da un paso DH en cada lado. */
    private fun conversar(ana: Nodo, bruno: Nodo, etiqueta: String) {
        bruno.engine.sendText(ana.peerId, "b-$etiqueta")
        espera("Ana lee b-$etiqueta") { lee(ana, bruno, "b-$etiqueta") }
        ana.engine.sendText(bruno.peerId, "a-$etiqueta")
        espera("Bruno lee a-$etiqueta") { lee(bruno, ana, "a-$etiqueta") }
        espera("Bruno ve confirmado b-$etiqueta") { confirmado(bruno, ana, "b-$etiqueta") }
        espera("Ana ve confirmado a-$etiqueta") { confirmado(ana, bruno, "a-$etiqueta") }
    }

    private fun claveIdentidadDe(n: Nodo): ByteArray = n.identity.publicBundle().x25519Public

    /**
     * (1) Mallory solo conoce la X25519 de Ana (va en su invitación) y el
     * peer_id de Bruno. Sella tres sobres a la identidad de Ana diciendo
     * «soy Bruno», con ruido dentro: exactamente un toque de sesión.
     */
    @Test
    fun unTerceroYaNoPoneLaBandaANombreDeOtro() {
        val (ana, bruno) = emparejados()
        assertFalse(contacto(ana, bruno.peerId).sesionRota)
        repeat(FALLOS_SESION_ROTA) {
            val sobre = Envelope.seal(claveIdentidadDe(ana), bruno.peerId, null, CryptoPrimitives.randomBytes(1100))
            assertTrue(LoopbackNetwork.deliver(ana.direccion, sobre))
        }
        // 2.22.1: la banda «No se puede leer lo que te manda» salía en el chat
        // de Bruno sin que Bruno hubiera mandado nada. 2.22.2: no prueba quién
        // lo manda, así que no cuenta.
        assertFalse("un tercero puso la banda", llega(3_000) { contacto(ana, bruno.peerId).sesionRota })
        conversar(ana, bruno, "tras-el-ruido")
    }

    /**
     * (2) Mallory intenta hacerse pasar por Bruno con un apretón PQXDH que
     * lleva las claves PÚBLICAS de Bruno pero calculado con su propia
     * privada. DH1 = DH(IK_Bruno, SPK_Ana) no le sale, así que la raíz no
     * cuadra y el primer paquete no descifra.
     */
    @Test
    fun unApretonFalsoNoSuplantaNiCambiaLaSesion() {
        val (ana, bruno) = emparejados()
        val mallory = IdentityKeyPair.generate()
        val bundleAna = Invitation.decode(textoInvitacionAna)
        val (secretos, inicial) = X3DH.initiate(mallory, bundleAna.bundle)
        val ratchet = RatchetState.initSender(secretos, bundleAna.bundle.signedPrekeyPublic)
        val paquete = Packet.newMessage(TextPayload.encode("soy Bruno, de verdad"))
        val sesion = encryptPacket(ratchet, paquete, conversationAad(bruno.peerId, ana.peerId))
        val pubBruno = bruno.identity.publicBundle()
        val apreton = HandshakeBlock(
            senderEd25519 = pubBruno.ed25519Public,
            senderMlDsa = pubBruno.mlDsaPublic,
            senderX25519 = pubBruno.x25519Public,
            ephemeralPublic = inicial.senderEphemeralPublic,
            usedOneTimePrekey = null,
            senderAddress = "loopback://mallory",
            inviteId = bundleAna.inviteId,
            kemCiphertext = inicial.kemCiphertext,
        )
        val sobre = Envelope.seal(claveIdentidadDe(ana), bruno.peerId, apreton, sesion)
        assertTrue(LoopbackNetwork.deliver(ana.direccion, sobre))
        assertFalse("el mensaje falso no se muestra", llega { lee(ana, bruno, "soy Bruno, de verdad") })
        // La direccion de Bruno no se ha cambiado por la de Mallory, y la
        // sesion buena sigue: lo siguiente de Bruno se lee.
        assertEquals(bruno.direccion, contacto(ana, bruno.peerId).address)
        conversar(ana, bruno, "tras-el-falso")
    }

    /**
     * (3) EL CASO DE OLGA. Bruno rehace la sesión; su apretón (un relleno con
     * el bloque de handshake) y su primer mensaje viajan sellados a la
     * identidad con el handshake dentro. Ana los adopta, siguen hablando
     * varias vueltas, y más tarde llega OTRA VEZ uno de esos sobres, con
     * los mismos bytes: un reintento de Bruno, una copia oída por la malla,
     * un paquete reimportado. El relleno no deja huella (solo los mensajes
     * se recuerdan, y 7 días), así que Ana vuelve a derivar la sesión del
     * handshake viejo, que sigue descifrando su primer paquete, y SUSTITUYE
     * la sesión buena por la de hace una semana.
     */
    @Test
    fun repetirElApretonDeUnaSesionRehechaYaNoLaRompe() {
        val (ana, bruno) = emparejados()
        bruno.espia.enviados.clear()
        assertTrue(bruno.engine.rehacerSesion(ana.peerId))
        // El apreton sale solo, y despues el primer mensaje con el handshake.
        espera("el apreton sale") { bruno.espia.enviados.isNotEmpty() }
        val apreton = bruno.espia.enviados.first { it.first == ana.direccion }.second
        conversar(ana, bruno, "tras-rehacer")
        conversar(ana, bruno, "vuelta-2")
        conversar(ana, bruno, "vuelta-3")

        // La repeticion: los mismos bytes del apreton, mas tarde.
        assertTrue(LoopbackNetwork.deliver(ana.direccion, apreton))
        Thread.sleep(1_500)

        val r = despuesDeLaRepeticion(ana, bruno, "apreton")
        // 2.22.1, medido: Ana se quedaba con la sesion de hace tres vueltas y
        // ningun sentido se leia, sin banda. 2.22.2: el apreton ya adoptado no
        // vuelve a tocar nada.
        assertTrue("Ana no lee a Bruno tras la repeticion", r.anaLeeABruno)
        assertTrue("Bruno no lee a Ana tras la repeticion", r.brunoLeeAAna)
        assertFalse("banda en Ana", r.bandaEnAna)
        assertFalse("banda en Bruno", r.bandaEnBruno)
    }

    private class Resultado(val anaLeeABruno: Boolean, val brunoLeeAAna: Boolean, val bandaEnAna: Boolean, val bandaEnBruno: Boolean)

    /** Lo que pasa en los dos sentidos tras una repeticion, con el resultado escrito en la salida. */
    private fun despuesDeLaRepeticion(ana: Nodo, bruno: Nodo, caso: String): Resultado {
        Thread.sleep(1_500)
        repeat(FALLOS_SESION_ROTA) { i -> bruno.engine.sendText(ana.peerId, "de Bruno $caso $i") }
        repeat(FALLOS_SESION_ROTA) { i -> ana.engine.sendText(bruno.peerId, "de Ana $caso $i") }
        val anaLee = llega(8_000) { lee(ana, bruno, "de Bruno $caso 0") }
        val brunoLee = llega(4_000) { lee(bruno, ana, "de Ana $caso 0") }
        Thread.sleep(2_000)
        val r = Resultado(anaLee, brunoLee, contacto(ana, bruno.peerId).sesionRota, contacto(bruno, ana.peerId).sesionRota)
        System.err.println(
            "RESULTADO $caso: Ana lee a Bruno=${r.anaLeeABruno}, Bruno lee a Ana=${r.brunoLeeAAna}, " +
                "banda en Ana=${r.bandaEnAna}, banda en Bruno=${r.bandaEnBruno}",
        )
        return r
    }

    /**
     * (3b) Igual con un MENSAJE que lleva el handshake (el primero tras
     * rehacer): ese sí deja huella, pero solo 7 días. Pasado ese plazo —
     * se simula vaciando las huellas— su reintento hace lo mismo que el
     * apretón. Es exactamente «un mensaje sin confirmar de más de una semana».
     */
    @Test
    fun unMensajeConApretonRepetidoPasadaLaSemanaYaNoRompeLaSesion() {
        val (ana, bruno) = emparejados()
        assertTrue(bruno.engine.rehacerSesion(ana.peerId))
        Thread.sleep(500)
        bruno.espia.enviados.clear()
        bruno.engine.sendText(ana.peerId, "primero tras rehacer")
        espera("Ana lo lee") { lee(ana, bruno, "primero tras rehacer") }
        val conApreton = bruno.espia.enviados.first { it.first == ana.direccion }.second
        conversar(ana, bruno, "vuelta-1")
        conversar(ana, bruno, "vuelta-2")

        // Dentro de la semana, la huella lo para: se re-confirma y nada mas.
        assertTrue(LoopbackNetwork.deliver(ana.direccion, conApreton))
        Thread.sleep(1_000)
        conversar(ana, bruno, "dentro-de-la-semana")

        // Pasada la semana (las huellas se podan a los 7 dias).
        ana.storage.pruneReceivedEnvelopes(-1.0)
        assertTrue(LoopbackNetwork.deliver(ana.direccion, conApreton))
        Thread.sleep(1_500)
        val r = despuesDeLaRepeticion(ana, bruno, "semana")
        // 2.22.1: el reintento de hace una semana sustituia la sesion. 2.22.2:
        // el apreton esta en el registro (2.23.1: la regla del msg_id ya no
        // existe; lo que no esta en el registro lo cubre la prueba siguiente).
        assertTrue("el reintento de hace una semana rompio la sesion", r.anaLeeABruno)
        assertTrue("Bruno dejo de leer a Ana", r.brunoLeeAAna)
    }

    /**
     * (3c, 2.23.1, D) Lo que cubria la regla del msg_id: un apreton adoptado
     * ANTES de la 2.22.2, que no esta en el registro, repetido con su mensaje
     * pasada la semana. Se simula vaciando el registro y las huellas. Sin la
     * regla, Ana lo deriva y crea una candidata; una repeticion no puede dar el
     * paso DH que la demuestra, asi que la vigente sigue, los dos se leen, el
     * mensaje no se pinta dos veces, y en cuanto Bruno escribe por la vigente
     * la candidata se descarta.
     */
    @Test
    fun unApretonDeAntesDelRegistroRepetidoSoloCreaUnaCandidataQueNoSeAdopta() {
        val (ana, bruno) = emparejados()
        // Bruno rehace con Ana fuera: el apreton y su primer mensaje salen con el
        // handshake, que es lo unico sellado a la identidad que se puede repetir.
        LoopbackNetwork.unregister(ana.direccion)
        bruno.espia.enviados.clear()
        assertTrue(bruno.engine.rehacerSesion(ana.peerId))
        bruno.engine.sendText(ana.peerId, "primero tras rehacer")
        espera("los dos intentos") { bruno.espia.enviados.count { it.first == ana.direccion } >= 2 }
        val salidos = bruno.espia.enviados.filter { it.first == ana.direccion }.map { it.second }
        ana.espia.listen { ana.engine.onWire(it) }
        ana.engine.onWire(salidos[0])
        ana.engine.onWire(salidos[1])
        espera("Ana lo lee") { lee(ana, bruno, "primero tras rehacer") }
        val conApreton = salidos[1]
        conversar(ana, bruno, "vuelta-1")
        conversar(ana, bruno, "vuelta-2")

        // Como si se hubiera adoptado con la 2.22.1: ni registro ni huella.
        ana.storage.ejecutarCrudo("DELETE FROM apretones_vistos")
        ana.storage.pruneReceivedEnvelopes(-1.0)
        ana.engine.onWire(conApreton)
        Thread.sleep(1_000)
        assertEquals("la repeticion no creo una candidata (no se ejercito el camino)", 1, ana.storage.candidatas(bruno.peerId).size)
        assertEquals("el mensaje repetido se pinto dos veces", 1,
            ana.engine.state.value.messages(bruno.peerId).count { it.body == "primero tras rehacer" })
        val r = despuesDeLaRepeticion(ana, bruno, "sin-registro")
        assertTrue("la repeticion sin registro rompio la sesion", r.anaLeeABruno)
        assertTrue("Bruno dejo de leer a Ana", r.brunoLeeAAna)
        assertFalse("banda en Ana", r.bandaEnAna)
        assertFalse("banda en Bruno", r.bandaEnBruno)
        // Con la conversacion viva, la candidata se va sola: o la reafirma la
        // vigente (dos pasos DH), o caduca a los 7 dias SIN poner la banda.
        conversar(ana, bruno, "vuelta-3")
        if (ana.storage.candidatas(bruno.peerId).isNotEmpty()) {
            ana.storage.ejecutarCrudo("UPDATE sesiones_candidatas SET creada = creada - 8 * 86400")
            ana.engine.processRetryTick()
        }
        assertTrue("la candidata de la repeticion no se descarto", llega(5_000) { ana.storage.candidatas(bruno.peerId).isEmpty() })
        assertFalse("la candidata caducada puso la banda con la vigente viva", contacto(ana, bruno.peerId).sesionRota)
        conversar(ana, bruno, "vuelta-4")
    }

    /**
     * (4) Un sobre viejo SIN handshake, repetido pasada la semana. En una
     * sesion 2.2 va sellado con la clave de sobre de su epoca, que Ana ya
     * borro: ni la cabecera sellada abre, se tira en silencio y NO cuenta
     * (medido: «La cabecera sellada no se pudo abrir», sin banda). Solo
     * cuentan los sobres sellados a la identidad: los que llevan handshake
     * y el toque.
     */
    @Test
    fun unSobreViejoDeSesionRepetidoSeTiraSinContar() {
        val (ana, bruno) = emparejados()
        bruno.espia.enviados.clear()
        bruno.engine.sendText(ana.peerId, "viejo")
        espera("Ana lo lee") { lee(ana, bruno, "viejo") }
        val viejo = bruno.espia.enviados.first { it.first == ana.direccion }.second
        repeat(3) { conversar(ana, bruno, "avance-$it") }
        ana.storage.pruneReceivedEnvelopes(-1.0)
        repeat(FALLOS_SESION_ROTA) {
            assertTrue(LoopbackNetwork.deliver(ana.direccion, viejo))
            Thread.sleep(300)
        }
        assertFalse("sin banda", llega(3_000) { contacto(ana, bruno.peerId).sesionRota })
        conversar(ana, bruno, "sana")
    }

    /**
     * (5) Mallory, con su propia identidad y el texto de una invitación de
     * Ana que Ana ya REVOCÓ, inventa un `inviteId`. Con el de verdad se
     * rechaza; con uno inventado no hay invitación que mirar y entra como
     * contacto «Desconocido».
     */
    @Test
    fun unInviteIdInventadoYaNoSaltaLaRevocacion() {
        val ana = nodo("ana")
        val texto = ana.engine.createInvitation("para alguien")
        val parsed = Invitation.decode(texto)
        ana.engine.revokeInvitation(parsed.inviteId)
        val mallory = IdentityKeyPair.generate()

        fun intentar(inviteId: String, cuerpo: String) {
            val (secretos, inicial) = X3DH.initiate(mallory, parsed.bundle)
            val ratchet = RatchetState.initSender(secretos, parsed.bundle.signedPrekeyPublic)
            val sesion = encryptPacket(
                ratchet, Packet.newMessage(TextPayload.encode(cuerpo)), conversationAad(mallory.peerId, ana.peerId),
            )
            val pub = mallory.publicBundle()
            val apreton = HandshakeBlock(
                senderEd25519 = pub.ed25519Public, senderMlDsa = pub.mlDsaPublic, senderX25519 = pub.x25519Public,
                ephemeralPublic = inicial.senderEphemeralPublic, usedOneTimePrekey = null,
                senderAddress = "loopback://mallory", inviteId = inviteId, kemCiphertext = inicial.kemCiphertext,
            )
            assertTrue(LoopbackNetwork.deliver(ana.direccion, Envelope.seal(claveIdentidadDe(ana), mallory.peerId, apreton, sesion)))
        }

        intentar(parsed.inviteId, "con la revocada")
        assertFalse(
            "con el inviteId revocado no entra",
            llega { ana.engine.state.value.contacts.any { it.peerId == mallory.peerId } },
        )
        intentar(CryptoPrimitives.randomBytes(Invitation.INVITE_ID_BYTES).toHex(), "con uno inventado")
        // 2.22.1: entraba como contacto nuevo. 2.22.2: un invite_id que no es
        // de ninguna invitacion no crea contactos.
        assertFalse(
            "con un inviteId inventado entro como contacto nuevo",
            llega { ana.engine.state.value.contacts.any { it.peerId == mallory.peerId } },
        )
    }

    /**
     * (6) R5: una invitacion de presentacion es para UN miembro. Otro con su
     * identidad (la estafeta que la relaya, por ejemplo) no puede gastarla.
     */
    @Test
    fun laInvitacionDeUnaPresentacionSoloLaUsaSuDestinatario() {
        val ana = nodo("ana")
        val texto = ana.engine.createInvitation("normal")
        val parsed = Invitation.decode(texto)
        val inviteId = CryptoPrimitives.randomBytes(Invitation.INVITE_ID_BYTES).toHex()
        ana.storage.createInvitation(inviteId, "Miembro", groupId = "g", paraPeer = "f".repeat(32))
        val mallory = IdentityKeyPair.generate()
        val (secretos, inicial) = X3DH.initiate(mallory, parsed.bundle)
        val ratchet = RatchetState.initSender(secretos, parsed.bundle.signedPrekeyPublic)
        val sesion = encryptPacket(ratchet, Packet.newMessage(TextPayload.encode("me la quedo")), conversationAad(mallory.peerId, ana.peerId))
        val pub = mallory.publicBundle()
        val apreton = HandshakeBlock(
            senderEd25519 = pub.ed25519Public, senderMlDsa = pub.mlDsaPublic, senderX25519 = pub.x25519Public,
            ephemeralPublic = inicial.senderEphemeralPublic, usedOneTimePrekey = null,
            senderAddress = "loopback://mallory", inviteId = inviteId, kemCiphertext = inicial.kemCiphertext,
        )
        assertTrue(LoopbackNetwork.deliver(ana.direccion, Envelope.seal(claveIdentidadDe(ana), mallory.peerId, apreton, sesion)))
        assertFalse(
            "otro gasto la invitacion de una presentacion",
            llega { ana.engine.state.value.contacts.any { it.peerId == mallory.peerId } },
        )
    }

    /**
     * (7) C-1: el toque de verdad (con su MAC) sigue poniendo la banda en
     * quien puede rehacer; repetirlo no cuenta, y un segundo lote dentro de
     * 24 h tampoco.
     */
    @Test
    fun elToqueAutenticadoPoneLaBandaYSuRepeticionNo() {
        val (ana, bruno) = emparejados()
        bruno.espia.enviados.clear()
        assertEquals(FALLOS_SESION_ROTA, bruno.engine.enviarToqueDeSesion(ana.peerId))
        espera("el toque autenticado pone la banda en Ana") { contacto(ana, bruno.peerId).sesionRota }
        val toques = bruno.espia.enviados.filter { it.first == ana.direccion }.map { it.second }
        // Lo siguiente de Bruno se lee y la banda cae.
        conversar(ana, bruno, "tras-el-toque")
        espera("la banda cae") { !contacto(ana, bruno.peerId).sesionRota }
        // Los mismos tres sobres otra vez (los grabo alguien): no cuentan.
        for (t in toques) assertTrue(LoopbackNetwork.deliver(ana.direccion, t))
        assertFalse("la repeticion del toque puso la banda", llega(3_000) { contacto(ana, bruno.peerId).sesionRota })
        // Y un lote nuevo dentro del freno de 24 h tampoco.
        assertEquals(FALLOS_SESION_ROTA, bruno.engine.enviarToqueDeSesion(ana.peerId))
        assertFalse("un segundo lote dentro de 24 h puso la banda", llega(3_000) { contacto(ana, bruno.peerId).sesionRota })
    }

    /**
     * (8) El contraejemplo de la revision independiente (§2.1 punto 7): alguien
     * retiene sobres AUTENTICOS de la sesion vieja, espera a que Bruno rehaga
     * de verdad y entonces los entrega. No pueden devolver a Ana a la sesion
     * vieja: lo que decide es la prueba de frescura, nunca «abrio».
     */
    @Test
    fun sobresRetenidosDeLaSesionViejaNoDeshacenUnRehacerLegitimo() {
        val (ana, bruno) = emparejados()
        // Bruno escribe y alguien se queda con el sobre sin entregarlo.
        LoopbackNetwork.unregister(ana.direccion)
        bruno.espia.enviados.clear()
        bruno.engine.sendText(ana.peerId, "retenido")
        espera("el sobre retenido sale") { bruno.espia.enviados.any { it.first == ana.direccion } }
        val retenido = bruno.espia.enviados.first { it.first == ana.direccion }.second
        ana.espia.listen { ana.engine.onWire(it) }
        // Bruno rehace de verdad y siguen hablando con la sesion nueva.
        assertTrue(bruno.engine.rehacerSesion(ana.peerId))
        conversar(ana, bruno, "nueva-1")
        conversar(ana, bruno, "nueva-2")
        // Ahora se entrega lo retenido.
        assertTrue(LoopbackNetwork.deliver(ana.direccion, retenido))
        Thread.sleep(1_500)
        conversar(ana, bruno, "tras-lo-retenido")
        assertFalse("banda en Ana", contacto(ana, bruno.peerId).sesionRota)
    }

    private fun ByteArray.toHex() = joinToString("") { "%02x".format(it) }
}
