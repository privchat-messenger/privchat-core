package es.secureaudit.auditoria

import es.secureaudit.p2pmsg.crypto.CryptoPrimitives
import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.Invitation
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.ContentVault
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.privchat.chat.ChatEngine
import es.secureaudit.privchat.chat.INTENTOS_SIN_ACK
import es.secureaudit.privchat.chat.MessageState
import es.secureaudit.privchat.chat.pedirV1Ms
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.io.RandomAccessFile
import java.nio.file.Files

/**
 * Lote de la auditoria 2026-09 (docs/diseno-lote-auditoria.md): las pruebas
 * que la auditoria pedia y no existian. Cada una fija un arreglo concreto:
 * M-4 (la v4 ya no se sirve y la bajada a v1 caduca), B-2 (sin ACK a un
 * bloqueado, ni por sobre repetido), B-3 (voto multiple rechazado en encuesta
 * de opcion unica), N-3 (base de nonce de 96 bits) y C-1c (la senal simetrica
 * de sesion rota, con el almacen de verdad).
 */
class AuditoriaLoteTest {

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()
    private val almacenes = HashMap<String, SecureStorage>()

    /** Un transporte que deja sin respuesta las primeras [fallos] peticiones de invitacion. */
    private class TransporteQueTropieza(private val interior: LoopbackTransport, @Volatile var fallos: Int) :
        es.secureaudit.p2pmsg.transport.Transport by interior, es.secureaudit.p2pmsg.transport.TransporteInvitaciones {
        override fun invitationFetch(onion: String, request: ByteArray): ByteArray? {
            if (fallos > 0) { fallos--; return null }
            return interior.invitationFetch(onion, request)
        }
    }

    private fun motor(etiqueta: String, fallos: Int = 0): ChatEngine {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave".toCharArray()))
        val loopback = LoopbackTransport("loopback://${identity.peerId}")
        val transporte = if (fallos > 0) TransporteQueTropieza(loopback, fallos) else loopback
        val engine = ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = transporte,
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        )
        engine.direccionesLocalesPermitidas = true
        // 2.24.0: estas pruebas miran la señal C-1c en el almacen y el camino
        // manual; la curacion automatica (que sobre esa misma señal toca o
        // rehace) la cubre RecuperacionInvisibleJvmTest, y aqui solo meteria
        // ruido (el toque de Ana haria saltar el cartel en Bruno).
        engine.curacionAutomatica = false
        engine.start()
        motores.add(engine)
        almacenes[identity.peerId] = storage
        return engine
    }

    @Before fun preparar() { raiz = Files.createTempDirectory("auditoria-lote").toFile() }

    @After fun limpiar() {
        for (m in motores) runCatching { m.close() }
        for (s in almacenes.values) runCatching { s.close() }
        LoopbackNetwork.unregisterAll()
        pedirV1Ms = 60 * 60_000L
        raiz.deleteRecursively()
    }

    private fun espera(que: String, cond: () -> Boolean) {
        val limite = System.currentTimeMillis() + 30_000
        while (System.currentTimeMillis() < limite) { if (cond()) return; Thread.sleep(100) }
        assertTrue("tiempo agotado: $que", cond())
    }

    private fun mensajes(m: ChatEngine, p: String) = m.state.value.messages(p)
    private fun contacto(m: ChatEngine, p: String) = m.state.value.contacts.first { it.peerId == p }

    /** M-4 (a): a una peticion PCIF v1 se responde «no disponible»; a v2, la v5 con su OTP. */
    @Test
    fun laV4YaNoSeSirve() {
        val bruno = motor("bruno")
        val inviteId = Invitation.decode(bruno.createInvitation("Ana")).inviteId
        val v1 = Invitation.decodeRespuesta(bruno.atenderPeticionInvitacion(Invitation.encodePeticion(inviteId, 1))!!)
        val v2 = Invitation.decodeRespuesta(bruno.atenderPeticionInvitacion(Invitation.encodePeticion(inviteId))!!)
        assertNull("a quien pide con v1 no se le sirve nada", v1)
        assertNotNull("a quien pide con v2 se le sirve", v2)
        val servida = Invitation.decode(Invitation.asPastableText(String(v2!!, Charsets.ISO_8859_1)))
        assertEquals("y es la v5", 5, servida.version)
        assertEquals("con una OTP", 1, servida.bundle.oneTimePrekeysPublic.size)
        // El «no disponible» mide lo mismo que una respuesta con invitacion.
        assertEquals(
            bruno.atenderPeticionInvitacion(Invitation.encodePeticion(inviteId, 1))!!.size,
            bruno.atenderPeticionInvitacion(Invitation.encodePeticion(inviteId))!!.size,
        )
    }

    /**
     * M-4 (b): dos v2 sin respuesta bajan a v1 (que un invitador 2.3 no sirve),
     * pero la bajada caduca y se vuelve a v2, que si llega. Sin la caducidad,
     * ese proceso pedia v1 hasta reiniciar.
     */
    @Test
    fun laBajadaAV1CaducaYSeVuelveAV2() {
        pedirV1Ms = 0
        val bruno = motor("bruno2")
        val compacta = bruno.invitationQrPayload(Invitation.decode(bruno.createInvitation("Ana")).inviteId)
        val ana = motor("ana2", fallos = 2)
        ana.segundoFalloV2Ms = 0
        ana.addContactFromInvitation(compacta, "Bruno")
        // Dos fallos (v2, v2), una v1 que Bruno no sirve, y la siguiente v2 entra.
        for (i in 0 until 8) {
            if (ana.state.value.contacts.any { it.peerId == bruno.peerId && !it.pendienteClaves }) break
            Thread.sleep(200)
            ana.completarPendientes()
        }
        espera("Ana completa las claves por v2 tras caducar la bajada") {
            ana.state.value.contacts.any { it.peerId == bruno.peerId && !it.pendienteClaves && it.tieneSesion }
        }
        val guardada = Invitation.decode(almacenes.getValue(ana.peerId).peerBundle(bruno.peerId)!!)
        assertEquals("lo que llego es la v5", 5, guardada.version)
    }

    /** B-2: a un contacto bloqueado no se le confirma nada, tampoco un sobre repetido. */
    @Test
    fun unBloqueadoNoRecibeAckNiPorSobreRepetido() {
        val ana = motor("ana3")
        val bruno = motor("bruno3")
        bruno.addContactFromInvitation(ana.createInvitation("bruno"), "Ana")
        bruno.sendText(ana.peerId, "hola")
        espera("saludo") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }
        ana.sendText(bruno.peerId, "hola a ti")
        espera("respuesta confirmada") { mensajes(bruno, ana.peerId).any { it.body == "hola a ti" } && mensajes(ana, bruno.peerId).any { it.body == "hola a ti" && it.state == MessageState.ACKED } }

        // Ana bloquea a Bruno. Bruno le escribe: no llega, y tampoco se confirma.
        ana.setBloqueado(bruno.peerId, true)
        bruno.sendText(ana.peerId, "me lees?")
        Thread.sleep(1500)
        val enBruno = mensajes(bruno, ana.peerId).first { it.body == "me lees?" }
        assertFalse("no se confirma a un bloqueado", enBruno.state == MessageState.ACKED)
        // Bruno reintenta los mismos bytes (la cola): tampoco ahora, ni aunque
        // el sobre ya se hubiera visto antes.
        almacenes.getValue(bruno.peerId).adelantarPendientes(ana.peerId)
        bruno.processRetryTick(ana.peerId)
        Thread.sleep(1500)
        assertFalse("ni en el reintento", mensajes(bruno, ana.peerId).first { it.body == "me lees?" }.state == MessageState.ACKED)
        assertFalse("y a Ana no le llego nada", mensajes(ana, bruno.peerId).any { it.body == "me lees?" })
    }

    /** B-3: una encuesta de opcion unica no admite un voto con dos indices, venga de donde venga. */
    @Test
    fun unaEncuestaUnicaRechazaUnVotoMultiple() {
        val admin = motor("admin4")
        val ana = motor("ana4")
        val bruno = motor("bruno4")
        for (m in listOf(ana, bruno)) {
            m.addContactFromInvitation(admin.createInvitation("m"), "Admin")
            m.sendText(admin.peerId, "hola")
        }
        espera("el admin conoce a los dos") { admin.state.value.contacts.size == 2 }
        admin.createGroup("Grupo", admin.state.value.contacts.map { it.peerId })
        espera("los dos tienen el grupo") { ana.state.value.grupos.isNotEmpty() && bruno.state.value.grupos.isNotEmpty() }
        val gid = admin.state.value.grupos.first().groupId
        ana.acceptGroupInvitation(gid)
        bruno.acceptGroupInvitation(gid)
        espera("los dos activos") { admin.state.value.grupo(gid)?.miembrosActivos == 3 }
        espera("y en lista") { ana.state.value.grupo(gid)?.enLista == true && bruno.state.value.grupo(gid)?.enLista == true }
        val id = admin.crearEncuesta(gid, "¿Cuando?", listOf("Lunes", "Martes", "Jueves"), multiple = false)
        espera("la encuesta llega") { listOf(ana, bruno).all { m -> mensajes(m, gid).any { it.id == id && it.encuesta != null } } }
        // Un cliente modificado (aqui, votar sin la comprobacion local) vota dos opciones.
        ana.votar(gid, id, listOf(1, 2))
        Thread.sleep(1500)
        val enAdmin = mensajes(admin, gid).first { it.id == id }.encuesta!!
        assertEquals("el admin no cuenta el voto doble", 0, enAdmin.opciones.sumOf { it.votos })
        // Un voto normal si.
        bruno.votar(gid, id, listOf(1))
        espera("el voto de Bruno cuenta") { mensajes(admin, gid).first { it.id == id }.encuesta?.opciones?.get(1)?.votos == 1 }
    }

    /** N-3: la base de nonce de un fichero nuevo tiene sus 12 bytes aleatorios, y un fichero con base antigua (4 ceros) se lee igual. */
    @Test
    fun laBaseDeNonceEsDe96Bits() {
        val key = ByteArray(32) { 7 }
        val f = File(raiz, "adjunto")
        ContentVault.crearV3(key, f, trozo = 1024, nFrag = 3)
        // Cabecera v3: magia(4) + trozo(4) + n_frag(4) + base(12).
        val cabecera = RandomAccessFile(f, "r").use { raf -> ByteArray(24).also { raf.readFully(it) } }
        val base = cabecera.copyOfRange(12, 24)
        assertFalse("los 4 ultimos bytes de la base ya no son ceros fijos", base.copyOfRange(8, 12).all { it == 0.toByte() })
        val trozos = listOf(ByteArray(1024) { 1 }, ByteArray(1024) { 2 }, ByteArray(100) { 3 })
        for ((i, t) in trozos.withIndex()) ContentVault.escribirFragmentoV3(key, f, i, t)
        for ((i, t) in trozos.withIndex()) assertTrue("fragmento $i", ContentVault.leerFragmentoV3(key, f, i)!!.contentEquals(t))

        // Un fichero como los creaba la 2.2: base con los 4 ultimos bytes a cero.
        val g = File(raiz, "adjunto-viejo")
        ContentVault.crearV3(key, g, trozo = 1024, nFrag = 2)
        RandomAccessFile(g, "rw").use { raf -> raf.seek(12 + 8); raf.write(ByteArray(4)) }
        ContentVault.escribirFragmentoV3(key, g, 0, ByteArray(1024) { 9 })
        ContentVault.escribirFragmentoV3(key, g, 1, ByteArray(10) { 8 })
        assertTrue(ContentVault.leerFragmentoV3(key, g, 1)!!.contentEquals(ByteArray(10) { 8 }))
    }

    /**
     * C-1c con el almacen de verdad: un mensaje mio con INTENTOS_SIN_ACK
     * intentos sin confirmar, y un mensaje suyo posterior, es «me escribe y
     * no me lee»: la conversacion se ve rota en MI lado, que es el que guarda
     * su invitacion y puede rehacerla.
     */
    @Test
    fun laSenalSimetricaLlegaAlQuePuedeRehacer() {
        val bruno = motor("bruno5")
        val ana = motor("ana5")
        ana.addContactFromInvitation(bruno.createInvitation("ana"), "Bruno")
        ana.sendText(bruno.peerId, "hola")
        espera("saludo") { mensajes(bruno, ana.peerId).any { it.body == "hola" } }
        bruno.sendText(ana.peerId, "hola a ti")
        espera("respuesta") { mensajes(ana, bruno.peerId).any { it.body == "hola a ti" } }
        assertFalse(contacto(ana, bruno.peerId).sesionRota)

        // Ana escribe; el sobre se entrega N veces y nunca se confirma
        // (simulado en el almacen, que es donde vive la cuenta).
        ana.sendText(bruno.peerId, "me lees?")
        val id = mensajes(ana, bruno.peerId).first { it.body == "me lees?" }.id
        // Bruno lo confirma de verdad (aqui su motor funciona); se espera a
        // ese ACK para que no pise lo que se simula despues.
        espera("el ACK de verdad") { mensajes(ana, bruno.peerId).first { it.id == id }.state == MessageState.ACKED }
        val almacen = almacenes.getValue(ana.peerId)
        repeat(INTENTOS_SIN_ACK) { almacen.markAttempt(id, 3600.0) }
        // Esta prueba no mide el margen de S1 (60 s desde la entrega, que aquí
        // serían 60 s de reloj): se baja a cero. La regla del ACK sí cuenta.
        almacen.s1MargenS = 0.0
        ana.refresh()
        assertFalse("sin nada suyo posterior, todavia no se sabe", contacto(ana, bruno.peerId).sesionRota)

        // Bruno le escribe DESPUES: recibe lo que le llega pero no lee lo de Ana.
        Thread.sleep(50)
        bruno.sendText(ana.peerId, "yo te leo bien")
        espera("Bruno->Ana") { mensajes(ana, bruno.peerId).any { it.body == "yo te leo bien" } }
        ana.refresh()
        assertTrue("Ana ve la sesion rota", contacto(ana, bruno.peerId).sesionRota)
        assertTrue("y es la que puede rehacerla", contacto(ana, bruno.peerId).puedoRehacerSesion)
        assertFalse("Bruno no ve nada raro: su lado funciona", contacto(bruno, ana.peerId).sesionRota)
    }

    /**
     * Fallo 103 (09-10-2026): lo mismo, pero el mensaje salio «por radio».
     * Por la malla el ACK tarda minutos y los intentos se acumulan sin que
     * digan nada de la sesion: el cartel no debe saltar.
     */
    @Test
    fun loQueSalioPorRadioNoLevantaElCartel() {
        val bruno = motor("bruno6")
        val ana = motor("ana6")
        ana.addContactFromInvitation(bruno.createInvitation("ana"), "Bruno")
        ana.sendText(bruno.peerId, "hola")
        espera("saludo") { mensajes(bruno, ana.peerId).any { it.body == "hola" } }
        ana.sendText(bruno.peerId, "me lees por radio?")
        val id = mensajes(ana, bruno.peerId).first { it.body == "me lees por radio?" }.id
        espera("el ACK de verdad") { mensajes(ana, bruno.peerId).first { it.id == id }.state == MessageState.ACKED }
        val almacen = almacenes.getValue(ana.peerId)
        almacen.marcarPorRadio(id)
        repeat(INTENTOS_SIN_ACK + 2) { almacen.markAttempt(id, 3600.0) }
        Thread.sleep(50)
        bruno.sendText(ana.peerId, "te leo")
        espera("Bruno->Ana") { mensajes(ana, bruno.peerId).any { it.body == "te leo" } }
        ana.refresh()
        assertFalse("por radio los intentos sin ACK no dicen nada de la sesion", contacto(ana, bruno.peerId).sesionRota)
    }
}
