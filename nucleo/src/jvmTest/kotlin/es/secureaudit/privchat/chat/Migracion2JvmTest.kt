package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.protocol.Envelope
import es.secureaudit.p2pmsg.protocol.EnvelopeError
import es.secureaudit.p2pmsg.protocol.PROTOCOL_VERSION_1X
import es.secureaudit.p2pmsg.protocol.conversationAad
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.RatchetStateCodec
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
 * La migracion a 2.0 (docs/diseno-firmas-postcuanticas.md §6) sobre motores
 * reales: dos contactos con sesion viva, un grupo, una suscripcion y un
 * canal propio con publicaciones. Tras migrar: una despedida por sesion,
 * cifrada con el ratchet de siempre y en el formato de la 1.x (paquete 1,
 * sobre 2), en la cola como un mensaje mas; los contactos, el grupo y la
 * suscripcion archivados y fuera del alcance del motor; y el canal propio
 * recreado con claves nuevas y las mismas publicaciones.
 *
 * Los motores son de 2.0 —no hay forma de fabricar una 1.x aqui— pero eso no
 * cambia lo que se prueba: la migracion solo toca la base y el fichero del
 * canal, y el peer_id viejo es un parametro.
 */
class Migracion2JvmTest {

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()
    private val almacenes = mutableListOf<SecureStorage>()

    private class Nodo(val engine: ChatEngine, val storage: SecureStorage, val canales: Canales, val dirCanales: File)

    private fun nodo(etiqueta: String): Nodo {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        almacenes.add(storage)
        val engine = ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        )
        engine.direccionesLocalesPermitidas = true
        engine.start()
        motores.add(engine)
        val dirCanales = File(raiz, "canales_$etiqueta")
        return Nodo(engine, storage, Canales(dirCanales, storage, null, ByteArray(32) { 1 }), dirCanales)
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-migracion2").toFile()
    }

    @After
    fun limpiar() {
        for (m in motores) runCatching { m.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + 30_000
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    @Test
    fun despedidaArchivoYCanalesRecreados() {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        val clara = nodo("clara")
        // Sesiones vivas con los dos, en los dos sentidos.
        ana.engine.addContactFromInvitation(bruno.engine.createInvitation("Ana"), "Bruno")
        ana.engine.addContactFromInvitation(clara.engine.createInvitation("Ana"), "Clara")
        ana.engine.sendText(bruno.engine.peerId, "hola bruno")
        ana.engine.sendText(clara.engine.peerId, "hola clara")
        espera("Bruno recibe") { bruno.engine.state.value.messages(ana.engine.peerId).any { it.body == "hola bruno" } }
        espera("Clara recibe") { clara.engine.state.value.messages(ana.engine.peerId).any { it.body == "hola clara" } }
        bruno.engine.sendText(ana.engine.peerId, "hola ana")
        espera("Ana recibe a Bruno") { ana.engine.state.value.messages(bruno.engine.peerId).any { it.body == "hola ana" } }
        // Un grupo, una suscripcion y un canal propio con publicaciones.
        val groupId = ana.engine.createGroup("Los tres", listOf(bruno.engine.peerId, clara.engine.peerId))
        ana.storage.crearSuscripcion("ab".repeat(16), "Ajeno", "x".repeat(56) + ".onion", ByteArray(32) { 5 }, ByteArray(32) { 6 })
        val canalViejo = ana.canales.crearCanal("Boletin", "avisos")
        ana.canales.publicar(canalViejo, "uno")
        ana.canales.publicar(canalViejo, "dos")
        ana.canales.setFotoCanal(canalViejo, ByteArray(500) { 7 })
        ana.canales.publicar(canalViejo, "tres")
        ana.storage.setSetting("fondo_$canalViejo", "ondas")
        // El fichero de material que dejaria una 1.x no tiene magia: se simula
        // borrandolo, que para recrearCanalesDe1x es lo mismo.
        assertTrue(File(ana.dirCanales, "$canalViejo.bin").delete())

        val peerIdViejo = ana.engine.peerId
        val resultado = Migracion2.migrar(ana.storage, ana.canales, peerIdViejo, "Me voy a la 2.0")

        // Una despedida por sesion viva.
        assertEquals(2, resultado.despedidas)
        assertTrue(Migracion2.hecha(ana.storage))
        assertEquals(2, Migracion2.despedidas(ana.storage))
        for (contacto in listOf(bruno, clara)) {
            val fila = ana.storage.messagesFor(contacto.engine.peerId).last()
            assertEquals(SecureStorage.TIPO_DESPEDIDA, fila.msgType)
            assertEquals("Me voy a la 2.0", fila.body)
            val sobre = ana.storage.blobOf(fila.id)!!
            // Formato de la 1.x: sobre version 2, que la 2.0 descarta por version...
            assertEquals(Envelope.VERSION_1X, sobre[0])
            var rechazado = false
            try { Envelope.open(contacto.engine.identity.x25519.jcaPrivate, sobre) } catch (e: EnvelopeError) { rechazado = true }
            assertTrue("un 2.0 descarta la despedida por version", rechazado)
            // ...y que el ratchet del contacto, con la cabecera abierta a mano,
            // descifra a un paquete de version 1 con el texto dentro.
            val sesionBytes = abrirComoSiFuera1x(contacto, sobre)
            val ratchet = RatchetStateCodec.decode(contacto.storage.loadRatchetStateJson(peerIdViejo)!!)
            val claro = ratchet.decrypt(sesionBytes, conversationAad(peerIdViejo, contacto.engine.peerId)).plaintext
            assertEquals("paquete de version 1", PROTOCOL_VERSION_1X, claro[0])
            // Y un 2.0 tampoco lo aceptaria como paquete: version 1.
            var paqueteRechazado = false
            try { es.secureaudit.p2pmsg.protocol.Packet.fromPlaintext(claro, es.secureaudit.p2pmsg.protocol.Buckets.ORDER[0]) } catch (e: es.secureaudit.p2pmsg.protocol.PacketError) { paqueteRechazado = true }
            assertTrue("un 2.0 descarta el paquete por version", paqueteRechazado)
            assertTrue(String(claro, Charsets.UTF_8).contains("Me voy a la 2.0"))
            // Y sigue en la cola, como un mensaje pendiente mas.
            assertTrue(ana.storage.pendingOutgoingIds(contacto.engine.peerId).contains(fila.id))
        }

        // Archivado: fuera de listContacts, dentro de listContactsCaducados.
        assertTrue(ana.storage.listContacts().isEmpty())
        assertEquals(2, ana.storage.listContactsCaducados().size)
        assertTrue(ana.storage.listContactsCaducados().all { it.caducado && it.peerBundle == null })
        assertTrue(ana.storage.loadRatchetStateJson(bruno.engine.peerId) == null)
        assertTrue(ana.storage.group(groupId)!!.caducado)
        assertTrue(ana.storage.suscripcion("ab".repeat(16))!!.let { it.caducada && it.versionAnterior })
        assertTrue(ana.storage.listInvitations().isEmpty())
        // Y el tick no deja fugar invitaciones de presentacion sobre el grupo
        // que la migracion dejo caducado (2.0.1, §4.61): antes se creaba una
        // "Miembro xxxx" por tick.
        repeat(3) { ana.engine.processRetryTick() }
        assertTrue("un grupo caducado no fabrica invitaciones", ana.storage.listInvitations().isEmpty())
        ana.engine.refresh()
        val ui = ana.engine.state.value
        assertTrue(ui.contacts.filter { !it.esPropio }.all { it.caducado && !it.tieneSesion })
        assertTrue(ui.grupo(groupId)!!.caducado)

        // El canal propio: id nuevo, claves nuevas, mismas publicaciones.
        assertEquals(1, resultado.canalesRecreados.size)
        val (viejo, nuevo) = resultado.canalesRecreados.single()
        assertEquals(canalViejo, viejo)
        assertFalse(viejo == nuevo)
        assertTrue(ana.storage.listCanalesPropios().none { it.canalId == viejo })
        val propio = ana.canales.state.value.propio(nuevo)!!
        assertEquals(listOf("uno", "dos", "tres"), propio.publicaciones.map { it.texto })
        assertTrue(propio.foto!!.contentEquals(ByteArray(500) { 7 }))
        assertEquals("ondas", ana.storage.getSetting("fondo_$nuevo"))
        // Y un lector nuevo lo lee entero, verificando el sello.
        val publicaciones = ana.storage.publicacionesDesde(nuevo, 0, 100)
        assertTrue(publicaciones.all { it.firmaPq.size == es.secureaudit.p2pmsg.crypto.MlDsa.SIGNATURE_BYTES })
        assertTrue(es.secureaudit.p2pmsg.protocol.Canal.esCuerpoCabecera(publicaciones.first().cuerpo))
    }

    /**
     * Abre la cabecera sellada de un sobre v2 igual que lo haria un 1.x: es
     * el mismo sellado (X25519 efimera + AEAD), solo cambia el byte de
     * version, que aqui se salta a mano para llegar a los bytes de sesion.
     */
    private fun abrirComoSiFuera1x(contacto: Nodo, sobre: ByteArray): ByteArray {
        val copia = sobre.copyOf().also { it[0] = Envelope.VERSION }
        return Envelope.open(contacto.engine.identity.x25519.jcaPrivate, copia).sessionBytes
    }
}
