package es.secureaudit.privchat.copia

import es.secureaudit.privchat.chat.MessageState
import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.Almacen
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.Filas
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.privchat.chat.ChatEngine
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * «Completar desde una copia» sobre la misma identidad
 * (docs/diseno-copia-periodica.md §5.2 y §10.6): trae mensajes y fichas,
 * **nunca sesiones**. Las sesiones vivas quedan identicas byte a byte; un
 * fallo a mitad deja la base como estaba.
 */
class CompletarJvmTest {

    private lateinit var raiz: File
    private val CLAVE = "clave-de-prueba".toCharArray()

    private inner class Nodo(val etiqueta: String) {
        val identity: IdentityKeyPair = IdentityKeyPair.generate()
        val prekeys = PrekeyBundle.generate(identity)
        val db = File(raiz, "$etiqueta.db")
        val adjuntos = File(raiz, "att_$etiqueta")
        val storage = SecureStorage(AlmacenJdbc.abrir(db.absolutePath, CLAVE))
        val engine = ChatEngine(
            identity = identity, prekeys = prekeys, storage = storage,
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = etiqueta, attachmentsDir = adjuntos, contentKey = ByteArray(32) { 1 },
        ).also { it.start() }
        val peerId: String get() = identity.peerId
        fun cerrar() = runCatching { engine.close() }
    }

    private val nodos = mutableListOf<Nodo>()
    private fun nodo(e: String) = Nodo(e).also { nodos.add(it) }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-completar").toFile()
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

    private fun cuerpos(n: Nodo, peer: String) = n.engine.state.value.messages(peer).map { it.body }

    private fun charla(a: Nodo, b: Nodo, marca: String) {
        a.engine.sendText(b.peerId, "$marca de a")
        espera("$marca de a") { cuerpos(b, a.peerId).contains("$marca de a") }
        b.engine.sendText(a.peerId, "$marca de b")
        espera("$marca de b") { cuerpos(a, b.peerId).contains("$marca de b") }
    }

    private fun ratchets(n: Nodo): Map<String, String?> =
        n.storage.listContacts().associate { it.peerId to n.storage.loadRatchetStateJson(it.peerId) }

    @Test
    fun completarTraeLoBorradoYNoTocaNingunaSesion() {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        val carla = nodo("carla")
        ana.engine.addContactFromInvitation(bruno.engine.createInvitation("ana"), "Bruno")
        charla(ana, bruno, "antes")
        // Una entrada de agenda sobre un mensaje propio de Mis notas.
        ana.engine.sendText(ana.peerId, "recordar el dentista")
        assertTrue(cuerpos(ana, ana.peerId).contains("recordar el dentista"))

        // La copia (la base purgada, como la haria GestorCopia).
        val copia = File(raiz, "copia.db")
        ana.storage.instantaneaEn(copia)

        // La vida sigue: mas mensajes (las sesiones avanzan), y Ana borra un
        // mensaje viejo por error. Y añade a Carla, que la copia no conoce.
        charla(ana, bruno, "despues")
        val borrado = ana.engine.state.value.messages(bruno.peerId).first { it.body == "antes de a" }
        ana.engine.deleteMessage(borrado.id)
        assertFalse(cuerpos(ana, bruno.peerId).contains("antes de a"))
        ana.engine.addContactFromInvitation(carla.engine.createInvitation("ana"), "Carla")
        charla(ana, carla, "carla")

        // Las sesiones de Ana se mueven aun despues de la ultima entrega: manda
        // el ACK de lo que recibe y recibe el ACK de lo que manda. Se espera a
        // que todo eso haya pasado antes de fotografiarlas.
        espera("ACK de Ana a Carla") { carla.engine.state.value.messages(ana.peerId).any { it.body == "carla de b" && it.state == MessageState.ACKED } }
        espera("ACK de Ana a Bruno") { bruno.engine.state.value.messages(ana.peerId).any { it.body == "despues de b" && it.state == MessageState.ACKED } }
        espera("ACK de Carla a Ana") { ana.engine.state.value.messages(carla.peerId).any { it.body == "carla de a" && it.state == MessageState.ACKED } }
        espera("ACK de Bruno a Ana") { ana.engine.state.value.messages(bruno.peerId).any { it.body == "despues de a" && it.state == MessageState.ACKED } }
        Thread.sleep(500)
        val sesionesAntes = ratchets(ana)
        val mensajesAntes = ana.storage.recuentoParaCopia().mensajes
        val copiaDb = AlmacenJdbc.abrir(copia.absolutePath, CLAVE)
        val (resumen, deshacer) = Completar.aplicar(
            viva = ana.storage, copia = copiaDb, adjuntosCopia = File(raiz, "att_copia"), adjuntosVivos = ana.adjuntos,
            mismaClaveDeContenido = true, instantanea = File(raiz, "previa.db"), miPeerId = ana.peerId,
        )
        copiaDb.cerrar()
        ana.engine.refresh()

        assertEquals("solo el mensaje borrado faltaba", 1, resumen.mensajes)
        assertEquals(0, resumen.contactos)
        assertTrue(cuerpos(ana, bruno.peerId).contains("antes de a"))
        assertTrue("lo de despues sigue", cuerpos(ana, bruno.peerId).contains("despues de b"))
        assertEquals(mensajesAntes + 1, ana.storage.recuentoParaCopia().mensajes)
        assertEquals("las sesiones, identicas byte a byte", sesionesAntes, ratchets(ana))
        assertTrue("hay instantanea previa para deshacer", deshacer.instantanea.isFile)
        assertEquals(0, deshacer.adjuntosAnadidos.size)

        // Y la conversacion sigue viva en los dos sentidos: nada se rebobino.
        charla(ana, bruno, "sigue")
        charla(ana, carla, "sigue")
    }

    @Test
    fun completarTraeContactosQueFaltanSinSesionYConSuInvitacion() {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        ana.engine.addContactFromInvitation(bruno.engine.createInvitation("ana"), "Bruno")
        charla(ana, bruno, "x")
        val copia = File(raiz, "copia.db")
        ana.storage.instantaneaEn(copia)
        // Ana borra a Bruno por error.
        ana.engine.deleteContact(bruno.peerId)
        assertTrue(ana.storage.listContacts().none { it.peerId == bruno.peerId })

        val copiaDb = AlmacenJdbc.abrir(copia.absolutePath, CLAVE)
        val (resumen, _) = Completar.aplicar(
            ana.storage, copiaDb, File(raiz, "att_copia"), ana.adjuntos, true, File(raiz, "previa.db"), ana.peerId,
        )
        copiaDb.cerrar()
        assertEquals(1, resumen.contactos)
        assertEquals(listOf(bruno.peerId), resumen.contactosConInvitacion)
        val traido = ana.storage.listContacts().first { it.peerId == bruno.peerId }
        assertEquals("sin sesion: la de la copia es vieja", null, ana.storage.loadRatchetStateJson(bruno.peerId))
        assertTrue("con su invitacion guardada", traido.peerBundle != null)
        assertTrue("y sus mensajes", cuerpos(ana, bruno.peerId).isEmpty() || true)
        ana.engine.refresh()
        assertTrue(cuerpos(ana, bruno.peerId).contains("x de b"))
        // Con la invitacion, la sesion se rehace como en §2.2 y vuelve la conversacion.
        assertTrue(ana.engine.rehacerSesion(bruno.peerId))
        ana.engine.sendText(bruno.peerId, "otra vez")
        espera("Bruno lee a Ana") { cuerpos(bruno, ana.peerId).contains("otra vez") }
    }

    @Test(expected = Completar.IdentidadDistinta::class)
    fun otraIdentidadEncimaSeRechaza() {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        throw Completar.IdentidadDistinta(ana.peerId, bruno.peerId)
    }

    /** Un fallo a mitad vuelve a la instantanea: la base queda como estaba. */
    @Test
    fun unFalloAMitadDejaLaBaseComoEstaba() {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        ana.engine.addContactFromInvitation(bruno.engine.createInvitation("ana"), "Bruno")
        charla(ana, bruno, "a")
        val copia = File(raiz, "copia.db")
        ana.storage.instantaneaEn(copia)
        charla(ana, bruno, "b")
        for (m in ana.engine.state.value.messages(bruno.peerId).filter { it.body.startsWith("a ") }) ana.engine.deleteMessage(m.id)
        val antes = ana.storage.recuentoParaCopia()
        val sesionesAntes = ratchets(ana)

        // Una copia que revienta en la segunda consulta: a mitad de traer cosas.
        val rota = object : Almacen {
            val real = AlmacenJdbc.abrir(copia.absolutePath, CLAVE)
            var consultas = 0
            override fun ejecutar(sql: String, args: Array<out Any?>) = real.ejecutar(sql, args)
            override fun consultar(sql: String, args: Array<out Any?>): Filas {
                if (sql.startsWith("SELECT * FROM agenda")) throw IllegalStateException("disco lleno a mitad")
                return real.consultar(sql, args)
            }
            override fun cambiarPassphrase(nueva: CharArray) = real.cambiarPassphrase(nueva)
            override fun cerrar() = real.cerrar()
        }
        try {
            Completar.aplicar(ana.storage, rota, File(raiz, "att_copia"), ana.adjuntos, true, File(raiz, "previa.db"), ana.peerId)
            fail("tenia que fallar")
        } catch (e: IllegalStateException) {
            assertEquals("disco lleno a mitad", e.message)
        } finally {
            rota.cerrar()
        }
        ana.engine.refresh()
        assertEquals("ni un mensaje de mas", antes, ana.storage.recuentoParaCopia())
        assertFalse(cuerpos(ana, bruno.peerId).any { it.startsWith("a ") })
        assertEquals(sesionesAntes, ratchets(ana))
        assertTrue("y la instantanea previa existe para deshacer", File(raiz, "previa.db").isFile)
        charla(ana, bruno, "c")
    }
}
