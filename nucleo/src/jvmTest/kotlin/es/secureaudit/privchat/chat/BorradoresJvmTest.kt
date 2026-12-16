package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.PurgaCopia
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Los borradores por chat (2.22.1, docs/implementacion.md §4.125): se guardan
 * cifrados en la base, se recuperan, se borran en cada caso que toca y no
 * viajan ni en la copia periódica ni en la mudanza.
 */
class BorradoresJvmTest {

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()

    private class Motor(val engine: ChatEngine, val storage: SecureStorage, val ruta: File)

    private fun motor(etiqueta: String): Motor {
        val identity = IdentityKeyPair.generate()
        val ruta = File(raiz, "$etiqueta.db")
        val storage = SecureStorage(AlmacenJdbc.abrir(ruta.absolutePath, "clave-de-prueba".toCharArray()))
        val engine = ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also { it.start(); motores.add(it) }
        return Motor(engine, storage, ruta)
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-borradores").toFile()
    }

    @After
    fun limpiar() {
        for (m in motores) runCatching { m.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun emparejar(a: ChatEngine, b: ChatEngine) {
        b.addContactFromInvitation(a.createInvitation("b"), "a")
        b.sendText(a.peerId, "hola")
        val limite = System.currentTimeMillis() + 20_000
        while (System.currentTimeMillis() < limite && a.state.value.contact(b.peerId) == null) Thread.sleep(50)
        assertTrue("el contacto no llego", a.state.value.contact(b.peerId) != null)
    }

    @Test
    fun seGuardaCifradoYSeRecuperaConOtraInstancia() {
        val ana = motor("ana")
        val estado = EstadoChats(ana.storage)
        estado.guardarBorrador("chat-1", "lo que estaba escribiendo\ncon dos lineas")
        val otra = EstadoChats(ana.storage).also { it.refresh() }
        assertEquals("lo que estaba escribiendo\ncon dos lineas", otra.de("chat-1").borrador)
        // Y no esta en claro en el fichero de la base (SQLCipher).
        val bytes = ana.ruta.readBytes()
        assertTrue("el borrador aparece en claro en la base", !String(bytes, Charsets.ISO_8859_1).contains("estaba escribiendo"))
    }

    @Test
    fun ponerSoloEnMemoriaNoTocaLaBaseYGuardarSi() {
        val ana = motor("ana")
        val estado = EstadoChats(ana.storage)
        estado.ponerBorrador("chat-1", "a medias")
        assertEquals("a medias", estado.de("chat-1").borrador)
        assertEquals("", EstadoChats(ana.storage).also { it.refresh() }.de("chat-1").borrador)
        estado.guardarBorrador("chat-1", "a medias")
        assertEquals("a medias", EstadoChats(ana.storage).also { it.refresh() }.de("chat-1").borrador)
    }

    @Test
    fun alEnviarElBorradorVacioDesapareceLaFila() {
        val ana = motor("ana")
        val estado = EstadoChats(ana.storage)
        estado.guardarBorrador("chat-1", "texto")
        estado.guardarBorrador("chat-1", "")
        assertTrue("la fila vacia no se borro", ana.storage.estadoDeChats()["chat-1"] == null)
        estado.guardarBorrador("chat-1", "   ")
        assertTrue("un borrador en blanco se guardo", ana.storage.estadoDeChats()["chat-1"] == null)
    }

    @Test
    fun vaciarLaConversacionBorraElBorradorYConservaLoDemas() {
        val ana = motor("ana")
        val bruno = motor("bruno")
        emparejar(ana.engine, bruno.engine)
        val estado = EstadoChats(ana.storage)
        ana.engine.onEstadoChatCambia = { estado.refresh() }
        estado.silenciar(bruno.engine.peerId, true)
        estado.guardarBorrador(bruno.engine.peerId, "sin enviar")
        ana.engine.clearConversation(bruno.engine.peerId)
        assertEquals("", estado.de(bruno.engine.peerId).borrador)
        assertEquals("", ana.storage.estadoDeChats()[bruno.engine.peerId]?.borrador.orEmpty())
        assertTrue("vaciar quito el silenciado", estado.de(bruno.engine.peerId).silenciado)
    }

    @Test
    fun borrarElContactoOElGrupoBorraSuBorrador() {
        val ana = motor("ana")
        val bruno = motor("bruno")
        emparejar(ana.engine, bruno.engine)
        val estado = EstadoChats(ana.storage)
        ana.engine.onEstadoChatCambia = { estado.refresh() }
        estado.guardarBorrador(bruno.engine.peerId, "para bruno")
        ana.engine.deleteContact(bruno.engine.peerId)
        assertTrue(ana.storage.estadoDeChats()[bruno.engine.peerId] == null)
        assertEquals("", estado.de(bruno.engine.peerId).borrador)

        val carla = motor("carla")
        emparejar(ana.engine, carla.engine)
        val grupo = ana.engine.createGroup("Quedada", listOf(carla.engine.peerId))
        estado.guardarBorrador(grupo, "para el grupo")
        ana.engine.deleteGroupLocal(grupo)
        assertTrue(ana.storage.estadoDeChats()[grupo] == null)
        assertEquals("", estado.de(grupo).borrador)
    }

    @Test
    fun laCopiaPeriodicaNoLlevaBorradoresPeroSiLaNotaYElSilenciado() {
        val ana = motor("ana")
        val estado = EstadoChats(ana.storage)
        estado.guardarBorrador("solo-borrador", "nadie debe verlo en la copia")
        estado.guardarBorrador("con-nota", "tampoco esto")
        estado.nota("con-nota", "mi nota")
        estado.silenciar("con-nota", true)
        val instantanea = File(raiz, "instantanea.db")
        ana.storage.instantaneaEn(instantanea)
        val copia = AlmacenJdbc.abrir(instantanea.absolutePath, "clave-de-prueba".toCharArray())
        PurgaCopia.aplicar(copia)
        val enCopia = SecureStorage(copia).estadoDeChats()
        copia.cerrar()
        assertTrue("la fila de solo borrador viajo", enCopia["solo-borrador"] == null)
        assertEquals("", enCopia["con-nota"]?.borrador)
        assertEquals("mi nota", enCopia["con-nota"]?.nota)
        assertTrue(enCopia["con-nota"]?.silenciado == true)
        // La base viva sigue con sus borradores: la purga es sobre la copia.
        assertEquals("tampoco esto", EstadoChats(ana.storage).also { it.refresh() }.de("con-nota").borrador)
    }

    @Test
    fun antesDeLaMudanzaSeBorranTodosLosBorradores() {
        val ana = motor("ana")
        val estado = EstadoChats(ana.storage)
        estado.guardarBorrador("a", "uno")
        estado.guardarBorrador("b", "dos")
        estado.nota("b", "nota de b")
        estado.borrarBorradores()
        assertEquals("", estado.de("a").borrador)
        assertEquals("", estado.de("b").borrador)
        assertEquals("nota de b", estado.de("b").nota)
        assertTrue(ana.storage.estadoDeChats()["a"] == null)
    }
}
