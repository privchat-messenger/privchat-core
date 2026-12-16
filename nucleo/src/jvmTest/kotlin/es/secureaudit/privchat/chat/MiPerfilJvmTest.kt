package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * Mi perfil (2.30, docs/diseno-apariencia.md §19), con motores reales sobre
 * SQLite y el bus loopback: la frase de estado y la portada viajan como la
 * foto, solo a quien ha enseñado FLAG_PERFIL2; a una 2.29 le sigue llegando
 * el perfil de siempre (foto y nombre) y, cuando se actualiza, la frase.
 */
class MiPerfilJvmTest {

    private lateinit var raiz: File
    private val nodos = mutableListOf<Nodo>()

    private inner class Nodo(val etiqueta: String) {
        val identity: IdentityKeyPair = IdentityKeyPair.generate()
        val prekeys = PrekeyBundle.generate(identity)
        val storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()))
        val engine: ChatEngine = ChatEngine(
            identity = identity,
            prekeys = prekeys,
            storage = storage,
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = etiqueta,
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also {
            it.direccionesLocalesPermitidas = true
            it.start()
        }
        val peerId: String get() = identity.peerId
        fun cerrar() {
            runCatching { engine.close() }
            runCatching { storage.close() }
        }
    }

    private fun nodo(etiqueta: String) = Nodo(etiqueta).also { nodos.add(it) }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-miperfil").toFile()
        es.secureaudit.p2pmsg.Registro.sumidero = es.secureaudit.p2pmsg.SumideroConsola(es.secureaudit.p2pmsg.Registro.Nivel.INFO)
    }

    @After
    fun limpiar() {
        for (n in nodos) n.cerrar()
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, segundos: Long = 90, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + segundos * 1000
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(100)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun mensajes(n: Nodo, chat: String) = n.engine.state.value.messages(chat)
    private fun contacto(n: Nodo, peer: String) = n.engine.state.value.contacts.first { it.peerId == peer }

    /** Sesión en los dos sentidos y los bits aprendidos por los dos lados. */
    private fun presentar(a: Nodo, b: Nodo) {
        b.engine.addContactFromInvitation(a.engine.createInvitation(b.etiqueta), a.etiqueta)
        b.engine.sendText(a.peerId, "hola ${a.etiqueta}")
        espera("saludo a ${a.etiqueta}") { mensajes(a, b.peerId).any { it.body == "hola ${a.etiqueta}" } }
        a.engine.sendText(b.peerId, "hola de vuelta")
        espera("respuesta de ${a.etiqueta}") { mensajes(b, a.peerId).any { it.body == "hola de vuelta" } }
    }

    @Test
    fun laFraseYLaPortadaViajanYSeQuitan() {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        presentar(ana, bruno)
        ana.engine.ponerMiEstado("De viaje hasta el lunes 🌍")
        ana.engine.ponerMiPortada("oceano")
        assertEquals("De viaje hasta el lunes 🌍", ana.engine.miEstado())
        assertEquals("oceano", ana.engine.miPortada())
        espera("a Bruno le llega la frase y la portada") {
            contacto(bruno, ana.peerId).estado == "De viaje hasta el lunes 🌍" && contacto(bruno, ana.peerId).portada == "oceano"
        }
        // Un salto de línea no cabe en una frase de una línea.
        ana.engine.ponerMiEstado("dos\nlíneas")
        espera("frase en una línea") { contacto(bruno, ana.peerId).estado == "dos líneas" }
        // Quitarlas.
        ana.engine.ponerMiEstado("")
        ana.engine.ponerMiPortada(null)
        espera("Bruno ya no las tiene") { contacto(bruno, ana.peerId).estado == null && contacto(bruno, ana.peerId).portada == null }
        assertNull(ana.engine.miEstado())
    }

    /**
     * «Mi QR» y «Compartir enlace» (17-11): sin preguntar a quién. El QR se
     * reaprovecha mientras nadie lo use; el enlace es siempre nuevo; quien
     * entra por ellos no se llama «Mi QR» sino que se le ve su nombre con «~».
     */
    @Test
    fun miQrYMiEnlaceNoPreguntanYQuienEntraLlevaSuNombre() {
        val ana = nodo("ana")
        val bruno = nodo("bruno")
        val qr = ana.engine.invitacionDePerfil(enlace = false)
        assertEquals("abrir el QR dos veces no crea dos", qr, ana.engine.invitacionDePerfil(enlace = false))
        val enlace1 = ana.engine.invitacionDePerfil(enlace = true)
        val enlace2 = ana.engine.invitacionDePerfil(enlace = true)
        assertTrue("el enlace siempre es nuevo", enlace1 != enlace2 && enlace1 != qr)
        assertEquals("Mi QR", ana.engine.state.value.invitations.first { it.inviteId == qr }.label)

        bruno.engine.ponerMiNombre("Bruno")
        bruno.engine.addContactFromInvitation(ana.engine.invitationText(qr), "Ana")
        bruno.engine.sendText(ana.peerId, "hola por el QR")
        espera("a Ana le llega") { mensajes(ana, bruno.peerId).any { it.body == "hola por el QR" } }
        // El nombre visible viaja cuando Bruno sabe que Ana lo lee (al recibir algo suyo), como siempre.
        ana.engine.sendText(bruno.peerId, "hola, Bruno")
        espera("a Bruno le llega") { mensajes(bruno, ana.peerId).any { it.body == "hola, Bruno" } }
        runCatching { espera("Ana ve a Bruno por su nombre visible") { contacto(ana, bruno.peerId).name == "~Bruno" } }
            .onFailure { throw AssertionError("Ana lo ve como «${contacto(ana, bruno.peerId).name}»") }
        // Usado, el QR siguiente ya es otro.
        espera("el QR consta como usado") { ana.engine.state.value.invitations.first { it.inviteId == qr }.useCount > 0 }
        assertTrue(ana.engine.invitacionDePerfil(enlace = false) != qr)
    }

    @Test
    fun aUna229LeLlegaLaFotoSinFraseYLaFraseCuandoSeActualiza() {
        val ana = nodo("ana")
        val viejo = nodo("viejo")
        viejo.engine.anunciaPerfil2 = false
        presentar(ana, viejo)
        ana.engine.ponerMiFoto(ByteArray(500) { (it * 3).toByte() })
        ana.engine.ponerMiEstado("Hola")
        espera("al viejo le llega la foto") { contacto(viejo, ana.peerId).foto != null }
        Thread.sleep(1500)
        assertNull("a una 2.29 no se le manda la frase (tiraría el perfil entero)", contacto(viejo, ana.peerId).estado)
        assertNotNull(contacto(viejo, ana.peerId).foto)
        // Se actualiza: al escribir enseña el bit y le llega la frase.
        viejo.engine.anunciaPerfil2 = true
        viejo.engine.sendText(ana.peerId, "ya me he actualizado")
        espera("Ana aprende el bit") { mensajes(ana, viejo.peerId).any { it.body == "ya me he actualizado" } }
        espera("y al actualizado le llega la frase") { contacto(viejo, ana.peerId).estado == "Hola" }
        assertNotNull("la foto sigue", contacto(viejo, ana.peerId).foto)
    }
}
