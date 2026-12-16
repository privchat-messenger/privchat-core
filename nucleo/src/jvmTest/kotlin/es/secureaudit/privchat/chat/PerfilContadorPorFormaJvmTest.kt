package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.p2pmsg.transport.Transport
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * O297 (29-11-2026): la frase de estado y la portada que no le llegaban a quien se actualizaba desde la 2.29.
 *
 * Con motores reales sobre SQLite y el bus loopback. Quien recibe es siempre un motor **sin tocar en lo que recibe**
 * (`receivePerfil` solo aplica un contador mayor que el que tiene, que es lo que hacen la 2.30.0 y la 2.31.0
 * publicadas); el arreglo está solo en quien manda, y `perfilComoLa231` lo apaga para tener el fallo delante.
 */
class PerfilContadorPorFormaJvmTest {

    private lateinit var raiz: File
    private val nodos = mutableListOf<Nodo>()

    /** Cuenta los sobres que salen hacia cada dirección: para saber cuántos mensajes de más cuesta. */
    private class Cuenta(val base: LoopbackTransport) : Transport by base {
        val enviados = ConcurrentHashMap<String, AtomicInteger>()
        override fun send(address: String, data: ByteArray): Boolean {
            enviados.getOrPut(address) { AtomicInteger() }.incrementAndGet()
            return base.send(address, data)
        }
        fun hacia(direccion: String): Int = enviados[direccion]?.get() ?: 0
    }

    private inner class Nodo(val etiqueta: String, private var comoLa231: Boolean) {
        val identity: IdentityKeyPair = IdentityKeyPair.generate()
        val prekeys = PrekeyBundle.generate(identity)
        val direccion = "loopback://${identity.peerId}"
        var transporte = Cuenta(LoopbackTransport(direccion))
        var storage = abrir()
        var engine: ChatEngine = crear()
        val peerId: String get() = identity.peerId

        private fun abrir() = SecureStorage(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()))

        private fun crear(): ChatEngine = ChatEngine(
            identity = identity,
            prekeys = prekeys,
            storage = storage,
            transport = transporte,
            displayName = etiqueta,
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also {
            it.direccionesLocalesPermitidas = true
            it.perfilComoLa231 = comoLa231
            it.start()
        }

        /** La app se cierra y vuelve a abrirse sobre la misma base; con [arreglado], ya con el arreglo. */
        fun reiniciar(arreglado: Boolean) {
            engine.close()
            runCatching { transporte.base.stop() }
            comoLa231 = !arreglado
            transporte = Cuenta(LoopbackTransport(direccion))
            storage = abrir()
            engine = crear()
        }

        fun cerrar() {
            runCatching { engine.close() }
            runCatching { transporte.base.stop() }
            runCatching { storage.close() }
        }
    }

    private fun nodo(etiqueta: String, comoLa231: Boolean = false) = Nodo(etiqueta, comoLa231).also { nodos.add(it) }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-o297").toFile()
        es.secureaudit.p2pmsg.Registro.sumidero = es.secureaudit.p2pmsg.SumideroConsola(es.secureaudit.p2pmsg.Registro.Nivel.INFO)
    }

    @After
    fun limpiar() {
        for (n in nodos) n.cerrar()
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, segundos: Long = 60, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + segundos * 1000
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(50)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun mensajes(n: Nodo, chat: String) = n.engine.state.value.messages(chat)
    private fun contacto(n: Nodo, peer: String) = n.engine.state.value.contacts.first { it.peerId == peer }
    private fun contadorQueTiene(n: Nodo, peer: String) = n.storage.listContacts().first { it.peerId == peer }.fotoVersion
    private var serie = 0

    /** [de] escribe a [a] y se espera a que llegue. */
    private fun escribe(de: Nodo, a: Nodo, texto: String = "texto ${++serie}") {
        de.engine.sendText(a.peerId, texto)
        espera("a ${a.etiqueta} le llega «$texto»") { mensajes(a, de.peerId).any { it.body == texto } }
    }

    private fun presentar(a: Nodo, b: Nodo) {
        b.engine.addContactFromInvitation(a.engine.createInvitation(b.etiqueta), a.etiqueta)
        escribe(b, a, "hola ${a.etiqueta}")
        escribe(a, b, "hola de vuelta")
    }

    /** Lo que ya no cambia más: que la cola de [n] hacia [peer] se ha vaciado y ha pasado un rato sin nada nuevo. */
    private fun reposo(vararg nodos: Nodo) {
        var antes = -1
        var quieto = 0
        val limite = System.currentTimeMillis() + 30_000
        while (System.currentTimeMillis() < limite && quieto < 8) {
            Thread.sleep(250)
            val ahora = nodos.sumOf { n -> n.transporte.enviados.values.sumOf { it.get() } }
            if (ahora == antes) quieto++ else quieto = 0
            antes = ahora
        }
    }

    /** Ana con foto, frase y portada; «viejo» emparejado con ella sin enseñar que lee la frase (una 2.29). */
    private fun anaYUna229(anaComoLa231: Boolean): Pair<Nodo, Nodo> {
        val ana = nodo("ana", comoLa231 = anaComoLa231)
        val viejo = nodo("viejo")
        viejo.engine.anunciaPerfil2 = false
        presentar(ana, viejo)
        ana.engine.ponerMiFoto(ByteArray(500) { (it * 3).toByte() })
        ana.engine.ponerMiEstado("Hola")
        ana.engine.ponerMiPortada("oceano")
        espera("al viejo le llega la foto") { contacto(viejo, ana.peerId).foto != null }
        reposo(ana, viejo)
        assertNull("a una 2.29 no se le manda la frase", contacto(viejo, ana.peerId).estado)
        return ana to viejo
    }

    /** La 2.29 escribe (y con eso le sale el perfil de ahora, sin la frase) y después se actualiza y vuelve a escribir. */
    private fun escribeYLuegoSeActualiza(ana: Nodo, viejo: Nodo) {
        val antes = contadorQueTiene(viejo, ana.peerId)
        escribe(viejo, ana, "sigo en la 2.29")
        espera("al viejo le sale el perfil de ahora, sin la frase") { contadorQueTiene(viejo, ana.peerId) > antes }
        assertNull(contacto(viejo, ana.peerId).estado)
        reposo(ana, viejo)
        viejo.engine.anunciaPerfil2 = true
        escribe(viejo, ana, "ya me he actualizado")
    }

    @Test
    fun quienEscribeEstandoEnLa229YLuegoSeActualizaRecibeLaFraseYLaPortada() {
        val (ana, viejo) = anaYUna229(anaComoLa231 = false)
        escribeYLuegoSeActualiza(ana, viejo)
        espera("y al actualizado le llegan la frase y la portada") {
            contacto(viejo, ana.peerId).estado == "Hola" && contacto(viejo, ana.peerId).portada == "oceano"
        }
        assertNotNull("la foto sigue", contacto(viejo, ana.peerId).foto)
    }

    /** El fallo, tal cual está en la calle: con quien manda como la 2.31, la frase no llega. Es el control de la de arriba. */
    @Test
    fun conQuienMandaComoLa231ElActualizadoSeQuedaSinLaFrase() {
        val (ana, viejo) = anaYUna229(anaComoLa231 = true)
        escribeYLuegoSeActualiza(ana, viejo)
        reposo(ana, viejo)
        assertNull("con la 2.31 publicada mandando, la frase no llega (O297)", contacto(viejo, ana.peerId).estado)
        assertNull(contacto(viejo, ana.peerId).portada)
        assertTrue("y Ana sí sabe ya que la lee", ana.storage.listContacts().first { it.peerId == viejo.peerId }.soportaPerfil2)
    }

    /**
     * La pareja que ya estaba atascada en la calle: quien manda se actualiza a la versión con el arreglo, y a la
     * siguiente señal de vida del otro le sale el perfil entero. Una vez: al volver a abrir no vuelve a salir.
     */
    @Test
    fun laParejaAtascadaSeCuraCuandoSeActualizaQuienMandaYElOtroDaSenalDeVida() {
        val (ana, viejo) = anaYUna229(anaComoLa231 = true)
        escribeYLuegoSeActualiza(ana, viejo)
        reposo(ana, viejo)
        assertNull("atascada", contacto(viejo, ana.peerId).estado)

        val atascado = contadorQueTiene(viejo, ana.peerId)
        ana.reiniciar(arreglado = true)
        reposo(ana, viejo)
        assertNull("actualizarse quien manda no manda el perfil por sí solo", contacto(viejo, ana.peerId).estado)
        assertEquals("hasta que el otro dé señal de vida no sale nada", atascado, contadorQueTiene(viejo, ana.peerId))

        escribe(viejo, ana, "hola otra vez")
        espera("la frase y la portada, por fin") {
            contacto(viejo, ana.peerId).estado == "Hola" && contacto(viejo, ana.peerId).portada == "oceano"
        }
        // Y es una vez: otra apertura y otra señal de vida no vuelven a sacar el perfil.
        reposo(ana, viejo)
        val contador = contadorQueTiene(viejo, ana.peerId)
        ana.reiniciar(arreglado = true)
        escribe(viejo, ana, "y otra")
        reposo(ana, viejo)
        assertEquals("el perfil no vuelve a salir", contador, contadorQueTiene(viejo, ana.peerId))
    }

    /**
     * Lo que cuesta: cuando un contacto se actualiza, el perfil le vuelve a salir **a él** y a nadie más. Carla, que
     * ya leía la frase y la tiene, no recibe ni un sobre.
     */
    @Test
    fun queUnContactoSeActualiceNoLeCuestaNiUnSobreALosDemas() {
        val ana = nodo("ana")
        val viejo = nodo("viejo")
        val carla = nodo("carla")
        viejo.engine.anunciaPerfil2 = false
        presentar(ana, viejo)
        presentar(ana, carla)
        ana.engine.ponerMiFoto(ByteArray(500) { (it * 3).toByte() })
        ana.engine.ponerMiEstado("Hola")
        espera("a Carla, que la lee, le llega la frase") { contacto(carla, ana.peerId).estado == "Hola" }
        espera("al viejo, la foto") { contacto(viejo, ana.peerId).foto != null }
        reposo(ana, viejo, carla)

        val haciaCarla = ana.transporte.hacia(carla.direccion)
        val contadorDeCarla = contadorQueTiene(carla, ana.peerId)
        escribeYLuegoSeActualiza(ana, viejo)
        espera("al actualizado le llega la frase") { contacto(viejo, ana.peerId).estado == "Hola" }
        reposo(ana, viejo, carla)
        assertEquals("ni un sobre de más a Carla", haciaCarla, ana.transporte.hacia(carla.direccion))

        // Y cuando Carla dé señal de vida, tampoco: lo que tiene sigue siendo lo último.
        escribe(carla, ana, "hola, soy Carla")
        reposo(ana, carla)
        assertEquals("a Carla no le vuelve a salir el perfil", contadorDeCarla, contadorQueTiene(carla, ana.peerId))
        // Un cambio de verdad sí les llega a los dos, por encima de lo que tienen.
        ana.engine.ponerMiEstado("De viaje")
        espera("el cambio llega a los dos") { contacto(carla, ana.peerId).estado == "De viaje" && contacto(viejo, ana.peerId).estado == "De viaje" }
    }

    /** Lo mismo con el nombre visible (2.15): quien no lo leía, recibió el perfil sin él y luego enseña que lo lee. */
    @Test
    fun elNombreVisibleLeLlegaAQuienAprendeALeerloDespuesDeTenerElPerfil() {
        val ana = nodo("ana")
        val viejo = nodo("viejo")
        viejo.engine.anunciaGrande = false
        viejo.engine.anunciaPerfil2 = false
        presentar(ana, viejo)
        ana.engine.ponerMiFoto(ByteArray(500) { (it * 3).toByte() })
        ana.engine.ponerMiNombre("Ana")
        espera("al viejo le llega la foto") { contacto(viejo, ana.peerId).foto != null }
        reposo(ana, viejo)
        val antes = contadorQueTiene(viejo, ana.peerId)
        escribe(viejo, ana, "sigo en la 2.14")
        espera("le sale el perfil de ahora, sin el nombre") { contadorQueTiene(viejo, ana.peerId) > antes }
        reposo(ana, viejo)
        viejo.engine.anunciaGrande = true
        escribe(viejo, ana, "ya leo el nombre")
        espera("y ahora le llega el nombre") { viejo.storage.listContacts().first { it.peerId == ana.peerId }.nombreVisible == "Ana" }
    }
}
