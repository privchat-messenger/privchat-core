package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import es.secureaudit.p2pmsg.transport.Transport
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/**
 * O183 (docs/diseno-llamadas-grupo-y-directos.md): el lado que recibe un adjunto no tenía exclusión propia. Por Tor
 * todo entra por un solo hilo, pero el motor recibe también por «En persona», la malla, el Buzón y al importar un
 * paquete, cada uno en el suyo. Aquí se fuerza el caso: **los dos primeros fragmentos de la misma transferencia entran
 * a la vez por dos hilos**, entre dos motores de verdad.
 *
 * Para que el cruce no dependa de la suerte, la carpeta de adjuntos de quien recibe es un `File` que se para la
 * primera vez que el motor le pregunta el espacio libre: eso ocurre justo después de decidir «esta transferencia
 * todavía no existe» y antes de crearla. Mientras ese hilo está parado, el otro fragmento entra por otro hilo y hace
 * su trabajo entero; luego se suelta al primero. Ningún código de producción sabe de la prueba.
 *
 * Antes del arreglo: el primero, al despertar, vuelve a crear el fichero (lo trunca) y la fila (pone a cero lo
 * recibido), y el fragmento del otro —ya confirmado a quien envía— se pierde: el adjunto no llega nunca y quien lo
 * mandó lo ve entregado.
 */
class TransferenciaPorDosViasJvmTest {

    /** El transporte de quien envía: puede **retener** los sobres grandes (los fragmentos) en vez de entregarlos. */
    private class TransporteQueRetiene(private val interior: LoopbackTransport) : Transport {
        @Volatile var retener = false
        val retenidos = CopyOnWriteArrayList<ByteArray>()
        override fun listen(onMessage: (ByteArray) -> Unit) = interior.listen(onMessage)
        override fun send(address: String, data: ByteArray): Boolean {
            if (retener && data.size > 500_000) {
                // El mismo sobre reintentado no cuenta dos veces.
                if (retenidos.none { it.contentEquals(data) }) retenidos.add(data.copyOf())
                return true
            }
            return interior.send(address, data)
        }
        override fun myAddress(): String = interior.myAddress()
    }

    /** El transporte de quien recibe: guarda la entrada del motor, para llamarla desde los hilos de la prueba (las «dos vías»). */
    private class TransporteConEntrada(private val interior: LoopbackTransport) : Transport {
        @Volatile var entrada: ((ByteArray) -> Unit)? = null
        override fun listen(onMessage: (ByteArray) -> Unit) {
            entrada = onMessage
            interior.listen(onMessage)
        }
        override fun send(address: String, data: ByteArray): Boolean = interior.send(address, data)
        override fun myAddress(): String = interior.myAddress()
    }

    /** La carpeta de adjuntos que se para una vez al preguntarle el espacio libre. */
    private class CarpetaQueSePara(padre: File, nombre: String) : File(padre, nombre) {
        @Volatile var armada = false
        val dentro = CountDownLatch(1)
        val soltar = CountDownLatch(1)
        override fun getUsableSpace(): Long {
            if (armada) {
                armada = false
                dentro.countDown()
                soltar.await(30, TimeUnit.SECONDS)
            }
            return super.getUsableSpace()
        }
    }

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()

    private fun motor(etiqueta: String, transporte: (LoopbackTransport) -> Transport, adjuntos: File): ChatEngine {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()))
        return ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = transporte(LoopbackTransport("loopback://${identity.peerId}")),
            displayName = "",
            attachmentsDir = adjuntos,
            contentKey = ByteArray(32) { 1 },
        ).also { it.start(); motores.add(it) }
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-dos-vias").toFile()
    }

    @After
    fun limpiar() {
        for (m in motores) runCatching { m.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun espera(descripcion: String, ms: Long = 20_000, condicion: () -> Boolean) {
        val limite = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < limite) {
            if (condicion()) return
            Thread.sleep(50)
        }
        assertTrue("tiempo agotado esperando: $descripcion", condicion())
    }

    private fun mensajes(m: ChatEngine, peer: String) = m.state.value.messages(peer)

    @Test
    fun losDosPrimerosFragmentosALaVezPorDosViasYElAdjuntoLlegaEntero() {
        lateinit var deAna: TransporteQueRetiene
        lateinit var deBruno: TransporteConEntrada
        val carpeta = CarpetaQueSePara(raiz, "att_bruno")
        val ana = motor("ana", { TransporteQueRetiene(it).also { t -> deAna = t } }, File(raiz, "att_ana"))
        val bruno = motor("bruno", { TransporteConEntrada(it).also { t -> deBruno = t } }, carpeta)
        bruno.addContactFromInvitation(ana.createInvitation("ana"), "Ana")
        bruno.sendText(ana.peerId, "hola")
        espera("el saludo llega a Ana") { mensajes(ana, bruno.peerId).any { it.body == "hola" } }
        espera("los mapas de capacidades se cruzan") { ana.oyeNotaVozGrupo(bruno.peerId) && bruno.oyeNotaVozGrupo(ana.peerId) }
        Thread.sleep(700)
        ana.sendText(bruno.peerId, "hola a ti")
        espera("la respuesta llega a Bruno") { mensajes(bruno, ana.peerId).any { it.body == "hola a ti" } }
        espera("Ana la ve confirmada") { mensajes(ana, bruno.peerId).any { it.body == "hola a ti" && it.state == MessageState.ACKED } }

        // Un adjunto de dos fragmentos (1 MB cada uno). Sus sobres no se entregan: se quedan en la mano.
        val contenido = ByteArray(1_300_000) { (it * 31 + it / 7).toByte() }
        deAna.retener = true
        ana.sendAttachment(bruno.peerId, "plano-de-la-casa.bin", contenido)
        espera("Ana saca los dos fragmentos") { deAna.retenidos.size >= 2 }
        val sobres = deAna.retenidos.take(2)
        val entrada = deBruno.entrada
        assertNotNull("la entrada del motor de Bruno", entrada)

        // Vía 1: entra un fragmento y se queda parado justo después de ver que la transferencia aún no existe.
        carpeta.armada = true
        val via1 = thread(name = "via-1") { entrada!!(sobres[0]) }
        assertTrue("el primer fragmento llega al punto de crear la transferencia", carpeta.dentro.await(15, TimeUnit.SECONDS))
        // Vía 2: mientras tanto, el otro fragmento entra por otro hilo y hace todo lo suyo.
        val via2 = thread(name = "via-2") { entrada!!(sobres[1]) }
        via2.join(15_000)
        val via2Acabo = !via2.isAlive
        // Y ahora sigue la vía 1.
        carpeta.soltar.countDown()
        via1.join(15_000)
        via2.join(15_000)
        assertTrue("las dos vías terminan (la segunda, sin esperar a la primera: $via2Acabo)", !via1.isAlive && !via2.isAlive)

        // Lo que no puede pasar: que el adjunto no llegue. Los dos fragmentos se han confirmado a Ana, que no los va a repetir.
        deAna.retener = false
        runCatching {
            espera("el adjunto llega entero a Bruno", 8_000) { mensajes(bruno, ana.peerId).any { it.attachment?.name == "plano-de-la-casa.bin" } }
        }
        val estadoEnAna = mensajes(ana, bruno.peerId).firstOrNull { it.attachment != null }?.state
        val recibido = mensajes(bruno, ana.peerId).firstOrNull { it.attachment?.name == "plano-de-la-casa.bin" }?.attachment
        assertNotNull(
            "el adjunto NO ha llegado a Bruno (Ana lo tiene como $estadoEnAna; la segunda vía acabó sin esperar: $via2Acabo; " +
                "ficheros en su carpeta: ${carpeta.listFiles()?.map { it.name + ":" + it.length() }})",
            recibido,
        )
        assertEquals(contenido.size.toLong(), recibido!!.sizeBytes)
        assertArrayEquals("y es el mismo contenido", contenido, bruno.readAttachment(recibido.id))
    }
}
