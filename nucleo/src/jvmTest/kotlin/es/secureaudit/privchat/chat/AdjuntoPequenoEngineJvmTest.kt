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
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Los adjuntos en el bucket minimo (docs/diseno-videollamadas.md §7.3, y
 * desde el 05-09-2026 por la tarde para TODOS los adjuntos, no solo los
 * clips) y la cola sin doble envio, entre dos motores de verdad.
 *
 * Lo que fija esta prueba:
 *
 * 1. Una nota corta de ~13 KB llega entera, con su nombre, y el receptor la
 *    reensambla por el camino de fragmentos de siempre.
 * 2. En el cable ocupa el sobre de TEXT_LARGE —**16 561 bytes**— y no el de
 *    1 MB. Es la propiedad por la que la voz a pulsar existe.
 * 3. Una nota de voz de 60 KB va en el sobre de 256 KB (262 321 bytes), y lo
 *    que no cabe en un paquete se fragmenta en 1 MB como siempre.
 * 4. **Un sobre no se escribe dos veces** aunque dos hilos reintenten a la
 *    vez (el boton «Ahora» durante un envio que tarda), y el ACK de un
 *    fragmento no reenvia los fragmentos que aun esperan el suyo (la prueba
 *    3, con dos fragmentos, emite exactamente dos sobres: fallo 61).
 */
class AdjuntoPequenoEngineJvmTest {

    /** Sobre TEXT: 1201 bytes (auditoria-cadena-comunicacion.md); la sobrecarga son 177. */
    private val SOBRECARGA_SOBRE = 1201 - 1024
    private val SOBRE_TEXT_LARGE = 16 * 1024 + SOBRECARGA_SOBRE
    private val SOBRE_SMALL = 256 * 1024 + SOBRECARGA_SOBRE
    private val SOBRE_FRAGMENT = 1024 * 1024 + SOBRECARGA_SOBRE

    /**
     * Mira pasar los bytes sin tocarlos —es lo que veria el guardia, en
     * tamaño— y, si se le pide, tarda en escribirlos como tarda un flujo Tor.
     */
    private class TransporteEspia(private val interior: LoopbackTransport) : Transport {
        val enviados = CopyOnWriteArrayList<ByteArray>()
        val tamanos: List<Int> get() = enviados.map { it.size }

        /** Quien mando cada sobre: el hilo y por donde venia dentro del motor. Solo para explicar un fallo. */
        val quien = CopyOnWriteArrayList<String>()

        @Volatile
        var retardoMs: Long = 0

        override fun listen(onMessage: (ByteArray) -> Unit) = interior.listen(onMessage)
        override fun send(address: String, data: ByteArray): Boolean {
            if (retardoMs > 0) Thread.sleep(retardoMs)
            enviados.add(data.copyOf())
            quien.add(
                Thread.currentThread().name + ": " + Throwable().stackTrace
                    .filter { it.className.endsWith("ChatEngine") }.take(7)
                    .joinToString(" < ") { "${it.methodName}:${it.lineNumber}" },
            )
            return interior.send(address, data)
        }
        override fun myAddress(): String = interior.myAddress()
    }

    private lateinit var raiz: File
    private val motores = mutableListOf<ChatEngine>()

    private fun motor(etiqueta: String): Pair<ChatEngine, TransporteEspia> {
        val identity = IdentityKeyPair.generate()
        val storage = SecureStorage(
            AlmacenJdbc.abrir(File(raiz, "$etiqueta.db").absolutePath, "clave-de-prueba".toCharArray()),
        )
        val espia = TransporteEspia(LoopbackTransport("loopback://${identity.peerId}"))
        val engine = ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = espia,
            displayName = "",
            attachmentsDir = File(raiz, "att_$etiqueta"),
            contentKey = ByteArray(32) { 1 },
        ).also { it.start(); motores.add(it) }
        return engine to espia
    }

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-adjunto-pequeno").toFile()
    }

    @After
    fun limpiar() {
        for (m in motores) runCatching { m.close() }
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

    private fun mensajes(m: ChatEngine, peer: String) = m.state.value.messages(peer)

    /** Dos motores con sesion en los dos sentidos, para que el siguiente sobre no lleve handshake. */
    /**
     * Espera a que los dos se hayan cruzado el mapa de capacidades (fase 1 de
     * las llamadas en grupo): es un sobre mas en cada sentido justo despues
     * del primer saludo, y para el otro cuenta como señal de vida, que reaviva
     * su cola. Lo que esta clase mide despues (sobres en el cable, uno a uno)
     * parte de una conversacion ya en calma: una señal de vida a destiempo
     * reaviva la cola y puede mandar un sobre dos veces. No es por O179.
     */
    private fun asentarCapacidades(a: ChatEngine, b: ChatEngine) {
        espera("los mapas de capacidades se cruzan") { a.oyeNotaVozGrupo(b.peerId) && b.oyeNotaVozGrupo(a.peerId) }
        // Y sus confirmaciones, que van detras.
        Thread.sleep(700)
    }

    private fun emparejados(): Pair<Pair<ChatEngine, TransporteEspia>, Pair<ChatEngine, TransporteEspia>> {
        val ana = motor("ana")
        val bruno = motor("bruno")
        bruno.first.addContactFromInvitation(ana.first.createInvitation("ana"), "Ana")
        bruno.first.sendText(ana.first.peerId, "hola")
        espera("el saludo llega a Ana") { mensajes(ana.first, bruno.first.peerId).any { it.body == "hola" } }
        asentarCapacidades(ana.first, bruno.first)
        ana.first.sendText(bruno.first.peerId, "hola a ti")
        espera("la respuesta llega a Bruno") { mensajes(bruno.first, ana.first.peerId).any { it.body == "hola a ti" } }
        // El motor pinta el mensaje antes de mandar su ACK: sin esperar a que
        // Ana lo vea confirmado, con la maquina cargada ese ACK de Bruno caia
        // despues de que la prueba contara sus sobres (28-09).
        espera("Ana ve su respuesta confirmada") {
            mensajes(ana.first, bruno.first.peerId).any { it.body == "hola a ti" && it.state == MessageState.ACKED }
        }
        return ana to bruno
    }

    @Test
    fun unClipViajaEnUnSoloSobreDe16KBYLlegaEntero() {
        val (ana, bruno) = emparejados()
        val clip = ByteArray(13_000) { (it * 31).toByte() }
        val antes = bruno.second.tamanos.size

        bruno.first.sendAttachment(ana.first.peerId, "voz-20260905-120000.opus", clip)

        espera("el clip llega a Ana") {
            mensajes(ana.first, bruno.first.peerId).any { it.attachment?.name == "voz-20260905-120000.opus" }
        }
        val recibido = mensajes(ana.first, bruno.first.peerId).first { it.attachment != null }.attachment!!
        assertArrayEquals(clip, ana.first.readAttachment(recibido.id))
        assertEquals(clip.size.toLong(), recibido.sizeBytes)

        // Lo que salio de Bruno despues del emparejamiento: exactamente un
        // sobre, y del tamaño del bucket de 16 KB. Ni fragmentos de 1 MB ni
        // nada mas.
        val nuevos = bruno.second.tamanos.drop(antes)
        val iguales = bruno.second.enviados.drop(antes).let { s -> s.size > 1 && s.all { it.contentEquals(s[0]) } }
        assertEquals(
            "sobres emitidos: $nuevos (¿el mismo sobre repetido? $iguales); quien: ${bruno.second.quien.drop(antes)}",
            listOf(SOBRE_TEXT_LARGE), nuevos,
        )

        // Y Ana lo confirma: el ack es el de un fragmento (indice 0), asi que
        // el adjunto de Bruno pasa a entregado.
        espera("Bruno ve el clip confirmado") {
            mensajes(bruno.first, ana.first.peerId).any {
                it.attachment != null && it.state == MessageState.ACKED
            }
        }
    }

    @Test
    fun unaNotaDeVozVaEnElBucketDe256KBYLoGrandeSeFragmenta() {
        val (ana, bruno) = emparejados()
        val antes = bruno.second.tamanos.size

        // 60 KB de AAC: hasta la 1.10.x eran 1 048 753 bytes en el cable.
        val nota = ByteArray(60_000) { (it * 13).toByte() }
        bruno.first.sendAttachment(ana.first.peerId, "nota-voz-20260905-120000.aac", nota)
        espera("la nota llega a Ana") {
            mensajes(ana.first, bruno.first.peerId).any { it.attachment?.name == "nota-voz-20260905-120000.aac" }
        }
        assertEquals("sobres emitidos", listOf(SOBRE_SMALL), bruno.second.tamanos.drop(antes))
        val recibida = mensajes(ana.first, bruno.first.peerId).first { it.attachment?.name?.startsWith("nota-") == true }.attachment!!
        assertArrayEquals(nota, ana.first.readAttachment(recibida.id))

        // 300 KB: no cabe en 256 KB, va en un fragmento de 1 MB.
        val foto = ByteArray(300_000) { (it * 7).toByte() }
        val antesFoto = bruno.second.tamanos.size
        bruno.first.sendAttachment(ana.first.peerId, "foto.jpg", foto)
        espera("la foto llega") { mensajes(ana.first, bruno.first.peerId).any { it.attachment?.name == "foto.jpg" } }
        assertEquals(listOf(SOBRE_FRAGMENT), bruno.second.tamanos.drop(antesFoto))

        // 1,5 MB: dos fragmentos de 1 MB, como siempre.
        val grande = ByteArray(1_500_000) { (it * 3).toByte() }
        val antesGrande = bruno.second.tamanos.size
        bruno.first.sendAttachment(ana.first.peerId, "grande.bin", grande)
        // Con dos fragmentos, entre el primero y el segundo hay una burbuja
        // «recibiendo» (1.18.0): se espera al adjunto completo.
        espera("lo grande llega") { mensajes(ana.first, bruno.first.peerId).any { it.attachment?.name == "grande.bin" && it.attachment?.enCurso == false } }
        val sobresGrande = bruno.second.enviados.drop(antesGrande)
        val repetidos = sobresGrande.indices.filter { i -> (0 until i).any { sobresGrande[it].contentEquals(sobresGrande[i]) } }
        assertEquals(
            "sobres de lo grande (repetidos byte a byte: $repetidos); quien: ${bruno.second.quien.drop(antesGrande)}",
            listOf(SOBRE_FRAGMENT, SOBRE_FRAGMENT), sobresGrande.map { it.size },
        )
        val recibido = mensajes(ana.first, bruno.first.peerId).first { it.attachment?.name == "grande.bin" && it.attachment?.enCurso == false }.attachment!!
        assertArrayEquals(grande, ana.first.readAttachment(recibido.id))
    }

    @Test
    fun unTextoDiminutoComoAdjuntoCabeEnElBucketDeTexto() {
        // pickBucket elige el minimo: 500 bytes de carga caben en TEXT (1 KB),
        // y el receptor lo reensambla igual. No es el caso de la voz a
        // pulsar (un clip real siempre pasa de 1 KB), pero fija que la regla
        // es «el minimo que lo contenga» y no «siempre 16 KB».
        val (ana, bruno) = emparejados()
        val antes = bruno.second.tamanos.size
        bruno.first.sendAttachment(ana.first.peerId, "mini.bin", ByteArray(500) { 7 })
        espera("llega") { mensajes(ana.first, bruno.first.peerId).any { it.attachment?.name == "mini.bin" } }
        assertEquals(listOf(1201), bruno.second.tamanos.drop(antes))
    }

    @Test
    fun unSobreNoSeEscribeDosVecesAunqueDosHilosReintentenALaVez() {
        // El fallo 61: mientras un hilo escribia un sobre (segundos por Tor),
        // el boton «Ahora» leia la misma fila como pendiente y la escribia
        // otra vez. Aqui el transporte tarda 400 ms, como un flujo caliente
        // con mala suerte, y el «Ahora» llega a mitad.
        val (ana, bruno) = emparejados()
        bruno.second.retardoMs = 400
        val antes = bruno.second.enviados.size

        val envio = Thread { bruno.first.sendText(ana.first.peerId, "una sola vez") }
        envio.start()
        Thread.sleep(150) // dentro del send
        bruno.first.retryNow(ana.first.peerId, todo = true) // el boton «Ahora»
        envio.join()
        espera("llega") { mensajes(ana.first, bruno.first.peerId).any { it.body == "una sola vez" } }

        val nuevos = bruno.second.enviados.drop(antes)
        assertEquals("sobres emitidos: ${nuevos.map { it.size }}", 1, nuevos.count { it.size == 1201 })
        // Y, en general, ningun sobre repetido byte a byte.
        assertEquals(nuevos.size, nuevos.map { it.toList() }.toSet().size)
    }
}
