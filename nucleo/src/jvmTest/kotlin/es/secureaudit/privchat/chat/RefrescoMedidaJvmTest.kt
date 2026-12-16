package es.secureaudit.privchat.chat

import es.secureaudit.p2pmsg.crypto.IdentityKeyPair
import es.secureaudit.p2pmsg.crypto.PrekeyBundle
import es.secureaudit.p2pmsg.storage.AlmacenJdbc
import es.secureaudit.p2pmsg.storage.SecureStorage
import es.secureaudit.p2pmsg.transport.LoopbackNetwork
import es.secureaudit.p2pmsg.transport.LoopbackTransport
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.UUID

/**
 * Lo que cuesta `refresh()` con mucho historial (2.24.0,
 * docs/diagnostico-fluidez-calculadora.md §3.4: meta ≤ 50 ms con 10 000
 * mensajes cuando solo cambió una conversación). Un motor real con 50
 * contactos y los mensajes sembrados en la base; se mide el refresco
 * completo (como antes de la 2.24.0) y el de después de un mensaje nuevo en
 * una sola conversación.
 */
class RefrescoMedidaJvmTest {

    private lateinit var raiz: File
    private lateinit var engine: ChatEngine
    private lateinit var storage: SecureStorage
    private val contactos = mutableListOf<String>()

    @Before
    fun preparar() {
        raiz = Files.createTempDirectory("privchat-refresco-medida").toFile()
        val identity = IdentityKeyPair.generate()
        storage = SecureStorage(AlmacenJdbc.abrir(File(raiz, "ana.db").absolutePath, "clave-de-prueba".toCharArray()))
        engine = ChatEngine(
            identity = identity,
            prekeys = PrekeyBundle.generate(identity),
            storage = storage,
            transport = LoopbackTransport("loopback://${identity.peerId}"),
            displayName = "Ana",
            attachmentsDir = File(raiz, "att"),
            contentKey = ByteArray(32) { 1 },
        )
        engine.start()
        repeat(CONTACTOS) { i ->
            val otro = IdentityKeyPair.generate()
            storage.upsertContact(otro.peerId, "Contacto $i", null, otro.publicBundle(), verified = i % 2 == 0)
            contactos.add(otro.peerId)
        }
    }

    @After
    fun limpiar() {
        runCatching { engine.close() }
        LoopbackNetwork.unregisterAll()
        raiz.deleteRecursively()
    }

    private fun sembrar(total: Int) {
        val ya = contactos.sumOf { storage.messagesFor(it).size }
        for (n in ya until total) {
            val peer = contactos[n % contactos.size]
            storage.enqueueMessage(
                msgId = UUID.randomUUID().toString().replace("-", ""),
                peerId = peer,
                direction = if (n % 3 == 0) "outgoing" else "incoming",
                ciphertextBlob = ByteArray(0),
                bucketSize = "TEXT",
                body = "mensaje $n con un texto de longitud normal para una conversación",
                initialState = "acked",
            )
        }
        // Un historial de verdad está leído casi entero: lo nuevo es lo que llega.
        contactos.forEach { storage.markConversationRead(it) }
    }

    /** Mediana en ms de [veces] llamadas a [bloque]. */
    private fun mediana(veces: Int, bloque: () -> Unit): Double {
        val t = (1..veces).map {
            val i = System.nanoTime()
            bloque()
            (System.nanoTime() - i) / 1_000_000.0
        }.sorted()
        return t[t.size / 2]
    }

    private fun medir(total: Int): Pair<Double, Double> {
        sembrar(total)
        // Calentar la JVM y la caché.
        repeat(5) { engine.refresh() }
        engine.refrescoSinCache = true
        val completo = try {
            mediana(9) { engine.refresh() }
        } finally {
            engine.refrescoSinCache = false
        }
        engine.refresh()
        var n = 0
        val incremental = mediana(15) {
            // Un mensaje nuevo en UNA conversación (fuera de la medida no: es lo que cuesta un evento real).
            storage.enqueueMessage(
                msgId = UUID.randomUUID().toString().replace("-", ""),
                peerId = contactos[n++ % contactos.size],
                direction = "incoming",
                ciphertextBlob = ByteArray(0),
                bucketSize = "TEXT",
                body = "nuevo",
                initialState = "acked",
            )
            engine.refresh()
        }
        System.err.println("RESULTADO refresco con $total mensajes y $CONTACTOS contactos: completo ${"%.1f".format(completo)} ms, tras un mensaje en una conversación ${"%.1f".format(incremental)} ms")
        return completo to incremental
    }

    @Test
    fun conTresMilYDiezMilMensajes() {
        medir(3_231)
        val (completo, incremental) = medir(10_000)
        assertTrue("con 10 000 mensajes el refresco tras un evento tarda $incremental ms (meta ≤ 50; completo $completo)", incremental <= 50.0)
    }

    private companion object {
        const val CONTACTOS = 50
    }
}
