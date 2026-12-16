package es.secureaudit.p2pmsg.storage

import es.secureaudit.p2pmsg.protocol.RetryPolicy
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * La cola de reintentos contra una base cifrada de verdad, en la JVM. Es el
 * mismo test que `RetryQueueTest` (androidTest) sobre el otro almacen: los
 * dos tienen que dar lo mismo, y eso es lo que hace de la interfaz `Almacen`
 * una costura y no una fuente de divergencia.
 */
class RetryQueueJvmTest {

    private lateinit var dir: File
    private lateinit var storage: SecureStorage

    @Before
    fun abrir() {
        dir = Files.createTempDirectory("privchat-cola").toFile()
        storage = SecureStorage(AlmacenJdbc.abrir(File(dir, "cola.db").absolutePath, "clave-de-prueba".toCharArray()))
    }

    @After
    fun cerrar() {
        storage.close()
        dir.deleteRecursively()
    }

    private fun encolarSaliente(id: String, peer: String = "peer1") {
        storage.enqueueMessage(
            msgId = id,
            peerId = peer,
            direction = "outgoing",
            ciphertextBlob = ByteArray(16) { 7 },
            bucketSize = "small",
            body = "hola",
        )
    }

    @Test
    fun unMensajeFallidoSigueSiendoRecuperable() {
        encolarSaliente("m1")
        storage.markState("m1", "failed")
        assertTrue(storage.pendingOutgoingIds("peer1").contains("m1"))
    }

    @Test
    fun unMensajeConfirmadoNoRevive() {
        encolarSaliente("m2")
        storage.markState("m2", "acked")
        assertTrue(!storage.pendingOutgoingIds("peer1").contains("m2"))
    }

    @Test
    fun elReintentoManualReiniciaLaSecuencia() {
        encolarSaliente("m3")
        repeat(6) { storage.rescheduleAsPending("m3", 1800.0) }
        storage.markState("m3", "pending")
        storage.scheduleNow("m3")

        val pendiente = storage.dueForRetry("peer1").firstOrNull { it.id == "m3" }
        assertTrue("el mensaje debe estar listo para reintentarse ya", pendiente != null)
        assertEquals(0, pendiente!!.attemptCount)
        assertEquals(RetryPolicy.BACKOFF_SECONDS.first(), RetryPolicy.nextBackoff(pendiente.attemptCount), 0.001)
    }

    /**
     * El fallo 3 de implementacion.md, en la JVM: comparar un numero con un
     * parametro de TEXTO en SQLite siempre da verdadero. `dueForRetry` filtra
     * por `next_retry_at` con `CAST(? AS REAL)`; si el almacen JDBC enlazara
     * distinto, un mensaje con reintento en el futuro saldria como vencido.
     */
    @Test
    fun elBackoffFrenaDeVerdad() {
        encolarSaliente("m5")
        storage.rescheduleAsPending("m5", 1800.0)
        assertTrue(
            "un mensaje reprogramado a media hora no puede estar vencido ya",
            storage.dueForRetry("peer1").none { it.id == "m5" },
        )
        storage.scheduleNow("m5")
        assertTrue(storage.dueForRetry("peer1").any { it.id == "m5" })
    }

    @Test
    fun laColaExponeCuandoSeCreoElMensaje() {
        val antes = System.currentTimeMillis() / 1000.0
        encolarSaliente("m4")
        val despues = System.currentTimeMillis() / 1000.0
        val pendiente = storage.dueForRetry("peer1").first { it.id == "m4" }
        assertTrue(pendiente.createdAt >= antes - 1 && pendiente.createdAt <= despues + 1)
    }

    @Test
    fun elHorizonteCoincideConElBorradoEfimero() {
        assertEquals(24.0 * 60 * 60, RetryPolicy.GIVE_UP_SECONDS, 0.001)
    }
}
